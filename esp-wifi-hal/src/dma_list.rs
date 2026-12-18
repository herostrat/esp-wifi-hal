use crate::{borrowed_buffer::BorrowedBuffer, ll::LowLevelDriver};
use core::{mem::MaybeUninit, ptr::NonNull};

use esp_hal::dma::{DmaDescriptor, DmaDescriptorFlags, Owner};

const RX_BUFFER_TRAILER_SIZE: usize = 4;
const RX_BUFFER_CANARY: u32 = 0xdeadbeef;

/// Extended functionality for [DmaDescriptor].
trait DmaDescriptorExt {
    /// Get the next [DmaDescriptor].
    fn next(&mut self) -> Option<&mut DmaDescriptor>;
    /// Set the next [DmaDescriptor].
    fn set_next(&mut self, next: Option<&mut DmaDescriptor>);
    /// Restore the RX hand-off state, including the buffer canaries.
    fn prepare_for_rx(&mut self);
}
impl DmaDescriptorExt for DmaDescriptor {
    fn next(&mut self) -> Option<&mut DmaDescriptor> {
        // SAFETY: `next` is either null or one of the initialized descriptors in the same
        // slab (set by `DmaBufferSlab::init` and `set_next`). The caller holds `&mut self`
        // and the list is serialized by a mutex, so the pointee is exclusively borrowed.
        unsafe { self.next.as_mut() }
    }
    fn set_next(&mut self, next: Option<&mut DmaDescriptor>) {
        self.next = next
            .map(|next| next as *mut DmaDescriptor)
            .unwrap_or_default();
    }
    fn prepare_for_rx(&mut self) {
        self.reset_for_rx();
        // Bit 29 is not modeled by esp-hal; clear it explicitly.
        self.flags.0 &= !(1 << 29);
        self.set_length(self.size());

        // SAFETY: Every descriptor originates in DmaBufferSlab, whose allocations include
        // four trailing bytes for this native little-endian marker. `buffer` points to the
        // start of the data area, so both writes stay inside the allocation.
        unsafe {
            self.buffer.cast::<u32>().write_unaligned(RX_BUFFER_CANARY);
            self.buffer
                .add(self.size())
                .cast::<u32>()
                .write_unaligned(RX_BUFFER_CANARY);
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RxBuffer<const BUFFER_SIZE: usize> {
    data: [u8; BUFFER_SIZE],
    trailer: [u8; RX_BUFFER_TRAILER_SIZE],
}
impl<const BUFFER_SIZE: usize> RxBuffer<BUFFER_SIZE> {
    const fn new() -> Self {
        Self {
            data: [0; BUFFER_SIZE],
            trailer: [0; RX_BUFFER_TRAILER_SIZE],
        }
    }
    fn clear(&mut self) {
        self.data.fill(0);
        self.trailer.fill(0);
    }
}

pub struct DmaBufferSlab<const BUFFER_COUNT: usize, const BUFFER_SIZE: usize> {
    buffers: [RxBuffer<BUFFER_SIZE>; BUFFER_COUNT],
    dma_descriptors: [MaybeUninit<DmaDescriptor>; BUFFER_COUNT],
}
impl<const BUFFER_COUNT: usize, const BUFFER_SIZE: usize> DmaBufferSlab<BUFFER_COUNT, BUFFER_SIZE> {
    const _CONST_GUARD: () = {
        assert!(BUFFER_COUNT >= 2, "BUFFER_COUNT needs to be at least 2");
        assert!(
            BUFFER_SIZE >= 1600,
            "BUFFER_SIZE needs to be at least 1600 bytes"
        );
        assert!(size_of::<RxBuffer<BUFFER_SIZE>>() == BUFFER_SIZE + RX_BUFFER_TRAILER_SIZE);
    };

    pub const fn new() -> Self {
        // Force evaluation of the const assertions above for this instantiation.
        let () = Self::_CONST_GUARD;
        Self {
            buffers: [RxBuffer::new(); BUFFER_COUNT],
            dma_descriptors: [MaybeUninit::uninit(); BUFFER_COUNT],
        }
    }
    /// Initialize the DMA descriptors over all buffers.
    ///
    /// # Safety
    ///
    /// The returned pointers alias this slab and are handed to the hardware. The caller must
    /// keep the slab alive, must not move it, and must not create conflicting references to
    /// the descriptors while the DMA list uses them. Re-initializing (as the tests do) is
    /// only allowed while no DMA list is active.
    pub unsafe fn init(&mut self) -> (NonNull<DmaDescriptor>, NonNull<DmaDescriptor>) {
        // We iterate over and initialize the DMA descriptors in reverse, so that we can set the
        // `next` field directly.
        let mut init_iter = self.dma_descriptors.iter_mut().enumerate().rev().scan(
            core::ptr::null_mut(),
            |next, (i, dma_descriptor)| {
                self.buffers[i].clear();
                let buffer = self.buffers[i].data.as_mut_ptr();

                let mut descriptor = DmaDescriptor {
                    flags: DmaDescriptorFlags(0),
                    buffer,
                    next: *next,
                };
                descriptor.set_size(BUFFER_SIZE);
                // `wDev_Rxbuf_Init` preloads length with `Size << 12`, clears
                // bits 29/30 and writes both canaries.
                descriptor.prepare_for_rx();

                let descriptor_ptr = NonNull::from(dma_descriptor.write(descriptor));

                *next = descriptor_ptr.as_ptr();

                Some(descriptor_ptr)
            },
        );
        // Due to how we initialize them in the iterator, these are reversed.
        let last_ptr = init_iter.next().unwrap();
        let base_ptr = init_iter.last().unwrap();

        (base_ptr, last_ptr)
    }
}

#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
/// The DMA list was empty, so RX could not be started.
///
/// Usually something weird is going on, if you want to start RX, but all buffers were taken out of
/// the list and not returned.
pub struct DmaListEmptyError;

/// The receive DMA list.
///
/// # Invariants
///
/// * `rx_chain_ptrs` is either `None` or points to initialized [DmaDescriptor]s in the
///   [DmaBufferSlab] of the [WiFiResources](crate::async_driver::WiFiResources) instance that
///   owns this list. That instance is `!Unpin` and pinned until it is dropped (see its
///   pinning docs), so the slab stays at a fixed address for as long as this list exists.
/// * `ll_driver` refers to the [LowLevelDriver] field of the same pinned resources instance.
///   It is stored as `&'static` to avoid a self-referential type; the real bound is the
///   `Pin<&'res mut WiFiResources>` in `WiFi::new` (see `extend_static` in
///   [crate::async_driver]). For the same reason this list must never be moved out of the
///   resources; it is a private field and there is no API to do that.
/// * The list is only accessed through the `Mutex<RefCell<DmaList>>` that contains it.
pub struct DmaList {
    rx_chain_ptrs: Option<(NonNull<DmaDescriptor>, NonNull<DmaDescriptor>)>,
    ll_driver: &'static LowLevelDriver,
}
impl DmaList {
    /// Instantiate a new DMAList.
    ///
    /// `ll_driver` must outlive this list; see the [DmaList] invariants. Today the only
    /// caller passes a reference obtained from `extend_static`.
    pub(crate) fn new(
        base_ptr: NonNull<DmaDescriptor>,
        last_ptr: NonNull<DmaDescriptor>,
        ll_driver: &'static LowLevelDriver,
    ) -> Self {
        ll_driver.start_rx(base_ptr);

        trace!("Initialized DMA list.");
        Self {
            rx_chain_ptrs: Some((base_ptr, last_ptr)),
            ll_driver,
        }
    }
    /// Sets [Self::rx_chain_ptrs], with the `dma_list_descriptor` at the base.
    ///
    /// This will automatically reload the RX descriptors.
    fn set_rx_chain_base(&mut self, base_descriptor: Option<NonNull<DmaDescriptor>>) {
        if let Some(base_descriptor) = base_descriptor {
            // This needs to use `as_mut`, since otherwise we modify a copy of the tuple.
            if let Some(rx_chain_ptrs) = self.rx_chain_ptrs.as_mut() {
                // If neither the DMA list nor the DMA list descriptor is empty, we simply set rx_chain_begin to dma_list_descriptor.
                rx_chain_ptrs.0 = base_descriptor;
            } else {
                // The DMA list is currently empty. Therefore the dma_list_descriptor is now first and last.
                self.rx_chain_ptrs = Some((base_descriptor, base_descriptor));
            }

            self.ll_driver.set_base_rx_descriptor(base_descriptor);
        } else {
            // If the DMA list isn't empty, but we want to set it to empty.
            self.rx_chain_ptrs = None;

            self.ll_driver.clear_base_rx_descriptor();
        }
    }
    /// Take the first [DmaDescriptor] out of the list.
    ///
    /// The returned descriptor is unlinked from the hardware chain, so the hardware does not
    /// write to it until it is returned with [Self::recycle]. The `'static` lifetime is an
    /// implementation detail of the containment described in [DmaList]: all callers are
    /// crate-internal and must return the descriptor exactly once (today the only call site
    /// wraps it in [BorrowedBuffer], which returns it in its `Drop`).
    pub fn take_first(&mut self) -> Option<&'static mut DmaDescriptor> {
        // SAFETY: `rx_chain_ptrs` only holds pointers to initialized descriptors of the
        // owning slab (see [DmaList] invariants). `&mut self` plus the `Mutex` around the
        // list guarantee that no other reference to this descriptor is alive: a descriptor
        // is unlinked here before it is handed out and only relinked by `recycle`.
        let first = unsafe { self.rx_chain_ptrs?.0.as_mut() };
        trace!("Taking buffer: {:x} from DMA list.", first as *mut _ as u32);
        if first.flags.suc_eof() && first.len() >= BorrowedBuffer::RX_CONTROL_HEADER_LENGTH {
            let next = first.next();
            if next.is_none() {
                debug!("RX: Next DMA descriptor was none.");
            };
            self.set_rx_chain_base(next.map(NonNull::from));
            first.set_owner(Owner::Cpu);

            Some(first)
        } else {
            None
        }
    }
    /// Clear the DMA list.
    ///
    /// This will only mark the buffers as empty, not clear them.
    pub fn clear(&mut self) {
        // SAFETY: The chain pointers are initialized descriptors in the owning slab (see
        // [DmaList] invariants), and `&mut self` plus the surrounding `Mutex` give
        // exclusive access to them.
        let Some(mut current) = self
            .rx_chain_ptrs
            .map(|mut ptrs| unsafe { ptrs.0.as_mut() })
        else {
            return;
        };
        while current.flags.suc_eof() {
            current.reset_for_rx();
            let Some(next) = current.next() else {
                break;
            };
            current = next;
        }
        self.set_rx_chain_base(self.rx_chain_ptrs.map(|ptrs| ptrs.0));
    }
    /// Returns a [DmaDescriptor] to the end of the list.
    ///
    /// The descriptor must have been obtained from [Self::take_first] and must not be
    /// referenced anywhere else anymore.
    pub fn recycle(&mut self, dma_list_descriptor: &mut DmaDescriptor) {
        dma_list_descriptor.prepare_for_rx();
        trace!(
            "Returned buffer: {:x} to DMA list.",
            dma_list_descriptor as *mut _ as u32
        );
        let descriptor_ptr = NonNull::from(&mut *dma_list_descriptor);

        if let Some((_, last_ptr)) = self.rx_chain_ptrs.as_mut() {
            // SAFETY: `last_ptr` is an initialized descriptor in the owning slab (see
            // [DmaList] invariants), and `&mut self` plus the surrounding `Mutex` give
            // exclusive access to it.
            unsafe {
                last_ptr.as_mut().set_next(Some(dma_list_descriptor));
            }
            self.ll_driver.reload_hw_rx_descriptors();

            let next = self.ll_driver.next_rx_descriptor().map(NonNull::as_ptr);
            if next == Some(0x3ff00000 as *mut _) {
                let hw_last = self.ll_driver.last_rx_descriptor();
                if hw_last != Some(descriptor_ptr) {
                    // The RX block append path uses HW-Last.next as the fallback
                    // base and leaves the software head untouched. ESP32 alone
                    // skips the write when that pointer is null.
                    let fallback_base =
                        // SAFETY: This matches the RX block append path:
                        // `hw_last` is derived from the hardware-maintained
                        // last-descriptor register, which the hardware only advances
                        // through descriptors whose addresses we exposed with
                        // `set_base_rx_descriptor`. It therefore points into our
                        // initialized chain, and the list is not empty here.
                        hw_last.and_then(|mut last| unsafe { NonNull::new(last.as_mut().next) });
                    #[cfg(feature = "esp32")]
                    if let Some(base) = fallback_base {
                        self.ll_driver.set_base_rx_descriptor(base);
                    }
                    #[cfg(not(feature = "esp32"))]
                    if let Some(base) = fallback_base {
                        self.ll_driver.set_base_rx_descriptor(base);
                    } else {
                        self.ll_driver.clear_base_rx_descriptor();
                    }
                }
            }
            // wDevCtrl[1] is updated on every non-empty path, including both
            // fallback outcomes above.
            *last_ptr = descriptor_ptr;
            return;
        }
        // If the DMA list is empty, we make this descriptor the base and tail.
        self.set_rx_chain_base(Some(descriptor_ptr));
    }
    /// Log the stats about the DMA list.
    pub fn log_stats(&self) {
        let (rx_next, rx_last) = (
            self.ll_driver
                .next_rx_descriptor()
                .map(|non_null| non_null.as_ptr() as u32)
                .unwrap_or_default(),
            self.ll_driver
                .last_rx_descriptor()
                .map(|non_null| non_null.as_ptr() as u32)
                .unwrap_or_default(),
        );
        info!("DMA list: Next: {:x} Last: {:x}", rx_next, rx_last);
    }
    /// Start receiving frames.
    ///
    /// This is only necessary after explicitly stopping the queue with
    /// [Self::stop_rx].
    pub fn restart_rx(&mut self) -> Result<(), DmaListEmptyError> {
        self.rx_chain_ptrs
            .map(|(base_ptr, _)| {
                self.ll_driver.start_rx(base_ptr);
            })
            .ok_or(DmaListEmptyError)
    }
    /// Stop receiving frames.
    ///
    /// You can restart RX using [Self::restart_rx].
    pub fn stop_rx(&mut self) {
        self.ll_driver.stop_rx();
    }
}
impl Drop for DmaList {
    fn drop(&mut self) {
        // `stop_rx` only performs MMIO (disable RX, clear base, reload); it never
        // dereferences the descriptors. It is therefore fine that `buffer_slab` in
        // `WiFiResources` is dropped before this list, and `dma_list` is declared before
        // `ll_driver`, so the driver is still alive here.
        self.ll_driver.stop_rx();
    }
}
// SAFETY:
// `DmaList` contains no data owned by a thread:
// - `rx_chain_ptrs` are non-owning pointers into the `DmaBufferSlab` of the owning
//   `WiFiResources` instance. Moving `DmaList` between threads does not move the slab:
//   `WiFiResources` is `!Unpin` and pinned for the rest of its life, so the slab address is
//   stable independently of any borrow.
// - `ll_driver` is a `&'static LowLevelDriver` whose `&self` methods used here only access
//   MMIO registers (see the RX-list methods in `ll.rs`, including `last_rx_descriptor`),
//   never `self` state, so it can be used from any thread. The referenced driver is pinned
//   in the same `WiFiResources` instance and outlives this list (drop order).
// - All access to the list is serialized by the `Mutex<RefCell<DmaList>>` that contains it,
//   so at most one thread can touch it at a time.
// The `Send` bound is required for `Mutex<_, RefCell<DmaList>>: Sync` (embassy's blocking
// mutex is `Sync` if the raw mutex is `Sync` and its inner type is `Send`; the
// `CriticalSectionRawMutex` is both), which is what lets `AsyncRxEndpoint` (a `&Mutex<..>`)
// be sent to another thread, for example into an interrupt executor.
unsafe impl Send for DmaList {}

// The `Send` proof above depends on these facts; assert them at compile time.
const _: () = {
    const fn assert_send<T: Send>() {}
    const fn assert_sync<T: Sync>() {}
    assert_send::<DmaList>();
    assert_send::<LowLevelDriver>();
    assert_sync::<LowLevelDriver>();
    // The actual consumer: the DMA list lives in this mutex. `NoopRawMutex` is
    // deliberately `!Sync`, so only the cross-executor mutex can be `Sync`.
    assert_sync::<
        embassy_sync::blocking_mutex::Mutex<
            embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex,
            core::cell::RefCell<DmaList>,
        >,
    >();
};

