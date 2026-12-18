#![cfg(feature = "esp32s3")]
#![allow(dead_code)]
//! ESP32-S3 RX DMA descriptor ring geometry and receive start.
//!
//! Mirrors `wDev_Rxbuf_Init`/`wDev_Rxbuf_Deinit`, `mac_rxbuf_init`,
//! `mac_last_rxbuf_init` and the S3 RX helpers (`wDev_ProcessFiq`,
//! the RX success/append block paths, ring base/enable/disable helpers,
//! descriptor reload/read helpers and last-descriptor decoding.
//!
//! Descriptors are 12 bytes in three words: flags, buffer address and next
//! descriptor, matching `esp_hal::dma::DmaDescriptor`. The flags word holds
//! the buffer size, the valid length, `suc_eof` and the DMA owner bit.
//!
//! Receive start is `RX_DESCR_BASE = base`, then reload (`RX_CTRL |= 1`, poll
//! bit 0 until clear) and enable (`RX_CTRL |= 1 << 31`).

/// Size of one RX DMA descriptor in bytes.
pub(crate) const DESCRIPTOR_SIZE: usize = 12;

/// Word offsets inside a descriptor.
pub(crate) const WORD_FLAGS: usize = 0;
/// Word offsets inside a descriptor.
pub(crate) const WORD_BUFFER: usize = 1;
/// Word offsets inside a descriptor.
pub(crate) const WORD_NEXT: usize = 2;

/// Word 0: buffer size, bits 0..11.
pub(crate) const FLAGS_SIZE_MASK: u32 = 0x0000_0fff;
/// Word 0: valid length starts at bit 12.
pub(crate) const FLAGS_LENGTH_SHIFT: u32 = 12;
/// Word 0: valid length, bits 12..23.
pub(crate) const FLAGS_LENGTH_MASK: u32 = 0x00ff_f000;
/// Word 0: `suc_eof`, set by the hardware on the last buffer of a frame.
pub(crate) const FLAGS_SUC_EOF: u32 = 1 << 30;
/// Word 0: owner, 1 = DMA.
pub(crate) const FLAGS_OWNER: u32 = 1 << 31;

/// Extra bytes allocated after each data buffer for the canary.
pub(crate) const BUFFER_TRAILER_SIZE: usize = 4;
/// Native little-endian word written at both ends of every allocated buffer.
pub(crate) const BUFFER_CANARY: u32 = 0xdead_beef;

/// One RX DMA descriptor. Layout-compatible with `esp_hal::dma::DmaDescriptor`.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct RxDescriptor {
    /// Word 0, see the bit table in the module docs.
    pub flags: u32,
    /// Word 1, address of the data buffer.
    pub buffer: u32,
    /// Word 2, address of the next descriptor; 0 terminates the ring.
    pub next: u32,
}

// Compile-time layout guarantee; no runtime panic.
const _: () = assert!(core::mem::size_of::<RxDescriptor>() == DESCRIPTOR_SIZE);
const _: () = assert!(core::mem::offset_of!(RxDescriptor, flags) == WORD_FLAGS * 4);
const _: () = assert!(core::mem::offset_of!(RxDescriptor, buffer) == WORD_BUFFER * 4);
const _: () = assert!(core::mem::offset_of!(RxDescriptor, next) == WORD_NEXT * 4);

/// Descriptor and `wDevCtrl` state produced by a successful initialization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RingEnds {
    /// `wDevCtrl[0]`: first descriptor and address written to `RX_DESCR_BASE`.
    pub first: u32,
    /// `wDevCtrl[1]`: address of the descriptor whose `next` is 0.
    pub last: u32,
    /// `wDevCtrl[2]`: descriptor allocation base.
    pub allocation: u32,
    /// `wDevCtrl[+0x30]`: promiscuous-mode byte, cleared by the success path.
    pub promiscuous: u8,
}

/// Build an RX descriptor chain, mirroring `wDev_Rxbuf_Init`.
///
/// Each descriptor points at its own `buffer_size + 4` byte allocation, links
/// to the next descriptor and gets `owner = DMA`, `suc_eof = 0`, bit 29 = 0,
/// and `size = length = buffer_size`. Buffers are zeroed before the native
/// little-endian `0xdeadbeef` canaries are written at offsets 0 and
/// `buffer_size`. The last descriptor's `next` is 0. Returns `None` instead of
/// panicking if the inputs cannot hold the ring or if the count exceeds the
/// 16-bit range; an empty descriptor slice is rejected.
pub(crate) fn init_ring(
    descriptors: &mut [RxDescriptor],
    buffers: &mut [u8],
    buffer_size: usize,
) -> Option<RingEnds> {
    let count = descriptors.len();
    if count == 0 || count > u16::MAX as usize || buffer_size == 0 {
        return None;
    }
    if buffer_size > FLAGS_SIZE_MASK as usize {
        return None;
    }
    let stride = buffer_size.checked_add(BUFFER_TRAILER_SIZE)?;
    let needed = count.checked_mul(stride)?;
    if buffers.len() < needed {
        return None;
    }
    let buffer_base = buffers.as_mut_ptr() as u32;
    let descriptor_base = descriptors.as_mut_ptr();
    // Total span must fit into the 32-bit address space of the MAC.
    let needed_u32 = u32::try_from(needed).ok()?;
    buffer_base.checked_add(needed_u32)?;

    buffers[..needed].fill(0);
    let size = buffer_size as u32;
    let canary = BUFFER_CANARY.to_le_bytes();
    for index in 0..count {
        // `descriptor_base` was derived from the exclusive slice borrow and
        // every element is visited exactly once, so the accesses stay in
        // bounds and do not alias.
        let descriptor = unsafe { &mut *descriptor_base.add(index) };
        let buffer_offset = index * stride;
        let next = if index + 1 < count {
            unsafe { descriptor_base.add(index + 1) as u32 }
        } else {
            0
        };
        descriptor.flags = size | (size << FLAGS_LENGTH_SHIFT) | FLAGS_OWNER;
        descriptor.buffer = buffer_base.checked_add(u32::try_from(buffer_offset).ok()?)?;
        descriptor.next = next;
        buffers[buffer_offset..buffer_offset + BUFFER_TRAILER_SIZE].copy_from_slice(&canary);
        buffers[buffer_offset + buffer_size..buffer_offset + stride].copy_from_slice(&canary);
    }
    Some(RingEnds {
        first: descriptor_base as u32,
        last: unsafe { descriptor_base.add(count - 1) as u32 },
        allocation: descriptor_base as u32,
        promiscuous: 0,
    })
}

/// Register read/write access for the receive sequence. Callers pass absolute
/// MAC addresses (`MAC_BASE + offset`).
pub(crate) trait RxRingIo {
    /// Read one 32-bit MAC register.
    fn read(&mut self, addr: u32) -> u32;
    /// Write one 32-bit MAC register.
    fn write(&mut self, addr: u32, value: u32);

    /// One read-modify-write: `read`, transform, `write` back.
    fn modify(&mut self, addr: u32, f: impl FnOnce(u32) -> u32) {
        let value = self.read(addr);
        self.write(addr, f(value));
    }
}

/// MAC base (all offsets below are relative to it).
pub(crate) const MAC_BASE: u32 = 0x6003_3000;
/// `RX_CTRL`: bit 0 reload, bit 31 enable.
pub(crate) const RX_CTRL: u32 = MAC_BASE + 0x84;
/// `RX_DMA_LIST.RX_DESCR_BASE`.
pub(crate) const RX_DESCR_BASE: u32 = MAC_BASE + 0x88;
/// `RX_DMA_LIST.RX_DESCR_NEXT` (hardware-maintained).
pub(crate) const RX_DESCR_NEXT: u32 = MAC_BASE + 0x8c;
/// `RX_DMA_LIST.RX_DESCR_LAST` (hardware-maintained).
pub(crate) const RX_DESCR_LAST: u32 = MAC_BASE + 0x90;
/// High address bits for the descriptor registers.
pub(crate) const RX_DESCR_HIGH: u32 = MAC_BASE + 0xc64;
/// Mask applied to [`RX_DESCR_HIGH`].
pub(crate) const RX_DESCR_HIGH_MASK: u32 = 0xfff0_0000;

/// `RX_CTRL` bit 0: reload the descriptor list.
pub(crate) const RX_CTRL_RELOAD: u32 = 1 << 0;
/// `RX_CTRL` bit 31: enable reception.
pub(crate) const RX_CTRL_ENABLE: u32 = 1 << 31;

/// MAC interrupt cause for a successful RX, status bit 14.
pub(crate) const RX_SUCCESS_CAUSE: u32 = 1 << 14;

/// Write the ring base to `RX_DESCR_BASE`.
pub(crate) fn set_base(io: &mut impl RxRingIo, base: u32) {
    io.write(RX_DESCR_BASE, base);
}

/// Request a descriptor reload and wait until the hardware clears bit 0.
///
/// Requests a descriptor reload and spins until the reload status bit
/// reports done; there is no timeout.
pub(crate) fn reload(io: &mut impl RxRingIo) {
    io.modify(RX_CTRL, |value| value | RX_CTRL_RELOAD);
    while io.read(RX_CTRL) & RX_CTRL_RELOAD != 0 {}
}

/// Set `RX_CTRL` bit 31 to enable RX.
pub(crate) fn enable(io: &mut impl RxRingIo) {
    io.modify(RX_CTRL, |value| value | RX_CTRL_ENABLE);
}

/// Clear `RX_CTRL` bit 31 to disable RX.
pub(crate) fn disable(io: &mut impl RxRingIo) {
    io.modify(RX_CTRL, |value| value & !RX_CTRL_ENABLE);
}

/// Start reception: base, reload/poll, then enable.
pub(crate) fn start_rx(io: &mut impl RxRingIo, base: u32) {
    set_base(io, base);
    reload(io);
    enable(io);
}

/// Stop reception (disable only; the base register is left untouched).
pub(crate) fn stop_rx(io: &mut impl RxRingIo) {
    disable(io);
}

/// Raw `RX_DESCR_NEXT` value.
pub(crate) fn next_descriptor(io: &mut impl RxRingIo) -> u32 {
    io.read(RX_DESCR_NEXT)
}

/// Combine a last-descriptor address from the raw low and high registers.
pub(crate) fn last_descriptor_from_registers(low: u32, high: u32) -> u32 {
    (high & RX_DESCR_HIGH_MASK) | low
}

/// Read `RX_DESCR_LAST`: low register OR high address bits.
pub(crate) fn last_descriptor(io: &mut impl RxRingIo) -> u32 {
    let low = io.read(RX_DESCR_LAST);
    let high = io.read(RX_DESCR_HIGH);
    last_descriptor_from_registers(low, high)
}

