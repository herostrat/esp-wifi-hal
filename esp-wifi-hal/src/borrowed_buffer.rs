use core::cell::RefCell;

use crate::esp_wifi_sys::include::wifi_pkt_rx_ctrl_t;
use embassy_sync::blocking_mutex;
use esp_hal::dma::DmaDescriptor;
use macro_bits::{bit, check_bit};

use crate::{
    DefaultRawMutex,
    async_driver::WiFi,
    dma_list::DmaList,
    ll::{INTERFACE_COUNT, LowLevelDriver},
    rates::{HrDsssRate, HtRate, OfdmRate, RxPhyRate},
};

/// A buffer borrowed from the DMA list.
pub struct BorrowedBuffer<'res> {
    pub(crate) dma_list: &'res blocking_mutex::Mutex<DefaultRawMutex, RefCell<DmaList>>,
    pub(crate) dma_descriptor: &'res mut DmaDescriptor,
}
impl BorrowedBuffer<'_> {
    /// The length of the hardware header.
    pub const RX_CONTROL_HEADER_LENGTH: usize = size_of::<wifi_pkt_rx_ctrl_t>();

    /// This returns the raw buffer, which is still padded with zeros to the nearest word boundary.
    /// Apparently the Wi-Fi MAC only does transfers with word aligned lengths, so the remaining
    /// bytes are filled with zeros. This buffer contains the RX control header and MPDU without
    /// FCS or MIC.
    pub fn padded_buffer(&self) -> &[u8] {
        // The length is written by the hardware and bounded by the descriptor size: the
        // DMA engine never writes more than `size` bytes. `receive` additionally rejects
        // descriptors whose length is outside `RX_CONTROL_HEADER_LENGTH..=RX_BUFFER_SIZE`
        // via `is_rx_frame_valid` before wrapping them in a `BorrowedBuffer`.
        debug_assert!(self.dma_descriptor.len() <= self.dma_descriptor.size());
        // SAFETY: `dma_descriptor` was handed out by `DmaList::take_first` and is unlinked
        // from the hardware chain until it is recycled in `Drop`, so the hardware does not
        // write to it while this borrow exists. `buffer` points to the data area of an
        // `RxBuffer` in the owning slab and `len` is at most the descriptor `size`, which is
        // the capacity that was programmed into the hardware, so the slice is in bounds.
        unsafe {
            core::slice::from_raw_parts(self.dma_descriptor.buffer, self.dma_descriptor.len())
        }
    }
    /// See [Self::padded_buffer] for docs.
    pub fn padded_buffer_mut(&mut self) -> &mut [u8] {
        debug_assert!(self.dma_descriptor.len() <= self.dma_descriptor.size());
        // SAFETY: Same as `padded_buffer`. `&mut self` guarantees exclusive access to the
        // descriptor and its buffer.
        unsafe {
            core::slice::from_raw_parts_mut(self.dma_descriptor.buffer, self.dma_descriptor.len())
        }
    }
    /// Get a pointer to the RX control header.
    pub const fn raw_header(&self) -> &wifi_pkt_rx_ctrl_t {
        // SAFETY: `take_first` only hands out descriptors with
        // `len >= RX_CONTROL_HEADER_LENGTH`, so the header was fully written by the
        // hardware. The buffer is non-null and 4-byte aligned: `RxBuffer` is `repr(C)` with
        // a 4-byte trailer, `RX_BUFFER_SIZE` is a multiple of 4, and the slab is aligned
        // like the `DmaDescriptor`s it contains.
        unsafe {
            (self.dma_descriptor.buffer as *mut wifi_pkt_rx_ctrl_t)
                .as_ref()
                .unwrap()
        }
    }
    /// Calculate the length of the trailer.
    ///
    /// This includes MIC and FCS, which are multiples of 32 bits. The DMA
    /// descriptor does not carry the correct total length, so the trailer
    /// length is derived from the RX header `sig_len`.
    pub fn trailer_length(&self) -> usize {
        let padded_len = self
            .dma_descriptor
            .len()
            .saturating_sub(Self::RX_CONTROL_HEADER_LENGTH);
        trailer_length_for(self.raw_header().sig_len() as usize, padded_len)
    }
    /// Calculate the actual unpadded length of the buffer.
    pub fn unpadded_buffer_len(&self) -> usize {
        unpadded_buffer_len_for(
            self.raw_header().sig_len() as usize,
            self.trailer_length(),
            Self::RX_CONTROL_HEADER_LENGTH,
        )
    }
    /// Returns the raw buffer returned by the hardware.
    ///
    /// This includes the header added by the hardware.
    pub fn raw_buffer(&self) -> &[u8] {
        self.padded_buffer()
            .get(..self.unpadded_buffer_len())
            .unwrap_or_else(|| {
                self.dma_list.lock(|dma_list| dma_list.borrow().log_stats());
                self.padded_buffer()
            })
    }
    /// Same as [Self::raw_buffer], but mutable.
    ///
    /// Falls back to the full padded buffer (like [Self::raw_buffer]) when
    /// the computed unpadded length does not fit, instead of panicking on
    /// the slice index.
    pub fn raw_buffer_mut(&mut self) -> &mut [u8] {
        let unpadded_len = self.unpadded_buffer_len();
        if unpadded_len <= self.padded_buffer_mut().len() {
            &mut self.padded_buffer_mut()[..unpadded_len]
        } else {
            self.dma_list.lock(|dma_list| dma_list.borrow().log_stats());
            self.padded_buffer_mut()
        }
    }
    /// Returns the actual MPDU from the buffer excluding the prepended RX control header.
    pub fn mpdu_buffer(&self) -> &[u8] {
        self.raw_buffer()
            .get(Self::RX_CONTROL_HEADER_LENGTH..)
            .unwrap_or(&[])
    }
    /// Same as [Self::mpdu_buffer], but mutable.
    pub fn mpdu_buffer_mut(&mut self) -> &mut [u8] {
        self.raw_buffer_mut()
            .get_mut(Self::RX_CONTROL_HEADER_LENGTH..)
            .unwrap_or(&mut [])
    }
    /// Returns the header attached by the hardware.
    pub fn header_buffer(&self) -> &[u8] {
        let padded = self.padded_buffer();
        padded
            .get(..Self::RX_CONTROL_HEADER_LENGTH)
            .unwrap_or(padded)
    }
    /// Same as [Self::header_buffer], but mutable.
    pub fn header_buffer_mut(&mut self) -> &mut [u8] {
        if Self::RX_CONTROL_HEADER_LENGTH <= self.padded_buffer_mut().len() {
            &mut self.padded_buffer_mut()[..Self::RX_CONTROL_HEADER_LENGTH]
        } else {
            self.padded_buffer_mut()
        }
    }
    /// The Received Signal Strength Indicator (RSSI).
    pub fn rssi(&self) -> i8 {
        let rssi = self.raw_header().rssi() as i8;
        let offset = cfg_select! {
            feature = "esp32" => {
                -96
            }
            _ => {
                0
            }
        };
        rssi + offset
    }
    /// The time at which the packet was received in µs.
    pub fn timestamp(&self) -> u32 {
        self.raw_header().timestamp()
    }
    /// The time the packet was received, corrected for the difference between MAC and system
    /// clock.
    pub fn corrected_timestamp(&self) -> embassy_time::Instant {
        embassy_time::Instant::from_micros(
            self.timestamp() as u64 + LowLevelDriver::mac_time_offset().as_micros(),
        )
    }
    /// Check if the frame is an A-MPDU.
    pub fn aggregation(&self) -> bool {
        check_bit!(self.header_buffer().get(7).copied().unwrap_or(0), bit!(3))
    }
    /// The phy rate, at which this frame was transmitted.
    pub fn phy_rate(&self) -> Option<RxPhyRate> {
        let raw_header = self.raw_header();
        let cbw40 = raw_header.cwb() == 1;
        let short_gi = raw_header.sgi() == 1;
        let mcs = raw_header.mcs() as u8;
        let rate = raw_header.rate() as u8;
        match raw_header.sig_mode() {
            0 => {
                if rate <= 7 {
                    HrDsssRate::new(rate % 4, rate / 4 == 1).map(RxPhyRate::HrDsss)
                } else if rate <= 15 {
                    Some(RxPhyRate::Ofdm(match rate {
                        0x0b => OfdmRate::Mbits6,
                        0x0f => OfdmRate::Mbits9,
                        0x0a => OfdmRate::Mbits12,
                        0x0e => OfdmRate::Mbits18,
                        0x09 => OfdmRate::Mbits24,
                        0x0d => OfdmRate::Mbits36,
                        0x08 => OfdmRate::Mbits48,
                        0x0c => OfdmRate::Mbits54,
                        _ => unreachable!(),
                    }))
                } else {
                    None
                }
            }
            1 => HtRate::new(mcs, short_gi, cbw40).map(RxPhyRate::Ht),
            _ => None,
        }
    }
    /// Check if the frame is for the specified interface.
    pub fn is_frame_for_interface(&self, interface: usize) -> bool {
        WiFi::validate_interface(interface).is_ok()
            && check_bit!(
                self.header_buffer().get(3).copied().unwrap_or(0),
                bit!(interface + 4)
            )
    }
    /// Get an iterator over the interfaces, to which this frame is addressed.
    pub fn interface_iterator(&self) -> impl Iterator<Item = usize> + '_ {
        let byte = self.header_buffer().get(3).copied().unwrap_or(0);
        (0..INTERFACE_COUNT).filter(move |interface| check_bit!(byte, bit!(interface + 4)))
    }
    /// Unknown RX state.
    ///
    /// We don't really know what this means, but it is presumably a bitmap. Currently this is only
    /// intended for debugging purposes.
    pub fn rx_state(&self) -> u8 {
        self.header_buffer()
            .get(Self::RX_CONTROL_HEADER_LENGTH - 1)
            .copied()
            .unwrap_or(0)
    }
    /// Check if the contained MPDU is a fragment.
    pub fn is_fragment(&self) -> bool {
        is_fragmented_mpdu(self.mpdu_buffer())
    }
}

/// Trailer length for one RX descriptor.
///
/// `sig_len` counts the unpadded MPDU plus its trailer (MIC/FCS); the DMA
/// length is word-padded, so the trailer is the amount by which `sig_len`
/// exceeds the padded MPDU length, rounded up to a whole word. When
/// `sig_len < padded_len` (corrupt descriptor, or an inconsistent
/// non-S3 `sig_len`) the subtraction must not underflow: the
/// trailer is reported as 0 and [unpadded_buffer_len_for] then yields a
/// `sig_len`-bounded (truncated) length instead of a wrapping huge one.
fn trailer_length_for(sig_len: usize, padded_len: usize) -> usize {
    match sig_len.checked_sub(padded_len) {
        Some(delta) if delta & 0b11 == 0 => delta,
        Some(delta) => (delta & !0b11).saturating_add(4),
        None => 0,
    }
}

/// Unpadded total length (RX header + MPDU) for one descriptor.
///
/// Saturating subtraction keeps the result at least `header_len` (an empty
/// MPDU) even for inconsistent `sig_len`/`trailer_len` inputs, so slicing
/// the raw buffer at this length can only truncate, never panic or wrap.
fn unpadded_buffer_len_for(sig_len: usize, trailer_len: usize, header_len: usize) -> usize {
    header_len + sig_len.saturating_sub(trailer_len)
}

/// Check whether an MPDU is a fragment.
///
/// Control/extension frames are never fragments. Otherwise the MPDU is a
/// fragment if the More Fragments bit is set or the fragment number (low
/// nibble of the sequence control field) is non-zero. Both fields are read
/// unconditionally; this returns `false` for buffers that are too short.
fn is_fragmented_mpdu(mpdu: &[u8]) -> bool {
    // Frame control byte 0: type bit for control/extension frames.
    if mpdu.first().is_some_and(|byte| byte & 4 != 0) {
        return false;
    }
    // Frame control byte 1: More Fragments bit.
    if mpdu.get(1).is_some_and(|byte| byte & 4 != 0) {
        return true;
    }
    // Sequence control (bytes 22..24): fragment number in bits 0..4.
    mpdu.get(22..24)
        .is_some_and(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]) & 0xf != 0)
}
impl Drop for BorrowedBuffer<'_> {
    fn drop(&mut self) {
        // The descriptor is returned exactly once: `BorrowedBuffer` owns the only `&mut`
        // reference to it, so `recycle` cannot alias another user. The lock also
        // serializes this against all other DMA-list users.
        self.dma_list.lock(|dma_list| {
            dma_list.borrow_mut().recycle(self.dma_descriptor);
        });
    }
}

