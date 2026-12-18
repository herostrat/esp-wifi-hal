use core::ops::RangeInclusive;

use esp_hal::rng::Rng;
use macro_bits::bit;

/// Computes the frame-length quantity used by `lmacIsLongFrame`.
///
/// Loads two u16 descriptor fields at offsets `+20` and `+22` (zero-extended)
/// and adds them in 32 bits, so the sum is a u32 in `0..=0x1fffe` and does not
/// wrap at 16 bits.
///
/// Used by the async driver (`classify_long_frame` in `async_driver.rs`),
/// which sums the caller-supplied TX descriptor length fields
/// (`TxMacParameters::tx_desc_length_fields`, descriptor offsets `+20`/`+22`).
#[allow(dead_code)]
pub const fn lmac_frame_len_sum(frame_field_20: u16, frame_field_22: u16) -> u32 {
    frame_field_20 as u32 + frame_field_22 as u32
}

/// RTS/long-frame classification (`lmacIsLongFrame`).
///
/// - `len = u16(frame + 20) + u16(frame + 22)` (32-bit sum; see
///   [`lmac_frame_len_sum`]).
/// - `threshold` is the RTS threshold in bytes, when known.
/// - returns `threshold < len` (strict; equality is not long).
///
/// Pass `None` when the RTS threshold is unknown so callers treat the frame as
/// short (the same classification used by
/// [`EdcaContentionState::random_backoff_slot_count`] / `reset_success(false)`).
///
/// The async driver (`classify_long_frame` in `async_driver.rs`) computes
/// the sum from the caller-supplied TX descriptor length fields
/// (`TxMacParameters::tx_desc_length_fields`), takes the RTS threshold from
/// [`EdcaParameters::rts_threshold`](crate::async_driver::EdcaParameters)
/// (when supplied), and passes the resulting
/// classification to
/// [`EdcaContentionState::random_backoff_slot_count_for_frame`] /
/// [`EdcaContentionState::reset_success`].
#[allow(dead_code)]
pub const fn is_long_frame(frame_len_sum: u32, rts_threshold: Option<u16>) -> bool {
    match rts_threshold {
        Some(threshold) => (threshold as u32) < frame_len_sum,
        None => false,
    }
}

pub struct EdcaContentionState {
    /// Range of contention window exponents.
    contention_window_exponent_range: RangeInclusive<u8>,

    /// Current contention window
    current_cw: u32,

    /// SRC
    short_retry_count: u8,
    /// LRC
    long_retry_count: u8,

    /// Limit of the SRC.
    ///
    /// Set at runtime through [`Self::set_retry_limits`]; defaults to
    /// [`u8::MAX`] (unbounded).
    short_retry_limit: u8,
    /// Limit of the LRC.
    long_retry_limit: u8,
}
impl EdcaContentionState {
    pub fn new(contention_window_exponent_range: RangeInclusive<u8>) -> Option<Self> {
        // CW masks are stored in a u32. Exponents above 31 cannot be
        // represented and would otherwise overflow the shifts below.
        if contention_window_exponent_range.is_empty()
            || *contention_window_exponent_range.end() > 31
        {
            return None;
        }
        Some(Self {
            current_cw: bit!(*contention_window_exponent_range.start() as usize) - 1,
            contention_window_exponent_range,

            short_retry_count: 0,
            long_retry_count: 0,
            short_retry_limit: u8::MAX,
            long_retry_limit: u8::MAX,
        })
    }
    /// Set the short and long retry limits from the runtime configuration.
    ///
    /// The limits keep their `u8::MAX` (unbounded) defaults unless a caller
    /// supplies them. The async driver calls this from
    /// `edca_contention_state` in `async_driver.rs` when
    /// `EdcaParameters::retry_limits` is set.
    #[allow(dead_code)]
    pub fn set_retry_limits(&mut self, short_retry_limit: u8, long_retry_limit: u8) {
        self.short_retry_limit = short_retry_limit;
        self.long_retry_limit = long_retry_limit;
    }
    /// The minimum contention window (CWmin).
    fn cw_min(&self) -> u32 {
        bit!(*self.contention_window_exponent_range.start() as usize) - 1
    }
    /// Increase the contention window forward.
    fn advance_contention_window(&mut self) {
        // Shift left by one and set the lowest bit.
        self.current_cw <<= 1;
        self.current_cw += 1;
        // Clamp the CW to the end of the range.
        self.current_cw = self
            .current_cw
            .min(bit!(*self.contention_window_exponent_range.end() as usize) - 1);
    }
    /// Increment a retry counter, if it is below `limit`.
    ///
    /// Returns, whether the contention window should be advanced. The
    /// counter is incremented and the CW advanced, if the counter is still
    /// below the limit afterwards. Otherwise the CW is reset to CWmin.
    fn increment_retry_count(count: &mut u8, limit: u8) -> bool {
        if *count >= limit {
            return false;
        }
        // The counter is a u8; the check above guarantees that this cannot
        // overflow.
        *count += 1;
        *count < limit
    }
    /// Increment the short retry count.
    ///
    /// Short retry failure: the SRC is only incremented below
    /// the limit, and the CW is reset to CWmin once the limit is reached.
    pub fn increment_src(&mut self) {
        let limit = self.short_retry_limit;
        if Self::increment_retry_count(&mut self.short_retry_count, limit) {
            self.advance_contention_window();
        } else {
            self.current_cw = self.cw_min();
        }
    }
    /// Reset the short retry count.
    ///
    /// Successful short-frame transmission: the CW is reset to
    /// CWmin and the SRC is cleared.
    ///
    /// On AckTimeout the CW is reset to CWmin first, then the SRC is stored
    /// and the long-retry failure path runs, which may increment the LRC and
    /// advance CW from CWmin. The async driver (`transmit_with_retry` in
    /// `async_driver.rs`) applies this CW/SRC reset before `increment_lrc()`,
    /// matching that order.
    ///
    /// The AckTimeout path branches on TX descriptor bit 8:
    ///
    /// - bit 8 set: long branch, `[8]=[9]`, `[11]=a3` on ESP32 (a nonzero
    ///   `a3` takes the log/self-loop path before the store) and `[11]=0` on
    ///   S3, then the long-retry failure path runs;
    /// - bit 8 clear: short-retry-fail path (`[11]=0`).
    ///
    /// This implementation always applies the long branch (with SRC reset to
    /// 0, which matches the reachable ESP32 long branch where `a3 == 0`). The
    /// short-retry-fail branch is not modelled, and the semantics of
    /// descriptor bit 8 are unconfirmed; no ESP32-specific variant is required
    /// for the modelled long branch.
    ///
    /// On TX success the CW is reset to CWmin and SRC (short frames) or LRC
    /// (long frames) is cleared; use [`Self::reset_success`].
    pub fn reset_src(&mut self) {
        self.short_retry_count = 0;
        self.current_cw = self.cw_min();
    }
    /// Increment the long retry count.
    ///
    /// Long retry failure: the LRC is only incremented below
    /// the limit, and the CW is reset to CWmin once the limit is reached.
    pub fn increment_lrc(&mut self) {
        let limit = self.long_retry_limit;
        if Self::increment_retry_count(&mut self.long_retry_count, limit) {
            self.advance_contention_window();
        } else {
            self.current_cw = self.cw_min();
        }
    }
    /// Reset the long retry count.
    ///
    /// Successful long-frame transmission: the CW is reset to
    /// CWmin and the LRC is cleared.
    ///
    /// Called on successful transmission of a long frame: the async driver
    /// reaches this via [`Self::reset_success`] (long-frame branch) in
    /// `transmit_with_retry` (`async_driver.rs`). It is not part of the
    /// AckTimeout path; see [`Self::reset_src`] for that sequence (CW/SRC
    /// reset before `increment_lrc()`, as implemented by the driver).
    #[allow(dead_code)]
    pub fn reset_lrc(&mut self) {
        self.long_retry_count = 0;
        self.current_cw = self.cw_min();
    }
    /// Handle a successful transmission.
    ///
    /// Resets the CW to CWmin (`[8]=[9]`), then clears the retry counter of the
    /// frame class: SRC (`[11]`) for short frames, LRC (`[12]`) for long
    /// frames. The counter of the other class is untouched.
    ///
    /// Called by the async driver on TX success (`transmit_with_retry` in
    /// `async_driver.rs`) with the `lmacIsLongFrame` classification
    /// (`false` when unknown, keeping the short-frame behaviour); it
    /// dispatches to [`Self::reset_lrc`] / [`Self::reset_src`].
    #[allow(dead_code)]
    pub fn reset_success(&mut self, is_long_frame: bool) {
        if is_long_frame {
            self.reset_lrc();
        } else {
            self.reset_src();
        }
    }
    /// Randomise a number of backoff slots for a short frame.
    ///
    /// Caps the mask to `2*CWmin` for short frames and truncates the result to
    /// 16 bits. This entry point retains the short-frame behaviour for callers
    /// that do not classify the frame; the async driver uses it as the fallback
    /// when the `lmacIsLongFrame` classification is unknown, and
    /// [`Self::random_backoff_slot_count_for_frame`] when it is known.
    pub fn random_backoff_slot_count(&self) -> usize {
        self.random_backoff_slot_count_for_frame(false)
    }
    /// Randomise a number of backoff slots using the frame class.
    ///
    /// Long frames use the full CW; short frames use at most `2*CWmin`. The
    /// caller must classify the frame as `lmacIsLongFrame` does (frame length
    /// versus the RTS threshold), not merely by whether it is unicast; the
    /// async driver does so via `classify_long_frame` in `async_driver.rs`.
    pub fn random_backoff_slot_count_for_frame(&self, is_long_frame: bool) -> usize {
        self.random_backoff_from_random(Rng::new().random(), is_long_frame)
    }
    /// Apply the frame-class backoff mask to a caller-supplied random word.
    ///
    /// Extracted from [`Self::random_backoff_slot_count_for_frame`] so the
    /// masking and truncation can be tested without touching the hardware RNG.
    fn random_backoff_from_random(&self, random: u32, is_long_frame: bool) -> usize {
        (random & self.backoff_mask(is_long_frame)) as usize
    }
    /// The mask applied to the random backoff value.
    ///
    /// `n = CW` for long frames and `n = min(CW, 2*CWmin)` for short frames;
    /// the mask is `(1 << n) - 1`, truncated to 16 bits.
    fn backoff_mask(&self, is_long_frame: bool) -> u32 {
        // The CW is always a run of ones (`2^exponent - 1`).
        let cw_exponent = self.current_cw.count_ones();
        let cw_min_exponent = *self.contention_window_exponent_range.start() as u32;
        let exponent = if is_long_frame {
            cw_exponent
        } else {
            cw_exponent.min(2 * cw_min_exponent)
        };
        // This models the 16-bit truncation of the random result.
        (1 << exponent.min(16)) - 1
    }
}

