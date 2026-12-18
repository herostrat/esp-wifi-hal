//! Low Level functions.
//!
//! All functions in this module are unsafe, since their effect may be very context dependent.
use core::{
    iter::IntoIterator,
    ops::RangeInclusive,
    pin::Pin,
    ptr::{NonNull, with_exposed_provenance_mut},
};

use esp_hal::{
    dma::DmaDescriptor,
    interrupt::InterruptHandler,
    peripherals::{LPWR, WIFI as HalWIFI},
};

cfg_select! {
    feature = "esp32" => {
        use esp_hal::peripherals::DPORT as SYSCON;
    }
    feature = "esp32s2" => {

        use esp_hal::peripherals::SYSCON;
    }
    feature = "esp32s3" => {
        use esp_hal::peripherals::APB_CTRL as SYSCON;
    }
}

#[cfg(feature = "vendor-phy")]
use esp_phy::{PhyInitGuard, enable_phy};
// The open adapter provides the same call-site shape (`enable_phy()` plus a
// guard type), so the driver code below stays provider-agnostic. The
// The `not(vendor-phy)` guard keeps the mutual-exclusion error in lib.rs.
#[cfg(all(feature = "open-phy", not(feature = "vendor-phy")))]
use crate::phy_adapter::{OpenPhyGuard as PhyInitGuard, enable_phy};
use macro_bits::{bit, check_bit};

#[cfg(not(feature = "esp32s3"))]
use crate::ffi::{disable_wifi_agc, enable_wifi_agc};
use crate::{
    esp_pac::{Interrupt as PacInterrupt, WIFI, wifi::crypto_key_slot::KEY_VALUE},
    ffi::{hal_init, tx_pwctrl_background},
    rates::TxPhyRate,
};

/// Run a reversible sequence of functions either forward or in reverse.
///
/// If `forward` is `true`, the functions will be executed in the order in which they were passed.
/// Otherwise they'll be run in reverse order.
fn run_reversible_function_sequence<T, Iter>(functions: Iter, parameter: T, forward: bool)
where
    T: Copy,
    Iter: IntoIterator<Item = fn(T)>,
    <Iter as IntoIterator>::IntoIter: DoubleEndedIterator,
{
    let for_each_closure = |function: fn(T)| (function)(parameter);

    let function_iter = functions.into_iter();
    if forward {
        function_iter.for_each(for_each_closure);
    } else {
        function_iter.rev().for_each(for_each_closure);
    }
}

/// Xtensa memory barrier for MMIO ordering.
///
/// MMIO code issues `memw` before volatile MMIO accesses. This is a no-op on
/// non-Xtensa targets so the file can still be checked in host builds.
///
/// Applied here to the known raw-volatile MMIO pokes and the critical RX/TX handover
/// points (RX base/reload/enable, TX queue enable/clear, MAC/PWR interrupt clear,
/// and PLCP0/PLCP1 for the DMA address and rate class). `set_plcp2`, `set_duration`
/// and `set_ht_parameters` do not issue their own `memw`; the TX handover is covered
/// by the `memw` in `set_tx_queue_status` before the slot is enabled. Other PAC MMIO
/// accesses in this file still lack systematic per-access barriers; extend this when
/// touching those paths.
#[cfg(target_arch = "xtensa")]
#[inline(always)]
fn memw() {
    unsafe {
        core::arch::asm!("memw", options(nostack));
    }
}

#[cfg(not(target_arch = "xtensa"))]
#[inline(always)]
fn memw() {}

#[inline(always)]
/// Split a MAC address into a low [u32] and high [u16].
fn split_address(address: &[u8; 6]) -> (u32, u16) {
    let (low, high) = address.split_at(4);
    (
        u32::from_ne_bytes(low.try_into().unwrap()),
        u16::from_ne_bytes(high.try_into().unwrap()),
    )
}

/// Parameters for a crypto key slot.
///
/// NOTE: These values can contradict each other, unlike in the user facing API, since this API is
/// intended to only be used with great care.
pub struct KeySlotParameters {
    /// Address of the party, with which this key is shared.
    pub address: [u8; 6],
    /// The key ID.
    ///
    /// This can be in the range from 0-3. All other values will get truncated.
    pub key_id: u8,
    /// The interface using this key.
    pub interface: u8,

    // A key can be for both pairwise and group traffic, if WEP is in use.
    /// Is the key for pairwise traffic.
    pub pairwise: bool,
    /// Is the key for group traffic.
    pub group: bool,

    /// The cryptographic algorithm.
    ///
    /// The mapping can be seen in the following table:
    ///
    /// Algorithm | Number
    /// -- | --
    /// WEP | 1
    /// TKIP | 2
    /// CCMP | 3
    /// SMS4 | 4
    /// (GCMP) | 5
    pub algorithm: u8,
    /// If the algorithm is WEP, is the key 104 bits long.
    pub wep_104: bool,
}
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
/// The bank of the RX filter.
pub enum RxFilterBank {
    /// Basic Service Set Identifier (BSSID)
    Bssid,
    /// Receiver Address
    ReceiverAddress,
}
impl RxFilterBank {
    pub(crate) fn into_bits(self) -> usize {
        match self {
            Self::Bssid => 0,
            Self::ReceiverAddress => 1,
        }
    }
}
macro_rules! cause_bitmask {
    ([$($(@chip($chips:tt))? $mask:expr),*]) => {
        const {
            let mut temp = 0;
            $(
                #[allow(unused)]
                let mut condition = true;
                $(
                    condition = cfg!(any($chips));
                )?
                temp |= if condition { $mask } else { 0 };
            )*
            temp
        }
    };
    ($mask:expr) => {
        $mask
    };
}
/// Create a struct to access the cause of an interrupt.
///
/// All declared accessor functions are marked as `inline`, since they are basically just a mask
/// and a compare.
macro_rules! interrupt_cause_struct {
    ($(#[$struct_meta:meta])* $struct_name:ident => {
        $(
            $(#[$function_meta:meta])*
            $function_name:ident => $mask:tt
        ),*
    }) => {
        $(#[$struct_meta])*
        #[cfg_attr(feature = "defmt", derive(defmt::Format))]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(C)]
        pub struct $struct_name(u32);
        impl $struct_name {
            #[inline]
            /// Get the raw interrupt cause.
            pub const fn raw_cause(&self) -> u32 {
                self.0
            }
            #[inline]
            /// Is there no known cause for the interrupt.
            pub fn is_empty(&self) -> bool {
                self.0 == 0
            }
            $(
                #[inline]
                $(#[$function_meta])*
                pub fn $function_name(&self) -> bool {
                    (self.0 & cause_bitmask!($mask)) != 0
                }
            )*
        }
    };
}
interrupt_cause_struct! {
    /// Cause for the MAC interrupt.
    MacInterruptCause => {
        /// A frame was received.
        ///
        /// We don't know, what the individual bits mean, but this works.
        rx => [@chip(esp32) 0x01000024, @chip(esp32s2) 0x100020, @chip(esp32s3) 0x4000],
        /// A frame was transmitted successfully.
        tx_success => 0x80,
        /// A transmission timeout occured.
        ///
        /// We think this might have something to do with waiting for medium access.
        tx_timeout => 0x80000,
        /// A transmission collision occured.
        ///
        /// This might be caused by multiple transmissions with different ACs getting a TXOP at the
        /// same time.
        tx_collision => 0x100
    }
}
#[cfg(pwr_interrupt_present)]
interrupt_cause_struct! {
    /// Cause for the power interrupt.
    PwrInterruptCause => {
        /// A TBTT was reached or is about to be reached.
        tbtt => [@chip(esp32s2) 0x1e, @chip(esp32s3) 0x1e],
        /// The meaning of this cause is not known.
        tsf_timer => [@chip(esp32s2) 0x1e0]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
/// The different interrupts of the Wi-Fi peripheral.
pub enum WiFiInterrupt {
    /// Medium Access Control interrupt
    Mac,
    #[cfg(pwr_interrupt_present)]
    /// Low power interrupt
    Pwr,
    // With chips supporting Wi-Fi 6, there will be a BSS Color interrupt here.
}
impl From<WiFiInterrupt> for PacInterrupt {
    fn from(value: WiFiInterrupt) -> Self {
        match value {
            WiFiInterrupt::Mac => PacInterrupt::WIFI_MAC,
            #[cfg(pwr_interrupt_present)]
            WiFiInterrupt::Pwr => PacInterrupt::WIFI_PWR,
        }
    }
}
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
/// Errors that can occur with channel access.
///
/// If such an error gets raised, nothing was transmitted yet.
///
/// Unlike [MacProtocolError], this error type does not have an `Unknown` variant, as it is
/// determined through the MAC interrupt cause, which indicates both TX and RX events, so it is not
/// possible to cleanly identify an unknown TX error, as such.
pub enum ChannelAccessError {
    /// A timeout occured.
    ///
    /// This may be related to the timeout parameter.
    Timeout,
    /// A collision occured.
    ///
    /// This might be caused by internal TX queue scheduling conflicts.
    Collision,
}
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
/// Errors that can occur with the MAC protocol, like MPDU delivery.
pub enum MacProtocolError {
    /// No ACK was received within the timeout interval.
    AckTimeout,
    /// No CTS was received within the timeout interval.
    CtsTimeout,
    /// A collision occured while transmitting.
    ///
    /// The collision path is handled by the collision handler.
    Collision,
    /// The specified [ChannelAccessError] occured, while attempting to transmit the RTS.
    RtsChannelAccessError(ChannelAccessError),
    /// The key ID in the frame didn't match the one of the specified key slot.
    ///
    /// NOTE: Unverified.
    InvalidKeyId,
    /// An unknown error occured.
    Unknown {
        /// The main error field.
        error: u8,
        /// We don't really know.
        sub_error: u8,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
/// Status of the TX slot.
pub enum HardwareTxQueueStatus {
    /// The slot is currently disabled and the data in it may be invalid.
    Disabled,
    /// The data in the slot is valid, but the slot is not marked as ready yet.
    Valid,
    /// The data in the slot is valid and it is ready for transmission.
    Ready,
}
impl HardwareTxQueueStatus {
    /// Is the data in the slot valid.
    fn valid(&self) -> bool {
        *self != Self::Disabled
    }
    /// Is the slot enabled for transmission.
    fn enabled(&self) -> bool {
        *self == Self::Ready
    }
}

#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
/// Controls which control frames pass the filter.
pub struct ControlFrameFilterConfig {
    /// Control frame wrapper
    pub control_wrapper: bool,
    /// Block ACK request (BAR)
    pub block_ack_request: bool,
    /// Block ACK (BA)
    pub block_ack: bool,
    /// PS-Poll
    pub ps_poll: bool,
    /// Request-to-send (RTS)
    pub rts: bool,
    /// Clear-to-send (CTS)
    pub cts: bool,
    /// ACK
    pub ack: bool,
    /// Control frame end
    pub cf_end: bool,
    /// Control frame end and ACK
    pub cf_end_cf_ack: bool,
}
impl ControlFrameFilterConfig {
    /// Disable reception of all control frames.
    pub fn none() -> Self {
        Self::default()
    }
    /// Receive all control frames.
    pub fn all() -> Self {
        Self {
            control_wrapper: true,
            block_ack_request: true,
            block_ack: true,
            ps_poll: true,
            rts: true,
            cts: true,
            ack: true,
            cf_end: true,
            cf_end_cf_ack: true,
        }
    }
}

#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
/// The EDCA access category.
///
/// It maps the EDCA access category to the hardware TX slot number.
pub enum EdcaAccessCategory {
    /// BA-AC
    Background = 1,
    #[default]
    /// BE-AC
    BestEffort = 2,
    /// VI-AC
    Video = 3,
    /// VO-AC
    Voice = 4,
}
impl EdcaAccessCategory {
    /// The default queue used for management frames.
    pub const DEFAULT_MANAGEMENT_QUEUE: HardwareTxQueue =
        HardwareTxQueue::Edcaf(EdcaAccessCategory::Voice);

    #[inline]
    /// Get the default contention window exponent range.
    ///
    /// See 9-194 in IEEE 802.11-2024, which applies to us, as we're probably not a
    /// sensor STA and don't do OCB.
    pub const fn default_cw_exponent_range(&self) -> RangeInclusive<u8> {
        match self {
            EdcaAccessCategory::Background => 4..=10,
            EdcaAccessCategory::BestEffort => 4..=10,
            EdcaAccessCategory::Video => 3..=4,
            EdcaAccessCategory::Voice => 2..=3,
        }
    }
    #[inline]
    /// Get the IEEE 802.11 Access Category Index (ACI).
    pub const fn access_category_index(&self) -> usize {
        match *self {
            Self::Background => 1,
            Self::BestEffort => 0,
            Self::Video => 2,
            Self::Voice => 3,
        }
    }
    #[inline]
    /// Convert the Access Category Index (ACI) into our AC type.
    pub const fn from_access_category_index(access_category_index: usize) -> Option<Self> {
        Some(match access_category_index {
            1 => Self::Background,
            0 => Self::BestEffort,
            2 => Self::Video,
            3 => Self::Voice,
            _ => return None,
        })
    }
    #[inline]
    /// Get the hardware slot number.
    ///
    /// NOTE: Slots are numbered in ascending hardware address order here.
    pub const fn hardware_slot(&self) -> usize {
        *self as usize
    }
    #[inline]
    /// Get the EDCA queue from the slot number.
    ///
    /// NOTE: Slots are numbered in ascending hardware address order here.
    pub const fn from_hardware_slot(slot: usize) -> Option<Self> {
        Some(match slot {
            1 => Self::Background,
            2 => Self::BestEffort,
            3 => Self::Video,
            4 => Self::Voice,
            _ => return None,
        })
    }
}
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
/// The hardware TX queues.
///
/// Usually you want to use [EdcaAccessCategory::Voice] for non QoS traffic and management frames.
pub enum HardwareTxQueue {
    #[default]
    /// Beacon transmission.
    ///
    /// This is very likely the queue for beacon transmission. It likely bypasses all other channel
    /// access mechanisms, as beacon frames are fairly time critical.
    Beacon,
    /// Enhanced Distributed Channel Access Function
    ///
    /// This is the modified channel access function used for QoS traffic.
    Edcaf(EdcaAccessCategory),
}
impl HardwareTxQueue {
    #[inline]
    /// Get the default AIFSN for the TX queue.
    ///
    /// See 9-194 in IEEE 802.11-2024, which applies to us, as we're probably not a
    /// sensor STA and don't do OCB. The AIFSN for the beacon queue is taken from esp-wifi.
    pub const fn default_aifsn(&self) -> u8 {
        if let Self::Edcaf(edca_ac) = self {
            match *edca_ac {
                EdcaAccessCategory::Background => 7,
                EdcaAccessCategory::BestEffort => 3,
                EdcaAccessCategory::Video => 2,
                EdcaAccessCategory::Voice => 2,
            }
        } else {
            1
        }
    }
    #[inline]
    /// Get the hardware slot number.
    ///
    /// NOTE: Slots are numbered in ascending hardware address order here.
    pub const fn hardware_slot(&self) -> usize {
        match *self {
            Self::Beacon => 0,
            Self::Edcaf(access_category) => access_category.hardware_slot(),
        }
    }
    #[inline]
    /// Get the queue from the slot number.
    ///
    /// NOTE: Slots are numbered in ascending hardware address order here.
    pub const fn from_hardware_slot(slot: usize) -> Option<Self> {
        if slot == 0 {
            Some(Self::Beacon)
        } else if let Some(edca_ac) = EdcaAccessCategory::from_hardware_slot(slot) {
            Some(Self::Edcaf(edca_ac))
        } else {
            None
        }
    }
    #[inline]
    /// Is the queue an EDCA queue.
    pub const fn is_edca(&self) -> bool {
        matches!(self, Self::Edcaf(_))
    }
}
impl From<EdcaAccessCategory> for HardwareTxQueue {
    fn from(value: EdcaAccessCategory) -> Self {
        Self::Edcaf(value)
    }
}

/// The chip a helper targets.
///
/// Only ESP32 and ESP32-S3 have dedicated paths. There is no separate ESP32-S2
/// variant: [RomChip::current] selects [RomChip::Esp32] for it, which is not
/// separately verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RomChip {
    /// ESP32.
    Esp32,
    /// ESP32-S3.
    Esp32s3,
}
impl RomChip {
    /// The chip selected by the active cargo feature.
    ///
    /// The ESP32-S2 falls back to [RomChip::Esp32].
    const fn current() -> Self {
        if cfg!(feature = "esp32s3") {
            Self::Esp32s3
        } else {
            Self::Esp32
        }
    }
}

/// Snapshot of the TX queue software state used by the PLCP setup paths.
///
/// This driver has no per-queue structure for this state. All fields are
/// therefore optional: `None` means "not known". Consumer behavior for unknown
/// state is documented on each consumer:
/// [LowLevelDriver::set_plcp0] uses its ESP32 defaults and keeps current S3
/// register bits, [LowLevelDriver::set_plcp2] keeps the S3 default, and the
/// pure helpers on this type return `None`.
///
/// Bit positions follow the PLCP0/PLCP1 layout on ESP32 and
/// ESP32-S3.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TxqState {
    /// TXQ state word (`t`, `txq[0]`).
    pub state_word: Option<u32>,
    /// `txq[8]`.
    pub word_8: Option<u32>,
    /// `txq[12]` (rate byte).
    pub byte_12: Option<u8>,
    /// `txq[16]`.
    pub word_16: Option<u32>,
    /// Descriptor word at offset 20, interpreted as signed 16 bit.
    pub descriptor_word_20: Option<i16>,
}
impl TxqState {
    /// PLCP0 bit 22 condition:
    /// `desc[20] <= 0 && (t & 0xc0) != 0x80 && (txq[12] - 16) > 15`.
    pub fn plcp0_bit_22(&self) -> Option<bool> {
        match (self.state_word, self.byte_12, self.descriptor_word_20) {
            (Some(state_word), Some(byte_12), Some(descriptor_word_20)) => Some(
                descriptor_word_20 <= 0
                    && state_word & 0xc0 != 0x80
                    && byte_12.wrapping_sub(16) > 15,
            ),
            _ => None,
        }
    }
    /// PLCP0 bits 24:26, with register bit 24 as the LSB of the returned value.
    ///
    /// ESP32 writes a 3-bit field; the S3 only has the 2-bit field 24:25 and
    /// uses the same source. The value is `0` when `t & 0x402 != 0` or when
    /// `t` bit 22 is set without bit 19, `3` for `t` bit 20, `2` for `t` bit 19
    /// and `1` otherwise.
    pub fn plcp0_bits_24_26(&self) -> Option<u8> {
        let state_word = self.state_word?;
        Some(
            if state_word & 0x402 != 0
                || (state_word & (1 << 22) != 0 && state_word & (1 << 19) == 0)
            {
                0
            } else if state_word & (1 << 20) != 0 {
                0b011
            } else if state_word & (1 << 19) != 0 {
                0b010
            } else {
                0b001
            },
        )
    }
    /// PLCP0 bit 27 = `t` bit 8.
    ///
    /// Both chips use this mapping; there is no chip-specific swap.
    pub fn esp32_plcp0_bit_27(&self) -> Option<bool> {
        self.state_word.map(|state_word| state_word & (1 << 8) != 0)
    }
    /// PLCP0 bit 28 = `t` bit 9 (same call sites as [Self::esp32_plcp0_bit_27]).
    pub fn esp32_plcp0_bit_28(&self) -> Option<bool> {
        self.state_word.map(|state_word| state_word & (1 << 9) != 0)
    }
    /// S3 PLCP0 bit 27 = `t` bit 8; identical to [Self::esp32_plcp0_bit_27].
    pub fn s3_plcp0_bit_27(&self) -> Option<bool> {
        self.state_word.map(|state_word| state_word & (1 << 8) != 0)
    }
    /// S3 PLCP0 bit 28 = `t` bit 9; identical to [Self::esp32_plcp0_bit_28].
    pub fn s3_plcp0_bit_28(&self) -> Option<bool> {
        self.state_word.map(|state_word| state_word & (1 << 9) != 0)
    }
    /// ESP32 PLCP1 bit 28 = `t` bit 14 && `txq[8]` bit 15.
    pub fn esp32_plcp1_bit_28(&self) -> Option<bool> {
        match (self.state_word, self.word_8) {
            (Some(state_word), Some(word_8)) => {
                Some(state_word & (1 << 14) != 0 && word_8 & (1 << 15) != 0)
            }
            _ => None,
        }
    }
    /// S3 `PLCP1_EXT` bit 19 = `txq[16]` bit 19.
    pub fn s3_plcp1_ext_bit_19(&self) -> Option<bool> {
        self.word_16.map(|word_16| word_16 & (1 << 19) != 0)
    }
    /// HT table path = `t` bit 22 (both chips).
    pub fn ht_table_path(&self) -> Option<bool> {
        self.state_word
            .map(|state_word| state_word & (1 << 22) != 0)
    }
    /// HT_SIG bit 7 from the TXQ state and the descriptor flag.
    ///
    /// The ESP32 ORs the descriptor byte-130 flag (`value in {4, 5}`) with
    /// `t` bit 14 ∧ `txq[8]` bit 15. The S3 only uses the descriptor flag,
    /// so [RomChip::Esp32s3] ignores the TXQ term.
    ///
    /// The ESP32-S2 uses the ESP32 combination (not separately verified).
    pub fn ht_flag_7(&self, ht: &HtState, chip: RomChip) -> Option<bool> {
        let descriptor_flag = ht.descriptor_flag();
        if chip == RomChip::Esp32s3 {
            return descriptor_flag;
        }
        let txq_flag = match (self.state_word, self.word_8) {
            (Some(state_word), Some(word_8)) => {
                Some(state_word & (1 << 14) != 0 && word_8 & (1 << 15) != 0)
            }
            _ => None,
        };
        match (descriptor_flag, txq_flag) {
            (Some(descriptor_flag), Some(txq_flag)) => Some(descriptor_flag || txq_flag),
            (Some(true), None) | (None, Some(true)) => Some(true),
            _ => None,
        }
    }
    /// S3 PLCP2 bit 4 = `txq[16] & 0xf000 == 0x1000`.
    ///
    /// The S3 PLCP2 update always read-modify-writes this bit: it
    /// sets it for `0x1000` and clears it otherwise. `None` (unknown
    /// `txq[16]`) is returned as-is; the driver keeps the default "set" value
    /// for that case (see [LowLevelDriver::set_plcp2]).
    pub fn s3_plcp2_bit_4(&self) -> Option<bool> {
        self.word_16.map(|word_16| word_16 & 0xf000 == 0x1000)
    }
}

/// HT rate-table entry used by [LowLevelDriver::set_ht_parameters].
///
/// These are the bytes/word of the rate-table entry selected by
/// `txq[16]` bits 20:23. This driver has no rate table, so callers that know the
/// values can pass them to reproduce the table path.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HtTableState {
    /// Table byte 64 (only bits 0:1 are used).
    pub flags_64: u8,
    /// Table byte 65 (only bits 0:1 are used).
    pub flags_65: u8,
    /// Table word 68.
    pub word_68: u32,
}

/// HT-specific state for [LowLevelDriver::set_ht_parameters].
///
/// Like [TxqState], every field is optional and `None` leaves the corresponding
/// default behavior in place.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HtState {
    /// Byte 130 of the pointer at descriptor offset 36, if known.
    ///
    /// HT_SIG bit 7 is set when this byte is 4 or 5.
    pub descriptor_36_byte_130: Option<u8>,
    /// Rate-table entry, if known.
    pub table: Option<HtTableState>,
}
impl HtState {
    /// HT_SIG bit 7 source from descriptor byte 130 (`value in {4, 5}`).
    pub fn descriptor_flag(&self) -> Option<bool> {
        self.descriptor_36_byte_130
            .map(|value| value.wrapping_sub(4) < 2)
    }
}

/// TXOP fields of PLCP2.
///
/// They come from queue words `[queue+28]`/`[queue+29]`; their meaning is
/// unconfirmed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Plcp2Txop {
    /// Bits 27:24.
    pub bits_27_24: u8,
    /// Bits 29:28.
    pub bits_29_28: u8,
}

/// Derive the 12-bit medium timeout for a specific chip from the remaining MSDU
/// lifetime.
///
/// The CONFIG timeout field is computed in `lmacSetTxFrame`; on the ESP32 the
/// 12-bit register mask applies on ESP32; on the S3 it is
/// part of the shift:
///
/// - ESP32: `10` by default; in the lifetime underflow branch
///   `max(remaining >> 10, 1)`, then truncated to 12 bits (no saturation).
/// - ESP32-S3: `10` by default; in the underflow branch
///   `(remaining >> 10) & 0xfff`, without the minimum. The mesh path clamps to
///   the lifetime first (`minu`) and masks the unshifted value; this driver has
///   no mesh support, so it is not modelled here.
///
/// The formula is only used in that underflow branch; otherwise the default
/// `10` is kept. This implementation has no separate underflow input: every
/// `Some(remaining)` is treated as the underflow case and passed through the
/// chip formula, so a `Some` value that would not underflow yields a derived
/// timeout instead of `10`.
///
/// `None` means the lifetime is unknown and yields the default `10`.
pub const fn medium_timeout_for(chip: RomChip, remaining: Option<u32>) -> u16 {
    match remaining {
        None => 10,
        Some(remaining) => {
            let timeout = remaining >> 10;
            match chip {
                RomChip::Esp32 => {
                    let timeout = if timeout < 1 { 1 } else { timeout };
                    (timeout & 0xfff) as u16
                }
                RomChip::Esp32s3 => (timeout & 0xfff) as u16,
            }
        }
    }
}

/// Derive the 12-bit medium timeout from the remaining MSDU lifetime.
///
/// This is [medium_timeout_for] with the chip selected by the active cargo
/// feature. The ESP32-S2 uses the ESP32 formula (not separately verified).
pub const fn medium_timeout(remaining: Option<u32>) -> u16 {
    medium_timeout_for(RomChip::current(), remaining)
}

/// The number of "interfaces" supported by the hardware.
pub const INTERFACE_COUNT: usize = 4;

/// The number of key slots the hardware has.
pub const KEY_SLOT_COUNT: usize = 25;

#[cfg(feature = "esp32")]
static MAC_TIME_OFFSET: portable_atomic::AtomicU64 = portable_atomic::AtomicU64::new(0);

#[cfg(feature = "esp32")]
/// Compose the ESP32 PLCP0 word for [LowLevelDriver::set_plcp0].
///
/// PLCP0 layout: bits 0:19 are the DMA address, bit 21 is always
/// set, bit 20 and bits 22:29 are cleared, and bits 22, 24:26, 27, 28 are then
/// written from the [TxqState]. Bits 30:31 (slot valid/enabled) are
/// preserved; the sequence that clears them relies on the queue being enabled
/// afterwards (see [LowLevelDriver::set_tx_queue_status]).
///
/// Unknown TXQ fields use the defaults: bit 22 = 0, bits 24:26 =
/// `wait_for_ack` (only bit 24), bit 27 = `enable_rts`, bit 28 = 0.
fn esp32_plcp0_word(
    current: u32,
    dma_addr: u32,
    wait_for_ack: bool,
    enable_rts: bool,
    txq: TxqState,
) -> u32 {
    let bit_22 = txq.plcp0_bit_22().unwrap_or(false);
    let bits_24_26 = txq.plcp0_bits_24_26().unwrap_or(u8::from(wait_for_ack));
    let bit_27 = txq.esp32_plcp0_bit_27().unwrap_or(enable_rts);
    let bit_28 = txq.esp32_plcp0_bit_28().unwrap_or(false);
    let clear =
        (1 << 20) | (1 << 22) | (1 << 23) | (0b111 << 24) | (1 << 27) | (1 << 28) | (1 << 29);
    let bits = (current & !clear)
        | (1 << 21)
        | (u32::from(bit_22) << 22)
        | (u32::from(bits_24_26) << 24)
        | (u32::from(bit_27) << 27)
        | (u32::from(bit_28) << 28);
    (bits & !0x000f_ffff) | (dma_addr & 0x000f_ffff)
}

#[cfg(feature = "esp32s3")]
/// Compose the S3 PLCP0 word for [LowLevelDriver::set_plcp0].
///
/// PLCP0 layout: bits 0:19 are the DMA address, bit 20 is cleared
/// and bit 21 is set. Bit 22, bits 24:25, bit 27 and bit 28 are read from the
/// [TxqState]; unknown fields keep the current register contents. Bits
/// 30:31 are preserved like on the ESP32.
fn s3_plcp0_word(current: u32, dma_addr: u32, txq: TxqState) -> u32 {
    let mut bits = (current & !(1 << 20)) | (1 << 21);
    if let Some(bit_22) = txq.plcp0_bit_22() {
        bits = (bits & !(1 << 22)) | (u32::from(bit_22) << 22);
    }
    if let Some(value) = txq.plcp0_bits_24_26() {
        bits = (bits & !(0b11 << 24)) | (u32::from(value & 0b11) << 24);
    }
    if let Some(bit_27) = txq.s3_plcp0_bit_27() {
        bits = (bits & !(1 << 27)) | (u32::from(bit_27) << 27);
    }
    if let Some(bit_28) = txq.s3_plcp0_bit_28() {
        bits = (bits & !(1 << 28)) | (u32::from(bit_28) << 28);
    }
    (bits & !0x000f_ffff) | (dma_addr & 0x000f_ffff)
}

/// Low level driver for the Wi-Fi peripheral.
///
/// This is intended as an intermediary layer between the user facing API and the hardware, to make
/// driver maintenance easier.
///
/// # Implementation specifics
/// ## TX
/// ### Slot Numbering
/// The hardware has 5 TX slots. Our hardware slot numbering follows the
/// hardware/PAC layout in ascending address order: slot 0 = Beacon, 1 =
/// Background, 2 = Best Effort, 3 = Video, 4 = Voice. The TX completion
/// interrupt register reports slots in descending order (see
/// [LowLevelDriver::process_tx_status]).
///
/// # Safety
/// Pretty much all of the functions on this must be used with extreme caution, as the intention is
/// not to provide a fool proof API for the user, but a thin abstraction over the hardware, to make
/// development of the user facing API easier. A lot of the private functions do not take `&self`
/// as a parameter, as they must also be callable during initialization and aren't intended for
/// direct use anyways. Always pay close attention to their respective docs.
///
/// # Panics
/// A lot of the functions, that can panic, will do so under similar conditions, so the docs are
/// shared. When an index (i.e. key slot or interface) is provided, it is expected, that the input
/// is within the valid range. If it is not, the function will panic.
pub struct LowLevelDriver {
    /// Prevents the PHY from being disabled, while the driver is running.
    ///
    /// Under `vendor-phy` this is the provider's `PhyInitGuard`; under
    /// `open-phy` it is the adapter's `OpenPhyGuard` token, while the real
    /// `esp-phy-open` guard lives in the adapter registry.
    #[cfg(any(feature = "vendor-phy", feature = "open-phy"))]
    _phy_init_guard: Option<PhyInitGuard<'static>>,
}
impl LowLevelDriver {
    /// Get the PAC Wi-Fi peripheral.
    ///
    /// # Safety
    /// This is only intended to be used for debugging and development purposes. The ways you can
    /// shoot yourself in the foot, by accessing the peripheral directly, are way too many to list.
    /// Using this should be a last resort and only be done, if you know what you're doing.
    pub unsafe fn regs() -> WIFI {
        Self::regs_internal()
    }
    /// Get the PAC Wi-Fi peripheral.
    ///
    /// Internal accessor for the PAC Wi-Fi peripheral.
    pub(crate) fn regs_internal() -> WIFI {
        unsafe { WIFI::steal() }
    }
    /// Create a new [LowLevelDriver].
    pub fn new(_wifi: esp_hal::peripherals::WIFI<'_>) -> Self {
        // The reason we first create the struct an then initialize it, is so that we can access
        // methods during init.
        unsafe {
            Self {
                #[cfg(any(feature = "vendor-phy", feature = "open-phy"))]
                _phy_init_guard: None,
            }
            .init()
        }
    }

    // Initialization

    /// Set the power and reset status of the Wi-Fi peripheral module.
    ///
    /// # Safety
    /// Enabling or disabling the Wi-Fi PD, outside of init or deinit, breaks a lot of assumptions
    /// other code makes, so take great care.
    unsafe fn set_module_status(&self, enable_module: bool) {
        // For newer chips, we also have to handle the reset of the RF modules.
        run_reversible_function_sequence(
            [
                // Enable or disable forced power down
                |power_down| {
                    LPWR::regs()
                        .dig_pwc()
                        .modify(|_, w| w.wifi_force_pd().bit(power_down));
                },
                // Enable or disable isolation
                |isolate| {
                    LPWR::regs()
                        .dig_iso()
                        .modify(|_, w| w.wifi_force_iso().bit(isolate));
                },
            ],
            !enable_module,
            enable_module,
        );
    }
    /// Perform a full MAC reset.
    ///
    /// # Safety
    /// This will basically reset all state of the MAC to its defaults. Therefore it may also break
    /// assumptions made by some pieces of code.
    unsafe fn reset_mac(&self) {
        // Perform a full reset of the Wi-Fi module.
        cfg_select! {
            any(feature = "esp32", feature = "esp32s2", feature = "esp32s3") => {
                let syscon = SYSCON::regs();
                syscon.wifi_rst_en().modify(|_, w| w.mac_rst().set_bit());
                syscon.wifi_rst_en().modify(|_, w| w.mac_rst().clear_bit());
            }
            _ => compile_error!("Adjust this for a new chip.")
        }
        // NOTE: coex_bt_high_prio would usually be here

        // Disable RX
        unsafe {
            Self::set_rx_enable(false);
        }
    }
    /// Initialize or deinitialize the MAC.
    ///
    /// If `initialized` is `true`, the MAC will be initialized, and vice versa.
    /// # Safety
    /// We don't really know, what exactly this does, so we only call it, where the closed source
    /// driver would.
    unsafe fn set_mac_state(&self, initialized: bool) {
        // The PAC does not model these registers; the raw sequence is kept here.
        cfg_select! {
            feature = "esp32" => {
                const MAC_INIT_MASK: u32 = 0xffffe800;
                const MAC_READY_MASK: u32 = 0x2000;
            }
            any(feature = "esp32s2", feature = "esp32s3") => {
                // S3 MAC+0xca0 clock/mask bit.
                const MAC_INIT_MASK: u32 = 0xff00efff;
                const MAC_READY_MASK: u32 = 0x6000;
            }
            _ => {
                compile_error!("The MAC init mask may have to be updated for different chips.");
            }
        }
        let wifi = Self::regs_internal();
        let ctrl = wifi.ctrl();
        // S2 and S3 also wait for the MAC before requesting deinitialization.
        if !initialized && cfg!(any(feature = "esp32s2", feature = "esp32s3")) {
            while ctrl.read().bits() & MAC_READY_MASK != 0 {}
        }
        // On init, clear the bits selected by MAC_INIT_MASK. On deinit, set
        // those bits again.
        ctrl.modify(|r, w| unsafe {
            w.bits(if initialized {
                r.bits() & MAC_INIT_MASK
            } else {
                r.bits() | !MAC_INIT_MASK
            })
        });

        if !initialized {
            #[cfg(feature = "esp32s3")]
            esp_hal::delay::Delay::new().delay_micros(20);
            // ESP32 deinit: 32 µs before polling, 2 µs per iteration,
            // counter incremented before the delay, unbounded polling.
            #[cfg(feature = "esp32")]
            esp_hal::delay::Delay::new().delay_micros(32);
            #[cfg(feature = "esp32")]
            let mut deinit_counter: u32 = 0;
            while ctrl.read().bits() & MAC_READY_MASK != 0 {
                // At 0x4e20 iterations: log, poke bit 17 of the Force-TXRAME-ACK
                // register (not modeled in the PAC) under mask `0xfffcffff`, log
                // the read-back, poke back under the same mask, reset the counter
                // to 0, log again. `wifi_log` calls are mapped to `error!`.
                #[cfg(feature = "esp32")]
                if deinit_counter == 0x4e20 {
                    error!("mac deinit fail, txing can't stop");
                    const FORCE_TXFRAME_ACK_ADDR: u32 = 0x3ff7_3c58;
                    let reg = FORCE_TXFRAME_ACK_ADDR as *mut u32;
                    memw();
                    let value = unsafe { (reg.read_volatile() & 0xfffc_ffff) | (1 << 17) };
                    memw();
                    unsafe { reg.write_volatile(value) };
                    memw();
                    let value = unsafe { reg.read_volatile() };
                    error!(
                        "Force TXRAME ACK(0x{:08x})=0x{:08x}",
                        FORCE_TXFRAME_ACK_ADDR, value
                    );
                    memw();
                    let value = unsafe { reg.read_volatile() & 0xfffc_ffff };
                    memw();
                    unsafe { reg.write_volatile(value) };
                    deinit_counter = 0;
                    memw();
                    let value = unsafe { reg.read_volatile() };
                    error!(
                        "Force TXRAME ACK(0x{:08x})=0x{:08x}",
                        FORCE_TXFRAME_ACK_ADDR, value
                    );
                }
                #[cfg(feature = "esp32")]
                {
                    deinit_counter = deinit_counter.wrapping_add(1);
                    esp_hal::delay::Delay::new().delay_micros(2);
                }
            }
            #[cfg(feature = "esp32s3")]
            esp_hal::delay::Delay::new().delay_micros(5);
        }
    }
    #[inline]
    /// Setup relevant blocks of the MAC.
    ///
    /// # Safety
    /// This should only be called during init.
    unsafe fn setup_mac(&self) {
        // We call the proprietary blob here, to do some init for us. In the long term, this will
        // be moved to open source code. In the meantime, we do the init, that we already understand a
        // second time in open source code, which should have no bad effects.
        unsafe {
            hal_init();
        }

        // Open source setup code
        self.setup_filtering();
        self.setup_crypto();
    }
    /// Initialize the hardware.
    ///
    /// As modem sleep is currently unimplemented, this does a full initialization.
    ///
    /// This includes:
    /// - Enabling the Wi-Fi power domain and modem clock
    /// - Initializing the PHY
    /// - Initializing the MAC
    /// - Setting up basic hardware functionality, like the MAC RX filters and crypto.
    ///
    /// What it doesn't do:
    /// - Enabling RX and setting up the DMA list
    /// - Setting any addresses
    /// - Setting an interrupt handler
    ///
    /// # Safety
    /// At the moment, this is only intended to be called upon initializing the low level driver.
    /// Reinitialization and partial PHY calibration are NOT handled at all. The effects of calling
    /// this multiple times are unknown.
    // Only the impossible "no provider" configuration (compile_error in lib.rs) leaves `mut` unused.
    #[cfg_attr(
        not(any(feature = "vendor-phy", feature = "open-phy")),
        allow(unused_mut)
    )]
    unsafe fn init(mut self) -> Self {
        // S3: the linker script owns the `g_osi_funcs_p` symbol; install our
        // OSI table pointer there before any PHY/PP code runs.
        #[cfg(all(osi_funcs_required, esp32s3))]
        unsafe {
            crate::ffi::install_osi_funcs();
        }
        // Enable the power domain.
        unsafe {
            self.set_module_status(true);
        }
        #[cfg(all(feature = "vendor-phy", esp32))]
        esp_phy::set_mac_time_update_cb(|duration| {
            let _ = MAC_TIME_OFFSET
                .fetch_add(duration.as_micros(), core::sync::atomic::Ordering::Relaxed);
        });
        // Enable the modem clock.
        let (enable_mask, clear_mask) = cfg_select! {
            feature = "esp32" => (0x00000406, 0),
            feature = "esp32s2" => (0x000007cf, 0),
            // Same APB_CTRL sequence as esp-radio's ESP32-S3 init_clocks.
            feature = "esp32s3" => (0x00fb9fcf, (1 << 5) | (1 << 12) | (1 << 13)),
            _ => compile_error!("If you're adding a new chip, you have to adjust the modem clock enable mask.")
        };
        SYSCON::regs()
            .wifi_clk_en()
            .modify(|r, w| unsafe { w.bits((r.bits() & !clear_mask) | enable_mask) });
        // Initialize the PHY (the provider facade or the open adapter).
        #[cfg(feature = "vendor-phy")]
        {
            self._phy_init_guard = Some(enable_phy());
        }
        // SAFETY: the modem clock and power domain were enabled above and this
        // runs during `LowLevelDriver` init on the PHY's execution context.
        #[cfg(all(feature = "open-phy", not(feature = "vendor-phy")))]
        {
            self._phy_init_guard = Some(unsafe { enable_phy() });
        }
        unsafe {
            self.reset_mac();
            // On S3, setup_mac then performs the separate reset handshake via hal_init.
            self.set_mac_state(true);
            self.setup_mac();
        }
        self
    }

    // Interrupt handling

    #[inline(always)]
    /// Get and clear the MAC interrupt cause.
    ///
    /// # Safety
    /// This is expected to be called ONLY from the MAC interrupt handler.
    pub unsafe fn get_and_clear_mac_interrupt_cause() -> MacInterruptCause {
        // The interrupt handler issues `memw` before the status read;
        // `clr_event` issues `memw` before the clear store. ESP32 additionally
        // issues a trailing `memw` after the store, which S3 omits; keep it on
        // all chips as a harmless barrier matching the ESP32 ordering.
        memw();
        let cause = Self::regs_internal()
            .mac_interrupt()
            .wifi_int_status()
            .read()
            .bits();
        memw();
        Self::regs_internal()
            .mac_interrupt()
            .wifi_int_clear()
            .write(|w| unsafe { w.bits(cause) });
        memw();
        MacInterruptCause(cause)
    }
    #[cfg(pwr_interrupt_present)]
    #[inline(always)]
    /// Get and clear the PWR interrupt cause.
    ///
    /// # Safety
    /// This is expected to be called ONLY from the MAC interrupt handler.
    pub unsafe fn get_and_clear_pwr_interrupt_cause() -> PwrInterruptCause {
        // `hal_pwr_interrupt_get_event` / `clr_event` issue `memw` before the
        // status read and before the clear store; the trailing `memw` is the
        // ESP32 MAC-interrupt ordering kept uniformly here.
        memw();
        let cause = Self::regs_internal()
            .pwr_interrupt()
            .pwr_int_status()
            .read()
            .bits();
        memw();
        Self::regs_internal()
            .pwr_interrupt()
            .pwr_int_clear()
            .write(|w| unsafe { w.bits(cause) });
        memw();
        PwrInterruptCause(cause)
    }
    /// Configure the specified interrupt.
    ///
    /// Usually all relevant interrupts are bound to the same interrupt handler and CPU interrupt.
    pub fn configure_interrupt(
        &self,
        interrupt: WiFiInterrupt,
        interrupt_handler: InterruptHandler,
    ) {
        let wifi = unsafe { HalWIFI::steal() };

        match interrupt {
            WiFiInterrupt::Mac => {
                wifi.bind_mac_interrupt(interrupt_handler);
                wifi.enable_mac_interrupt(interrupt_handler.priority());
            }
            #[cfg(pwr_interrupt_present)]
            WiFiInterrupt::Pwr => {
                wifi.bind_pwr_interrupt(interrupt_handler);
                wifi.enable_pwr_interrupt(interrupt_handler.priority());
            }
        }
    }

    // RX

    #[inline]
    /// Enable or disable the receiving of frames.
    ///
    /// # Safety
    /// Enabling RX, when the DMA list isn't setup correctly yet, may be incorrect.
    pub(crate) unsafe fn set_rx_enable(enable_rx: bool) {
        memw();
        Self::regs_internal()
            .rx_ctrl()
            .modify(|_, w| w.rx_enable().bit(enable_rx));
    }
    #[inline]
    /// Check if RX is enabled.
    ///
    /// We don't know, if this influences the RF frontend in any way.
    pub fn rx_enabled(&self) -> bool {
        Self::regs_internal().rx_ctrl().read().rx_enable().bit()
    }
    // RX DMA list control.
    //
    // These methods are called through the `&'static LowLevelDriver` stored in `DmaList`.
    // They must stay MMIO-only: they may call each other and `Self::regs_internal()`, but
    // must not touch any `self` state. That is what makes the `Send` proof in `dma_list.rs`
    // hold. `last_rx_descriptor` additionally reads a raw MMIO register on ESP32-S3.
    /// Tell the hardware to reload the RX descriptors.
    ///
    /// This will spin, until the bit is clear again.
    pub fn reload_hw_rx_descriptors(&self) {
        let wifi = Self::regs_internal();
        let reg = wifi.rx_ctrl();

        // Start the reload.
        memw();
        reg.modify(|_, w| w.rx_descr_reload().set_bit());

        // Wait for the hardware descriptors to no longer be in reload.
        while reg.read().rx_descr_reload().bit() {}
    }
    /// Set the base descriptor.
    pub fn set_base_rx_descriptor(&self, base_descriptor: NonNull<DmaDescriptor>) {
        memw();
        Self::regs_internal()
            .rx_dma_list()
            .rx_descr_base()
            .write(|w| unsafe { w.bits(base_descriptor.expose_provenance().get() as u32) });
        self.reload_hw_rx_descriptors();
    }
    /// Reset the base descriptor.
    pub fn clear_base_rx_descriptor(&self) {
        memw();
        Self::regs_internal().rx_dma_list().rx_descr_base().reset();
        self.reload_hw_rx_descriptors();
    }
    /// Start receiving frames.
    ///
    /// This will set the provided descriptor as the base of the RX DMA list and enable RX.
    pub fn start_rx(&self, base_descriptor: NonNull<DmaDescriptor>) {
        self.set_base_rx_descriptor(base_descriptor);
        unsafe {
            Self::set_rx_enable(true);
        }
    }
    /// Stop receiving frames.
    ///
    /// This will also clear the RX DMA list.
    pub fn stop_rx(&self) {
        unsafe {
            Self::set_rx_enable(false);
        }
        self.clear_base_rx_descriptor();
    }
    /// Get the base RX descriptor.
    pub fn base_rx_descriptor(&self) -> Option<NonNull<DmaDescriptor>> {
        NonNull::new(with_exposed_provenance_mut(
            Self::regs_internal()
                .rx_dma_list()
                .rx_descr_base()
                .read()
                .bits() as usize,
        ))
    }
    /// Get the next RX descriptor.
    pub fn next_rx_descriptor(&self) -> Option<NonNull<DmaDescriptor>> {
        NonNull::new(with_exposed_provenance_mut(
            Self::regs_internal()
                .rx_dma_list()
                .rx_descr_next()
                .read()
                .bits() as usize,
        ))
    }
    /// Get the last RX descriptor.
    ///
    /// This is MMIO-only: it reads the hardware-maintained `RX_DESCR_LAST` register and, on
    /// ESP32-S3, the raw high-address register. It does not access any `self` state.
    ///
    /// The returned pointer is derived with `with_exposed_provenance_mut`: the
    /// addresses were exposed to the hardware when the base descriptor was written
    /// ([Self::set_base_rx_descriptor]), so the exposed-provenance model allows this.
    pub fn last_rx_descriptor(&self) -> Option<NonNull<DmaDescriptor>> {
        let low = Self::regs_internal()
            .rx_dma_list()
            .rx_descr_last()
            .read()
            .bits();
        #[cfg(feature = "esp32s3")]
        let low = {
            // MAC+0xc64 is modeled by the S3 PAC as RX_DESCR_HIGH, but only as
            // bits 22..29 (write view, mac_rxbuf_init; 0x3fc0_0000). The
            // read path masks 0xfff0_0000 (bits
            // 20..31, rx_ring::RX_DESCR_HIGH_MASK), which is wider than the
            // PAC field. Keep the raw volatile read intentionally and
            // combine via rx_ring::last_descriptor_from_registers.
            memw();
            // SAFETY: `RX_DESCR_HIGH` is the MMIO address of a valid 32-bit register
            // (MAC_BASE + 0xc64); the pointer is only used for this single volatile read,
            // which is side-effect free from the Rust memory model's point of view. The
            // read is intentionally raw because the PAC field is narrower than the value
            // the read path uses.
            let high = unsafe { (crate::rx_ring::RX_DESCR_HIGH as *const u32).read_volatile() };
            crate::rx_ring::last_descriptor_from_registers(low, high)
        };
        NonNull::new(with_exposed_provenance_mut(low as usize))
    }

    // RX filtering

    /// Enable or disable the specified filter.
    pub fn set_filter_enable(&self, interface: usize, filter_bank: RxFilterBank, enabled: bool) {
        Self::regs_internal()
            .filter_bank(filter_bank.into_bits())
            .mask_high(interface)
            .modify(|_, w| w.enabled().bit(enabled));
    }
    /// Check if the filter is enabled.
    pub fn filter_enabled(&self, interface: usize, filter_bank: RxFilterBank) -> bool {
        Self::regs_internal()
            .filter_bank(filter_bank.into_bits())
            .mask_high(interface)
            .read()
            .enabled()
            .bit()
    }
    /// Set the filter address for the specified interface and bank combination.
    ///
    /// This will neither enable the filter nor configure the mask.
    pub fn set_filter_address(
        &self,
        interface: usize,
        filter_bank: RxFilterBank,
        address: &[u8; 6],
    ) {
        let wifi = Self::regs_internal();
        let filter_bank = wifi.filter_bank(filter_bank.into_bits());

        let (address_low, address_high) = split_address(address);
        filter_bank
            .addr_low(interface)
            .write(|w| unsafe { w.bits(address_low) });
        filter_bank
            .addr_high(interface)
            .write(|w| unsafe { w.addr().bits(address_high) });
    }
    /// Set the filter mask for the specified interface and bank combination.
    ///
    /// This will neither enable the filter nor configure the address.
    pub fn set_filter_mask(&self, interface: usize, filter_bank: RxFilterBank, mask: &[u8; 6]) {
        let wifi = Self::regs_internal();
        let filter_bank = wifi.filter_bank(filter_bank.into_bits());

        let (mask_low, mask_high) = split_address(mask);
        filter_bank
            .mask_low(interface)
            .write(|w| unsafe { w.bits(mask_low) });
        // We need to modfiy here, since otherwise we would be clearing the enable bit, which is
        // not part of this functions job.
        filter_bank
            .mask_high(interface)
            .modify(|_, w| unsafe { w.mask().bits(mask_high) });
    }
    /// Clear a filter bank.
    ///
    /// This disables the filter. Only the enable bit
    /// is cleared; the address and mask registers keep their contents.
    pub fn clear_filter(&self, interface: usize, filter_bank: RxFilterBank) {
        Self::regs_internal()
            .filter_bank(filter_bank.into_bits())
            .mask_high(interface)
            .modify(|_, w| w.enabled().clear_bit());
    }
    /// Reset the filters for an interface.
    ///
    /// This will clear the RX and BSSID filters, as well as enabling the BSSID check and enabling
    /// filtering for unicast and multicast frames.
    pub fn reset_interface_filters(&self, interface: usize) {
        self.clear_filter(interface, RxFilterBank::ReceiverAddress);
        self.clear_filter(interface, RxFilterBank::Bssid);

        self.set_bssid_check_enable(interface, true);
        self.set_filtered_address_types(interface, true, true);
    }
    /// Set the type of addresses that should be filtered.
    ///
    /// If an address type is unfiltered, frames with RAs matching that address type will pass the
    /// filter unconditionally. Otherwise the frame will be filtered as usual.
    pub fn set_filtered_address_types(&self, interface: usize, unicast: bool, multicast: bool) {
        Self::regs_internal()
            .filter_control(interface)
            .modify(|_, w| {
                w.block_unicast()
                    .bit(unicast)
                    .block_multicast()
                    .bit(multicast)
            });
    }
    /// Configure if the BSSID should be checked for RX filtering.
    ///
    /// If the BSSID check is enabled, a frame will only pass the RX filter, if its BSSID matches
    /// the one in the filter. By default this is enabled.
    pub fn set_bssid_check_enable(&self, interface: usize, enabled: bool) {
        Self::regs_internal()
            .filter_control(interface)
            .modify(|_, w| w.bssid_check().bit(enabled));
    }
    /// Configure which control frames pass the filter.
    pub fn set_control_frame_filter(&self, interface: usize, config: &ControlFrameFilterConfig) {
        Self::regs_internal()
            .rx_ctrl_filter(interface)
            .modify(|_, w| {
                w.control_wrapper()
                    .bit(config.control_wrapper)
                    .block_ack_request()
                    .bit(config.block_ack_request)
                    .block_ack()
                    .bit(config.block_ack)
                    .ps_poll()
                    .bit(config.ps_poll)
                    .rts()
                    .bit(config.rts)
                    .cts()
                    .bit(config.cts)
                    .ack()
                    .bit(config.ack)
                    .cf_end()
                    .bit(config.cf_end)
                    .cf_end_cf_ack()
                    .bit(config.cf_end_cf_ack)
            });
    }
    /// Set the parameters for scanning mode.
    ///
    /// We don't entirely know what these parmeters mean.
    pub fn set_scanning_mode_parameters(
        &self,
        interface: usize,
        beacons: bool,
        other_frames: bool,
    ) {
        Self::regs_internal()
            .filter_control(interface)
            .modify(|_, w| {
                w.scan_mode()
                    .bit(beacons)
                    .data_and_mgmt_mode()
                    .bit(other_frames)
            });
    }
    #[inline]
    /// Setup RX filtering.
    ///
    /// This will bring the filters to a known-good state, by enabling filtering for unicast and
    /// multicast frames, filtering all control frames and enabling the BSSID check.
    fn setup_filtering(&self) {
        (0..4).for_each(|interface| {
            self.set_filtered_address_types(interface, true, true);
            self.set_control_frame_filter(interface, &ControlFrameFilterConfig::none());
            self.set_bssid_check_enable(interface, true);
        });
    }

    // TX

    /// Get raw transmission status bits.
    ///
    /// # Safety
    /// The caller must have exclusive access to the TX queue registers.
    unsafe fn raw_tx_status(tx_result: Result<(), ChannelAccessError>) -> u8 {
        let wifi = LowLevelDriver::regs_internal();
        (match tx_result {
            Ok(()) => {
                let status = wifi.txq_state().tx_complete_status().read().bits();
                // Both chips reduce the complete status to the
                // four EDCA slots; the beacon slot isn't reported here.
                status & 0xf
            }
            Err(ChannelAccessError::Timeout) => {
                wifi.txq_state().tx_error_status().read().bits() >> 0x10
            }
            Err(ChannelAccessError::Collision) => wifi.txq_state().tx_error_status().read().bits(),
        }) as u8
    }
    /// Clear slot transmission status bit.
    ///
    /// # Safety
    /// The caller must have exclusive access to the TX queue registers and
    /// pass a valid `slot`.
    unsafe fn clear_tx_slot_bit(tx_result: Result<(), ChannelAccessError>, slot: usize) {
        // S3-only: TX_COMPLETE_CLEAR implements just slots 0..3 (PAC `dim 4`);
        // beacon completions (slot 4) never arrive and indexing slot 4 would
        // panic. ESP32/S2 clear the beacon slot as usual.
        #[cfg(feature = "esp32s3")]
        if matches!(tx_result, Ok(())) && slot >= 4 {
            return;
        }
        let wifi = LowLevelDriver::regs_internal();
        memw();
        match tx_result {
            Ok(()) => wifi
                .txq_state()
                .tx_complete_clear()
                .modify(|_, w| w.slot(slot as u8).set_bit()),
            Err(ChannelAccessError::Timeout) => wifi
                .txq_state()
                .tx_error_clear()
                .modify(|_, w| w.slot_timeout(slot as u8).set_bit()),
            Err(ChannelAccessError::Collision) => wifi
                .txq_state()
                .tx_error_clear()
                .modify(|_, w| w.slot_collision(slot as u8).set_bit()),
        };
    }
    #[inline]
    /// Process a TX status.
    ///
    /// The provided closure will be called for each slot, with the [HardwareTxQueue] as a
    /// parameter.
    ///
    /// NOTE: The reason we encode the TX result using a [Result] is, so that we can reuse the
    /// [ChannelAccessError] enum in the public API.
    ///
    /// # Safety
    /// This has to be static, so that it can be called in an ISR, but it is also expected to only
    /// be called from there, since the Wi-Fi peripheral will have to be initialized there.
    pub unsafe fn process_tx_status(
        tx_result: Result<(), ChannelAccessError>,
        f: impl Fn(HardwareTxQueue),
    ) {
        let raw_status = unsafe { Self::raw_tx_status(tx_result) };
        (0..5)
            .filter(|i| check_bit!(raw_status, bit!(i)))
            .for_each(|queue| {
                // For some reason the slot numbering needs to be reversed when working with the
                // interrupt cause register.
                (f)(HardwareTxQueue::from_hardware_slot(4 - queue).unwrap());
                unsafe { Self::clear_tx_slot_bit(tx_result, queue) };
            });
    }
    #[inline]
    /// Configure the status of a TX slot.
    ///
    /// # Safety
    /// This is only expected to be called in the MAC ISR handler. For other purposes use
    /// [LowLevelDriver::start_tx_queue]
    pub unsafe fn set_tx_queue_status(queue: HardwareTxQueue, queue_status: HardwareTxQueueStatus) {
        memw();
        Self::regs_internal()
            .tx_slot_config(queue.hardware_slot())
            .plcp0()
            .modify(|_, w| {
                w.slot_valid()
                    .bit(queue_status.valid())
                    .slot_enabled()
                    .bit(queue_status.enabled())
            });
    }
    #[inline]
    /// Start transmission for a queue.
    ///
    /// Unverified: behavior if the DMA descriptor pointer is zero.
    pub fn start_tx_queue(&self, queue: HardwareTxQueue) {
        unsafe {
            Self::set_tx_queue_status(queue, HardwareTxQueueStatus::Ready);
        }
    }
    #[inline]
    /// Mark the transmission on a queue as done.
    pub fn tx_done(&self, queue: HardwareTxQueue) {
        unsafe {
            Self::set_tx_queue_status(queue, HardwareTxQueueStatus::Disabled);
        }
    }
    #[inline]
    /// Returns the result of a transmission from the perspective of the MAC protocol.
    ///
    /// NOTE: This does not indicate [ChannelAccessError]'s, as those are indicated through the
    /// interrupt events. Refer to the docs for [MacProtocolError] for the class of errors this
    /// returns.
    ///
    /// Internally this reads a register called PMD. We do not really know the meaning of that
    /// acronym, but, among other things, the register indicates MAC protocol errors.
    pub fn get_tx_mac_protocol_result(
        &self,
        queue: HardwareTxQueue,
    ) -> Result<(), MacProtocolError> {
        #[cfg(feature = "esp32s3")]
        let (error, sub_error) = {
            let pmd = Self::regs_internal().pmd(queue.hardware_slot()).read();
            (pmd.error().bits(), pmd.sub_error().bits())
        };
        #[cfg(not(feature = "esp32s3"))]
        let (error, sub_error) = {
            let pmd = Self::regs_internal()
                .pmd(queue.hardware_slot())
                .read()
                .bits();
            (((pmd >> 0xc) & 0xf) as u8, (pmd & 0xff) as u8)
        };

        match error {
            0 => Ok(()),
            // The RTS error path maps subcases 1/3/4/5 to the collision path,
            // sub 0xc0 -> `lmacEndFrameExchangeSequence`; every other value logs and
            // hangs (panic), which we report as unknown.
            1 => match sub_error {
                1 | 3 | 4 | 5 => Err(MacProtocolError::Collision),
                _ => Err(MacProtocolError::Unknown { error, sub_error }),
            },
            2 => Err(MacProtocolError::CtsTimeout),
            // the TX error path.
            4 => match sub_error {
                0 => Err(MacProtocolError::CtsTimeout),
                1 | 3 | 4 | 5 => Err(MacProtocolError::Collision),
                0xc0 => Err(MacProtocolError::InvalidKeyId),
                // Sub 2 is the ACK timeout, everything >= 6 (except 0xc0) is
                // treated like one, too.
                _ => Err(MacProtocolError::AckTimeout),
            },
            5 => Err(MacProtocolError::AckTimeout),
            // error 3 and >= 6 log and hang (panic), which we report as unknown.
            _ => Err(MacProtocolError::Unknown { error, sub_error }),
        }
    }
    #[inline]
    /// Set parameters for channel access.
    ///
    /// We aren't really sure about any of these.
    pub fn set_channel_access_parameters(
        &self,
        queue: HardwareTxQueue,
        timeout: usize,
        backoff_slots: usize,
        aifsn: usize,
    ) {
        trace!("AIFSN: {} Backoff Slots: {}", aifsn, backoff_slots);
        Self::regs_internal()
            .tx_slot_config(queue.hardware_slot())
            .config()
            .modify(|_, w| unsafe {
                w.timeout()
                    .bits(timeout as _)
                    .backoff_time()
                    .bits(backoff_slots as _)
                    .aifsn()
                    .bits(aifsn as _)
            });
    }
    #[inline]
    /// Configure the PLCP0 register for a TX queue.
    ///
    /// PLCP0: bit 21 is always set, bit 20 is
    /// always cleared, and bit 22, bits 24:26 (ESP32) / 24:25 (S3), bit 27 and
    /// bit 28 are derived from the TXQ state [TxqState]. Bit 27 = `t`
    /// bit 8 and bit 28 = `t` bit 9 on both chips. The DMA address is taken
    /// from the descriptor.
    ///
    /// Where the TXQ state is unknown (`None`), defaults are used: on the
    /// ESP32 bit 22 = 0, bits 24:26 = `wait_for_ack` (only bit 24), bit 27 =
    /// `enable_rts` and bit 28 = 0. On the S3 all state-derived bits keep
    /// their current register contents, and `wait_for_ack` / `enable_rts` are
    /// unused (the S3 PLCP0 path has no such inputs; RTS is taken
    /// from TXQ bit 8). Bits 30:31 (slot valid/enabled) are always preserved;
    /// the written word has them clear because the queue is enabled
    /// afterwards (see [LowLevelDriver::set_tx_queue_status]).
    pub fn set_plcp0(
        &self,
        queue: HardwareTxQueue,
        dma_list_item: Pin<&DmaDescriptor>,
        wait_for_ack: bool,
        enable_rts: bool,
        txq: TxqState,
    ) {
        let dma_addr = (dma_list_item.get_ref() as *const DmaDescriptor).expose_provenance() as u32;
        let wifi = Self::regs_internal();
        let plcp0 = wifi.tx_slot_config(queue.hardware_slot()).plcp0();
        memw();
        cfg_select! {
            feature = "esp32s3" => {
                let _ = (wait_for_ack, enable_rts);
                plcp0.modify(|r, w| unsafe {
                    let bits = s3_plcp0_word(r.bits(), dma_addr, txq);
                    w.bits(bits)
                });
            }
            feature = "esp32" => {
                plcp0.modify(|r, w| unsafe {
                    let bits =
                        esp32_plcp0_word(r.bits(), dma_addr, wait_for_ack, enable_rts, txq);
                    w.bits(bits)
                });
            }
            _ => {
                let _ = txq;
                plcp0.modify(|_, w| unsafe {
                    w.dma_addr().bits(dma_addr).wait_for_ack().bit(wait_for_ack)
                });
                if enable_rts {
                    // Bit 27 appears to generate malformed CTS-to-self frames.
                    plcp0.modify(|r, w| unsafe { w.bits(r.bits() | 0x0800_0000) });
                }
            }
        }
    }
    #[inline]
    /// Configure the PLCP1 register for a TX queue.
    ///
    /// The `interface` parameter is unused on S3, since the register has no
    /// confirmed interface-ID field there, and on ESP32, where
    /// PLCP1 writes bits 30:31 as 0 in its full write.
    ///
    /// ESP32 bit 28 is set only if `t` bit 14 ∧ `txq[8]` bit 15, see
    /// [TxqState::esp32_plcp1_bit_28]. With an unknown TXQ state it is 0. On
    /// the S3, `PLCP1+4` (`PLCP1_EXT`) bit 19 is a copy of `txq[16]` bit 19,
    /// see [TxqState::s3_plcp1_ext_bit_19]; it is only written when the state
    /// is known.
    pub fn set_plcp1(
        &self,
        queue: HardwareTxQueue,
        rate: TxPhyRate,
        frame_length: usize,
        interface: usize,
        key_slot: Option<u8>,
        txq: TxqState,
    ) {
        // S3-only: HT TX rates use the encoding `0x10 + mcs + 8 * sgi`
        // (enum: MCS0_LGI = 0x10, MCS0_SGI = 0x18).
        #[cfg(feature = "esp32s3")]
        let hw_rate = match rate {
            TxPhyRate::Ht(ht) => 0x10 + ht.mcs_index() + 8 * (ht.short_gi() as u8),
            _ => rate.as_hardware_rate(),
        };
        #[cfg(not(feature = "esp32s3"))]
        let hw_rate = rate.as_hardware_rate();
        let wifi = Self::regs_internal();
        let slot = queue.hardware_slot();
        memw();
        wifi.plcp1(slot).write(|w| unsafe {
            let w = w
                .len()
                .bits(frame_length as _)
                .rate()
                .bits(hw_rate)
                .is_80211_n()
                .bit(matches!(rate, TxPhyRate::Ht(_)))
                // NOTE: The default value is zero, which is a valid key slot ID.
                // This only affects a frame crafted to match key slot zero's key ID,
                // address and interface and carrying a CCMP header.
                .key_slot_id()
                .bits(key_slot.unwrap_or_default() as _);
            cfg_select! {
                feature = "esp32s3" => {
                    // S3 PLCP1 has no confirmed interface or bandwidth field.
                    let _ = interface;
                    w
                }
                feature = "esp32" => {
                    // ESP32: bits 30:31 = 0 (full write), bit 28 from the TXQ
                    // state; `interface` unused.
                    let _ = interface;
                    w.bandwidth()
                        .bit(txq.esp32_plcp1_bit_28().unwrap_or(false))
                }
                _ => {
                    let _ = txq;
                    w.interface_id().bits(interface as _).bandwidth().set_bit()
                }
            }
        });
        #[cfg(feature = "esp32s3")]
        if let Some(bit_19) = txq.s3_plcp1_ext_bit_19() {
            // PLCP1 copies txq[16] bit 19 into PLCP1+4 bit 19
            // with a full write of the bit value.
            memw();
            wifi.plcp1_ext(slot).write(|w| w.txq_bit_19().bit(bit_19));
        }
        // S3-only: PLCP1 (RMW mask `0xffffc03f`) writes a rate
        // class into PLCP2 bits 6..13: rate 0..7 -> rate << 6, rate 8..15 ->
        // 0x2c0, HT mcs 0..2 -> 0x2c0, HT mcs 3..7 -> 0x240. The class is
        // written on every path so the RMW in `set_plcp2` always replaces the
        // full field.
        #[cfg(feature = "esp32s3")]
        {
            let rate_class = match hw_rate {
                0..=7 => u32::from(hw_rate) << 6,
                8..=15 => 0x2c0,
                0x10..=0x1f if hw_rate & 0b111 < 3 => 0x2c0,
                0x10..=0x1f => 0x240,
                _ => 0,
            };
            memw();
            wifi.plcp2(slot)
                .modify(|r, w| unsafe { w.bits((r.bits() & !0x3fc0) | rate_class) });
        }
    }
    #[inline]
    /// Configure the PLCP2 register for a TX queue.
    ///
    /// PLCP2 layout:
    ///
    /// - ESP32: if `txq[16] & 0xe000 != 0` nothing is written (only a log
    ///   message). Otherwise the register is fully written with `0x20`, plus
    ///   `0x10` if `txq[16] & 0xf000 == 0x1000`.
    /// - S3: bit 4 is set or cleared depending on the same condition; all other
    ///   bits, including the rate class from [LowLevelDriver::set_plcp1], are
    ///   preserved. [Plcp2Txop] fields are only written when provided.
    ///
    /// With an unknown [TxqState] (`word_16` is `None`) the defaults are kept:
    /// the ESP32 writes `0x20`, the S3 sets bit 4. The S3 default is an
    /// assumption equivalent to `txq[16] & 0xf000 == 0x1000`; the bit is
    /// always derived from `txq[16]` and has no unknown case. It preserves the
    /// tested default path of [crate::async_driver], which passes
    /// [TxqState::default].
    pub fn set_plcp2(&self, queue: HardwareTxQueue, txq: TxqState, txop: Option<Plcp2Txop>) {
        let wifi = Self::regs_internal();
        let plcp2 = wifi.plcp2(queue.hardware_slot());
        cfg_select! {
            feature = "esp32s3" => {
                // Default for unknown txq[16]: set bit 4.
                let bit_4 = txq.s3_plcp2_bit_4().unwrap_or(true);
                plcp2.modify(|_, w| {
                    w.unknown().bit(bit_4);
                    if let Some(txop) = txop {
                        unsafe {
                            w.txop_27_24()
                                .bits(txop.bits_27_24)
                                .txop_29_28()
                                .bits(txop.bits_29_28);
                        }
                    }
                    w
                });
            }
            feature = "esp32" => {
                let _ = txop;
                let value = match txq.word_16 {
                    Some(word_16) if word_16 & 0xe000 != 0 => {
                        trace!("PLCP2 not written: TXQ state bits 13:15 are set.");
                        return;
                    }
                    Some(word_16) => {
                        0x20 | if word_16 & 0xf000 == 0x1000 { 0x10 } else { 0 }
                    }
                    None => 0x20,
                };
                plcp2.write(|w| unsafe { w.bits(value) });
            }
            _ => {
                let _ = (txq, txop);
                plcp2.write(|w| w.unknown().set_bit());
            }
        }
    }
    #[inline]
    /// Set the duration for a TX queue.
    pub fn set_duration(&self, queue: HardwareTxQueue, duration: u16) {
        cfg_select! {
            feature = "esp32s3" => {
                Self::regs_internal()
                    .duration(queue.hardware_slot())
                    .write(|w| unsafe {
                        w.duration()
                            .bits(duration)
                            .duration_copy()
                            .bits(duration)
                    });
            }
            _ => {
                let duration = duration as u32;
                Self::regs_internal()
                    .duration(queue.hardware_slot())
                    .write(|w| unsafe { w.bits(duration | (duration << 16)) });
            }
        }
    }
    #[inline]
    /// Configure the HT related registers for a TX queue.
    ///
    /// HT_SIG layout: HT_SIG bit 31 is the `rate > 23`
    /// condition, which for MCS 0..7 equals `is_short_gi`
    /// (rate = `0x10 + MCS + 8 * SGI`).
    ///
    /// The TXQ/table state is passed through [TxqState] and [HtState]:
    ///
    /// - HT_SIG bit 7 from the descriptor byte 130 flag; on the ESP32 that
    ///   flag is additionally ORed with `t` bit 14 ∧ `txq[8]` bit 15 (see
    ///   [TxqState::ht_flag_7]).
    /// - Table path (`t` bit 22): HT_SIG bits 8:23 from table word 68 and bit
    ///   27 set; without table data the length path values are kept. On the
    ///   S3 it additionally clears PLCP1 bit 29, writes
    ///   `PLCP2[22:23] = table[64] & 3` and `HT_UNKNOWN[22:23] = table[65] & 3`.
    /// - ESP32 HT_UNKNOWN in the table path: bits 16:19 from table bytes
    ///   64/65 and bit 18 if table word 68 equals the length; otherwise
    ///   `length | 5 << 16`.
    ///
    /// With the default state the standard length-path values are used.
    pub fn set_ht_parameters(
        &self,
        queue: HardwareTxQueue,
        mcs: u8,
        is_short_gi: bool,
        frame_length: usize,
        txq: TxqState,
        ht: HtState,
    ) {
        let wifi = Self::regs_internal();
        let slot = queue.hardware_slot();
        let mcs = u32::from(mcs) & 0b111;
        let length = frame_length as u32 & 0xffff;
        let table_path = txq.ht_table_path().unwrap_or(false);
        let table = if table_path { ht.table } else { None };
        let flag_7 = txq.ht_flag_7(&ht, RomChip::current()).unwrap_or(false);
        cfg_select! {
            feature = "esp32s3" => {
                // The full 32-bit table word is shifted by 8 and ORed in.
                let sig_bits = match table {
                    Some(table) => table.word_68 << 8,
                    None => length << 8,
                };
                let const_24_27 = if table_path { 0xf } else { 0x7 };
                let ht_sig = mcs
                    | sig_bits
                    | (u32::from(flag_7) << 7)
                    | (const_24_27 << 24)
                    | (u32::from(is_short_gi) << 31);
                wifi.ht_sig(slot).write(|w| unsafe { w.bits(ht_sig) });
                if table_path {
                    // The HT-SIG path clears PLCP1 bit 29 in the table path.
                    wifi.plcp1(slot)
                        .modify(|r, w| unsafe { w.bits(r.bits() & !(1 << 29)) });
                }
                // The non-table path writes 01 to bits 22..23 of both words.
                let plcp2_flags = table.map_or(1, |table| table.flags_64 & 0b11);
                wifi.plcp2(slot).modify(|r, w| unsafe {
                    w.bits((r.bits() & !(0b11 << 22)) | (u32::from(plcp2_flags) << 22))
                });
                // Clears bits 0:18 and 22:23/28:31 and stores the length, the
                // table flags and the MCS.
                let ht_unknown_flags = table.map_or(1, |table| table.flags_65 & 0b11);
                wifi.ht_unknown(slot).modify(|r, w| unsafe {
                    let mask = 0xf000_0000 | (0b11 << 22) | 0x0007_ffff;
                    w.bits(
                        (r.bits() & !mask)
                            | (mcs << 28)
                            | (u32::from(ht_unknown_flags) << 22)
                            | length,
                    )
                });
            }
            feature = "esp32" => {
                // The ESP32 reads the table value as a 16-bit word.
                let sig_field = table.map_or(length as u16, |table| table.word_68 as u16);
                let ht_sig = mcs
                    | (u32::from(sig_field) << 8)
                    | (u32::from(flag_7) << 7)
                    | (0b111 << 24)
                    | (u32::from(table_path) << 27)
                    | (u32::from(is_short_gi) << 31);
                wifi.ht_sig(slot).write(|w| unsafe { w.bits(ht_sig) });
                let ht_unknown = match table {
                    Some(table) => {
                        let flags = (((u32::from(table.flags_65) << 2) & 0xc)
                            | (u32::from(table.flags_64) & 3))
                            & 0xf;
                        let mut value = length | (flags << 16);
                        if table.word_68 == length {
                            value = (value & 0xfff3_ffff) | (1 << 18);
                        }
                        value
                    }
                    // Non-table path, also used when the table path is
                    // requested but no table data is known.
                    None => length | (5 << 16),
                };
                wifi.ht_unknown(slot)
                    .write(|w| unsafe { w.bits(ht_unknown) });
            }
            _ => {
                let _ = (txq, ht, table_path, table, flag_7);
                // ESP32-S2 fallback (not separately verified): shared HT_SIG
                // write, then HT_UNKNOWN with the raw frame length.
                let ht_sig =
                    mcs | (length << 8) | (0b111 << 24) | (u32::from(is_short_gi) << 31);
                wifi.ht_sig(slot).write(|w| unsafe { w.bits(ht_sig) });
                wifi.ht_unknown(slot)
                    .write(|w| unsafe { w.bits(frame_length as u32 | 0x50000) });
            }
        }
    }

    // Crypto

    #[inline]
    /// Initialize hardware cryptography.
    ///
    /// This is pretty much the same as `hal_crypto_init`, except we init crypto for all
    /// interfaces, not just zero and one.
    fn setup_crypto(&self) {
        // Enable crypto for all interfaces.
        (0..INTERFACE_COUNT).for_each(|interface| {
            // Writing 0x0003_0000 to the interface crypto control register
            // enables crypto for that interface.
            Self::regs_internal()
                .crypto_control()
                .interface_crypto_control(interface)
                .write(|w| unsafe { w.bits(0x0003_0000) });
        });

        // Resetting the general crypto control register effectively marks all slots as unused.
        Self::regs_internal()
            .crypto_control()
            .general_crypto_control()
            .reset();
    }
    /// Enable or disable a key slot.
    ///
    /// As soon, as the key slot is enabled, the hardware will treat the data in it as valid.
    pub fn set_key_slot_enable(&self, key_slot: usize, enabled: bool) {
        Self::regs_internal()
            .crypto_control()
            .crypto_key_slot_state()
            .modify(|_, w| w.key_slot_enable(key_slot as u8).bit(enabled));
    }
    /// Check if the key slot is enabled.
    pub fn key_slot_enabled(&self, key_slot: usize) -> bool {
        Self::regs_internal()
            .crypto_control()
            .crypto_key_slot_state()
            .read()
            .key_slot_enable(key_slot as u8)
            .bit()
    }
    /// Set the cryptographic key for the specified key slot.
    ///
    /// # Panics
    /// If `key` is longer than 32 bytes, or `key_slot` larger than 24.
    pub fn set_key(&self, key_slot: usize, key: &[u8]) {
        assert!(key.len() <= 32, "Keys can't be longer than 32 bytes.");
        let wifi = Self::regs_internal();
        let key_slot = wifi.crypto_key_slot(key_slot);

        // Let's hope the compiler is smart enough to emit no panics this way.
        let (full_key_words, remaining_key_bytes) = key.as_chunks::<4>();

        // We first write the full key words...
        for (word, key_value) in full_key_words
            .iter()
            .copied()
            .zip(key_slot.key_value_iter())
        {
            key_value.write(|w| unsafe { w.bits(u32::from_ne_bytes(word)) });
        }
        // and then the remaining bytes.
        if !remaining_key_bytes.is_empty() {
            assert!(remaining_key_bytes.len() < 4);

            let mut temp = [0u8; 4];
            temp[..remaining_key_bytes.len()].copy_from_slice(remaining_key_bytes);
            key_slot
                .key_value(full_key_words.len())
                .write(|w| unsafe { w.bits(u32::from_ne_bytes(temp)) });
        }
    }
    /// Set the key slot parameters.
    ///
    /// This will also set the 22nd bit, of the [addr_high register](crate::esp_pac::wifi::crypto_key_slot::addr_high),
    /// the purpose of which we don't really know. In the PACs, it can be found at
    /// [unknown](crate::esp_pac::wifi::crypto_key_slot::addr_high::W::unknown).
    ///
    /// The rationale behind having a single function setting all the parameters, is that it's unlikely
    /// one of these will change, while the key slot is in use. It is however possible, that the key
    /// gets changed, so that's in a separate function.
    pub fn set_key_slot_parameters(
        &self,
        key_slot: usize,
        key_slot_parameters: &KeySlotParameters,
    ) {
        let wifi = Self::regs_internal();
        let key_slot = wifi.crypto_key_slot(key_slot);
        let (address_low, address_high) = split_address(&key_slot_parameters.address);

        key_slot
            .addr_low()
            .write(|w| unsafe { w.bits(address_low) });
        key_slot.addr_high().modify(|_, w| unsafe {
            w.key_id()
                .bits(key_slot_parameters.key_id)
                .pairwise_key()
                .bit(key_slot_parameters.pairwise)
                .group_key()
                .bit(key_slot_parameters.group)
                .wep_104()
                .bit(key_slot_parameters.wep_104)
                .algorithm()
                .bits(key_slot_parameters.algorithm)
                .interface_id()
                .bits(key_slot_parameters.interface)
                .unknown()
                .set_bit()
                .addr()
                .bits(address_high)
        });
    }
    /// Clear all data from a key slot.
    ///
    /// This also disables the key slot.
    pub fn clear_key_slot(&self, key_slot: usize) {
        // Clear the enable bit before wiping the slot.
        self.set_key_slot_enable(key_slot, false);
        let wifi = Self::regs_internal();
        let key_slot = wifi.crypto_key_slot(key_slot);

        // Effectively zeroes the entire slot.
        key_slot.addr_low().reset();
        key_slot.addr_high().reset();
        key_slot.key_value_iter().for_each(KEY_VALUE::reset);
    }
    /// Set the crypto parameters for an interface.
    ///
    /// This performs the full register write using
    /// [`crate::crypto::interface_crypto_control_value`]. The `algorithm`
    /// parameter is the cipher number (1 = WEP, 2 = TKIP, 3 = CCMP, 4 = SMS4,
    /// 5 = GCMP); it selects the AEAD bit, the SMS4 bit and, with
    /// `protect_management_frames`, the PMF-disable bit.
    ///
    /// `protect_management_frames` keeps the Rust-API semantic
    /// (`PMF_DISABLE = !protect_management_frames`); on S3 PMF-disable is set
    /// unconditionally.
    ///
    /// NOTE: SMS4 (WAPI) is not currently supported, as information about it is scarce and it's
    /// not really used in practice. [LowLevelDriver::set_sms4_status] configures its global
    /// status separately.
    pub fn set_interface_crypto_parameters(
        &self,
        interface: usize,
        algorithm: u8,
        protect_management_frames: bool,
        protect_signaling_and_payload: bool,
    ) {
        Self::regs_internal()
            .crypto_control()
            .interface_crypto_control(interface)
            .write(|w| unsafe {
                w.bits(crate::crypto::interface_crypto_control_value(
                    algorithm,
                    protect_management_frames,
                    protect_signaling_and_payload,
                ))
            });
    }
    /// SMS4 set/clear masks for `general_crypto_control`: S3 bits 6:21,
    /// ESP32 bits 8:23 (`hal_crypto_enable`).
    const fn sms4_masks() -> (u32, u32) {
        #[cfg(feature = "esp32s3")]
        {
            (0x003f_ffc0, 0xffc0_003f)
        }
        #[cfg(not(feature = "esp32s3"))]
        {
            (0x00ff_ff00, 0xff00_00ff)
        }
    }
    /// Set the status of SMS4 (WAPI) encapsulation.
    ///
    /// SMS4 needs to be enabled here, if you want to use it elsewhere. Our current understanding
    /// is, that WAPI can't be used concurrently with other ciphers.
    pub fn set_sms4_status(&self, enabled: bool) {
        let (set_mask, clear_mask) = Self::sms4_masks();
        Self::regs_internal()
            .crypto_control()
            .general_crypto_control()
            .modify(|r, w| unsafe {
                w.bits(if enabled {
                    r.bits() | set_mask
                } else {
                    r.bits() & clear_mask
                })
            });
    }

    // Timing

    /// Get the offset between the system timers and the MAC timer.
    pub fn mac_time_offset() -> esp_hal::time::Duration {
        cfg_select! {
            esp32 => {
                let offset = MAC_TIME_OFFSET.load(core::sync::atomic::Ordering::Relaxed);
            }
            _ => {
                let offset = 0;
            }
        }
        esp_hal::time::Duration::from_micros(offset)
    }
    /// Get the current value of the MAC timer.
    ///
    /// # Safety
    /// This must only be called, when the Wi-Fi peripheral is initialized.
    pub unsafe fn mac_time() -> esp_hal::time::Instant {
        esp_hal::time::Instant::EPOCH
            + esp_hal::time::Duration::from_micros(
                Self::regs_internal().mac_time().read().bits() as u64
            )
            + Self::mac_time_offset()
    }

    // RF

    /// Set the radio channel.
    ///
    /// The channel number is not validated.
    pub fn set_channel(&self, channel_number: u8) {
        unsafe {
            self.set_mac_state(false);
            cfg_select! {
                nomac_channel_set => {
                    crate::ffi::chip_v7_set_chan_nomac(channel_number, 0);
                }
                _ => {
                    crate::ffi::chip_v7_set_chan(channel_number, 0);
                }
            }
            #[cfg(not(feature = "esp32s3"))]
            disable_wifi_agc();
            self.set_mac_state(true);
            #[cfg(not(feature = "esp32s3"))]
            enable_wifi_agc();
        }
    }
    /// Run TX power control.
    ///
    /// We don't really know, what this does.
    pub fn run_power_control(&self) {
        unsafe {
            tx_pwctrl_background(1, 0);
        }
    }
}

