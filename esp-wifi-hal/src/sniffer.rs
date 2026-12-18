#![cfg(feature = "esp32s3")]
//! ESP32-S3 sniffer/promiscuous-mode MAC register operations.
//!
//! Five read-modify-write sequences on the WIFI_MAC register window:
//! `hal_sniffer_enable`/`disable` (`+0xe4`), `hal_sniffer_rx_set_promis`
//! (`+0xc34`, `+0x10c`, `+0x100`, `+0x104`),
//! `hal_sniffer_set_promis_misc_pkt` (`+0xf4`, `+0xf8`) and
//! `hal_sniffer_rx_clr_statistics` (`+0xd48`).
//!
//! Each load/store pair is a separate `MacIo::modify`, including consecutive
//! RMWs on the same register (each re-reads). Every volatile access is
//! preceded by a `memw` barrier on Xtensa. `+0xf4`, `+0xf8` and `+0xd48` are
//! unnamed registers in reserved register-map gaps; their roles are inferred
//! only.

/// MAC register window base (`WIFI_MAC`).
const BASE: u32 = 0x6003_3000;

/// `FILTER_CONTROL[3]` (register-map name). Enable/disable use bits 0..3,
/// 5..7 and 15; the register definitions name only bits 0..2 and 4/8 as
/// `BLOCK_UNICAST`, `BSSID_CHECK`, `BLOCK_MULTICAST`, `SCAN_MODE` and
/// `DATA_AND_MGMT_MODE`.
const FILTER_CONTROL_3: u32 = BASE + 0xe4;
/// Unnamed word between `FILTER_CONTROL[3]` and `RX_CTRL_FILTER[0]`.
/// Inferred role: sniffer packet-type filter.
const SNIFFER_FILTER_CFG0: u32 = BASE + 0xf4;
/// Second unnamed sniffer filter word.
const SNIFFER_FILTER_CFG1: u32 = BASE + 0xf8;
/// `RX_CTRL_FILTER[0]` (register-map name).
const RX_CTRL_FILTER_0: u32 = BASE + 0x100;
/// `RX_CTRL_FILTER[1]` (register-map name).
const RX_CTRL_FILTER_1: u32 = BASE + 0x104;
/// `RX_CTRL_FILTER[3]` (register-map name).
const RX_CTRL_FILTER_3: u32 = BASE + 0x10c;
/// `MAC_INT_ENABLE` (register-map name), the MAC interrupt mask.
const MAC_INT_ENABLE: u32 = BASE + 0xc34;
/// Unnamed register in a reserved register-map gap. Used only by
/// `hal_sniffer_rx_clr_statistics`; bit 31 is a clear strobe that this
/// implementation raises and lowers again.
const RX_STATISTICS: u32 = BASE + 0xd48;

/// Sniffer enable bit in [`FILTER_CONTROL_3`]: set by `hal_sniffer_enable`,
/// cleared by `hal_sniffer_disable`.
const FILTER_ENABLE: u32 = 1 << 15;
/// Filter bits cleared on enable and set on disable (4 separate RMWs).
const FILTER_BITS: [u32; 4] = [1, 2, 4, 8];
/// Promiscuous bits set on enable and cleared on disable (3 separate RMWs).
const PROMISC_BITS: [u32; 3] = [0x20, 0x40, 0x80];
/// Bit 2 of [`MAC_INT_ENABLE`], toggled by `hal_sniffer_rx_set_promis(0, ..)`.
const MAC_SNIFFER_INT: u32 = 1 << 2;
/// Low 16 bits of [`RX_CTRL_FILTER_3`], cleared first when modifying
/// control-frame promiscuous mode.
const RX_CTRL_LOW_16: u32 = 0x0000_ffff;
/// Re-applied to `RX_CTRL_FILTER[0/1]` when control-frame promiscuous mode is
/// turned off: bits 24 (`BLOCK_ACK_REQUEST`) and 26 (`PS_POLL`).
const RX_CTRL_DISABLE_SET: u32 = (1 << 24) | (1 << 26);
/// Bits 8..15 of [`SNIFFER_FILTER_CFG0`], set when misc packets are enabled.
const MISC_CFG0_ENABLE: u32 = 0x7800;
/// Bits 8..15 of [`SNIFFER_FILTER_CFG0`] when the config word has bit 6.
const MISC_CFG0_ALT: u32 = 0x4100;
/// Low byte written to [`SNIFFER_FILTER_CFG0`] when misc packets are enabled.
const MISC_CFG0_LOW_ENABLE: u32 = 0xf8;
/// Low byte written to both filter words when packets are disabled.
const MISC_LOW_DISABLE: u32 = 0xff;
/// Bit 14 of [`SNIFFER_FILTER_CFG1`], set when misc packets are enabled.
const MISC_CFG1_ENABLE: u32 = 1 << 14;
/// Bit 31 of [`RX_STATISTICS`], raised then lowered to clear the counters.
const RX_STATS_CLEAR: u32 = 1 << 31;

/// Register read/write access for this sequence.
///
/// Callers pass absolute addresses (`BASE + offset`) of 32-bit registers in
/// the WIFI_MAC window; implementations may rely on that. Host tests
/// implement this with a recorder; [`MacRegisters`] implements it with
/// volatile MMIO.
pub trait MacIo {
    /// Read a 32-bit MAC register.
    fn read(&mut self, addr: u32) -> u32;
    /// Write a 32-bit MAC register.
    fn write(&mut self, addr: u32, value: u32);

    /// One read-modify-write: read, transform, write back.
    fn modify(&mut self, addr: u32, f: impl FnOnce(u32) -> u32) {
        let value = self.read(addr);
        self.write(addr, f(value));
    }
}

/// Volatile access to the WIFI_MAC register window.
///
/// Only compiles on Xtensa; every access is preceded by a `memw` barrier.
#[cfg(target_arch = "xtensa")]
pub struct MacRegisters {
    _private: (),
}

#[cfg(target_arch = "xtensa")]
impl MacRegisters {
    /// Creates a register accessor.
    ///
    /// # Safety
    ///
    /// The caller must ensure that the WIFI MAC clock and reset are enabled,
    /// that it owns the MAC peripheral, that no other code accesses these
    /// registers concurrently, and that only registers of that window are
    /// passed to the returned accessor.
    pub const unsafe fn new() -> Self {
        Self { _private: () }
    }
}

#[cfg(target_arch = "xtensa")]
impl MacIo for MacRegisters {
    fn read(&mut self, addr: u32) -> u32 {
        memw();
        // SAFETY: construction guarantees exclusive access to the MAC MMIO
        // window, and the trait contract guarantees `addr` is a register in
        // it.
        unsafe { core::ptr::with_exposed_provenance_mut::<u32>(addr as usize).read_volatile() }
    }

    fn write(&mut self, addr: u32, value: u32) {
        memw();
        // SAFETY: see `read`.
        unsafe {
            core::ptr::with_exposed_provenance_mut::<u32>(addr as usize).write_volatile(value)
        }
    }
}

/// Xtensa memory barrier for MMIO ordering.
#[cfg(target_arch = "xtensa")]
#[inline(always)]
fn memw() {
    // SAFETY: `memw` only orders memory accesses and touches no registers.
    unsafe {
        core::arch::asm!("memw", options(nostack));
    }
}

/// The register group selected by the first argument of
/// `hal_sniffer_rx_set_promis`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum PromiscuousTarget {
    /// `kind = 0`: toggles bit 2 of `MAC_INT_ENABLE` (`+0xc34`); `mask` is
    /// ignored.
    MacInterrupt = 0,
    /// `kind = 1`: opens `RX_CTRL_FILTER[3]`/`[0]`/`[1]` for the control-frame
    /// types selected by `mask`.
    ControlFrames = 1,
}

impl PromiscuousTarget {
    /// Raw `kind` value passed to [`hal_sniffer_rx_set_promis`].
    pub const fn as_raw(self) -> u32 {
        self as u32
    }
}

/// `hal_sniffer_enable`: on `FILTER_CONTROL[3]`, set the enable bit, clear
/// filter bits 0..3 (one RMW each) and set promiscuous bits 5..7 (one RMW
/// each). Eight RMWs in this order.
pub fn hal_sniffer_enable(io: &mut impl MacIo) {
    io.modify(FILTER_CONTROL_3, |v| v | FILTER_ENABLE);
    for bit in FILTER_BITS {
        io.modify(FILTER_CONTROL_3, |v| v & !bit);
    }
    for bit in PROMISC_BITS {
        io.modify(FILTER_CONTROL_3, |v| v | bit);
    }
}

/// `hal_sniffer_disable`: mirror of [`hal_sniffer_enable`]. Clear the
/// enable bit, set filter bits 0..3 (one RMW each) and clear promiscuous bits
/// 5..7 (one RMW each). Eight RMWs in this order.
pub fn hal_sniffer_disable(io: &mut impl MacIo) {
    io.modify(FILTER_CONTROL_3, |v| v & !FILTER_ENABLE);
    for bit in FILTER_BITS {
        io.modify(FILTER_CONTROL_3, |v| v | bit);
    }
    for bit in PROMISC_BITS {
        io.modify(FILTER_CONTROL_3, |v| v & !bit);
    }
}

/// `hal_sniffer_rx_set_promis`: configures one promiscuous-mode target.
///
/// - Only the low byte of `enable` is examined: `0` disables, any other low
///   byte enables.
/// - `kind = 0` performs one RMW on `MAC_INT_ENABLE`: bit 2 is set when
///   enabled and cleared otherwise. `mask` is unused.
/// - `kind = 1` first truncates `RX_CTRL_FILTER[3]` to its low 16 bits. When
///   enabled it ORs `mask` into `RX_CTRL_FILTER[3]`, `[0]` and `[1]`; when
///   disabled it clears `mask` in `[0]`/`[1]` and then sets bits 24 and 26
///   there. `mask` is used in full (all 32 bits).
/// - Any other `kind` performs no access at all.
pub fn hal_sniffer_rx_set_promis(io: &mut impl MacIo, kind: u32, enable: u32, mask: u32) {
    let enable = enable & 0xff != 0;
    match kind {
        0 => io.modify(MAC_INT_ENABLE, |v| {
            (v & !MAC_SNIFFER_INT) | if enable { MAC_SNIFFER_INT } else { 0 }
        }),
        1 => {
            io.modify(RX_CTRL_FILTER_3, |v| v & RX_CTRL_LOW_16);
            if enable {
                io.modify(RX_CTRL_FILTER_3, |v| v | mask);
                io.modify(RX_CTRL_FILTER_0, |v| v | mask);
                io.modify(RX_CTRL_FILTER_1, |v| v | mask);
            } else {
                io.modify(RX_CTRL_FILTER_0, |v| v & !mask);
                io.modify(RX_CTRL_FILTER_1, |v| v & !mask);
                io.modify(RX_CTRL_FILTER_0, |v| v | RX_CTRL_DISABLE_SET);
                io.modify(RX_CTRL_FILTER_1, |v| v | RX_CTRL_DISABLE_SET);
            }
        }
        _ => {}
    }
}

/// `hal_sniffer_set_promis_misc_pkt`: enables or disables miscellaneous
/// packet promiscuous reception.
///
/// Only the low byte of `enable` is examined. On `+0xf4` bits 8..15 are
/// cleared, then:
///
/// - enabled: sets bits 11..14, replaces the low byte with
///   [`MISC_CFG0_LOW_ENABLE`], sets bit 14 and the low byte of `+0xf8`, and,
///   when bit 6 of `config` is set, replaces bits 8..15 of `+0xf4` with
///   [`MISC_CFG0_ALT`];
/// - disabled: writes the cleared word back, sets the low byte of `+0xf4`,
///   clears bits 8..15 of `+0xf8` and sets its low byte.
///
/// Other `config` bits are ignored.
pub fn hal_sniffer_set_promis_misc_pkt(io: &mut impl MacIo, enable: u32, config: u32) {
    let enable = enable & 0xff != 0;
    let cleared = io.read(SNIFFER_FILTER_CFG0) & 0xffff_00ff;
    if enable {
        io.write(SNIFFER_FILTER_CFG0, cleared | MISC_CFG0_ENABLE);
        io.modify(SNIFFER_FILTER_CFG0, |v| {
            (v & 0xffff_ff00) | MISC_CFG0_LOW_ENABLE
        });
        io.modify(SNIFFER_FILTER_CFG1, |v| {
            (v & 0xffff_00ff) | MISC_CFG1_ENABLE
        });
        io.modify(SNIFFER_FILTER_CFG1, |v| v | MISC_LOW_DISABLE);
        if config & (1 << 6) != 0 {
            io.modify(SNIFFER_FILTER_CFG0, |v| (v & 0xffff_00ff) | MISC_CFG0_ALT);
        }
    } else {
        io.write(SNIFFER_FILTER_CFG0, cleared);
        io.modify(SNIFFER_FILTER_CFG0, |v| v | MISC_LOW_DISABLE);
        io.modify(SNIFFER_FILTER_CFG1, |v| v & 0xffff_00ff);
        io.modify(SNIFFER_FILTER_CFG1, |v| v | MISC_LOW_DISABLE);
    }
}

/// `hal_sniffer_rx_clr_statistics`: raise then lower bit 31 of `+0xd48`.
pub fn hal_sniffer_rx_clr_statistics(io: &mut impl MacIo) {
    io.modify(RX_STATISTICS, |v| v | RX_STATS_CLEAR);
    io.modify(RX_STATISTICS, |v| v & !RX_STATS_CLEAR);
}

/// Facade over the sniffer register operations.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sniffer;

impl Sniffer {
    /// Creates a sniffer handle. It holds no state; all state lives in the
    /// MAC registers.
    pub const fn new() -> Self {
        Self
    }

    /// Enables the sniffer ([`hal_sniffer_enable`]).
    pub fn enable(&self, io: &mut impl MacIo) {
        hal_sniffer_enable(io);
    }

    /// Disables the sniffer ([`hal_sniffer_disable`]).
    pub fn disable(&self, io: &mut impl MacIo) {
        hal_sniffer_disable(io);
    }

    /// Programs one promiscuous target
    /// ([`hal_sniffer_rx_set_promis`]).
    pub fn set_promiscuous(
        &self,
        io: &mut impl MacIo,
        target: PromiscuousTarget,
        enable: bool,
        mask: u32,
    ) {
        hal_sniffer_rx_set_promis(io, target.as_raw(), u32::from(enable), mask);
    }

    /// Enables or disables miscellaneous packet reception
    /// ([`hal_sniffer_set_promis_misc_pkt`]).
    pub fn set_promiscuous_misc_pkt(&self, io: &mut impl MacIo, enable: bool, config: u32) {
        hal_sniffer_set_promis_misc_pkt(io, u32::from(enable), config);
    }

    /// Clears the RX statistics ([`hal_sniffer_rx_clr_statistics`]).
    pub fn clear_rx_statistics(&self, io: &mut impl MacIo) {
        hal_sniffer_rx_clr_statistics(io);
    }
}

