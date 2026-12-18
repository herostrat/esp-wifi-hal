#![cfg(feature = "esp32s3")]
//! ESP32-S3 `hal_init` leaf register sequence, wired in `ffi.rs`.
//!
//! Mirrors the inline register operations and pure-leaf sub-calls of
//! `hal_init` in this order:
//! `pre_txrx` → `mac_txrx_init` → `filters` (with
//! the RX policy setup) → `mac_rxbuf_init` →
//! `mac_last_rxbuf_init` → `rate_autoack_init` → `phy_disable_low_rate` →
//! `low_rate_mac_writes` → `hal_crypto_init` → `hal_attenna_init` →
//! `late_inline` → `timer_update` → `pti`.
//!
//! The slow-clock calibration comes from this crate's S3 OS adapter and the
//! PTI values for events 3 and 15 from `coex_pti_get` (the active PTI is set
//! to zero). `mac_rxbuf_init` gets a zero RX ring base because RX is disabled
//! there; `start_rx` programs the real base later. The raw register offsets
//! below are relative to `BASE`.
#![allow(dead_code)]

/// Register read/write access for the S3 leaf sequence. Callers pass absolute
/// MAC addresses (`BASE + offset`).
///
/// The production implementation in `ffi.rs` pairs every volatile access
/// with the Xtensa `memw` barrier.
pub(crate) trait MacIo {
    fn read(&mut self, addr: u32) -> u32;
    fn write(&mut self, addr: u32, value: u32);

    /// One read-modify-write: `read`, transform, `write` back.
    fn modify(&mut self, addr: u32, f: impl FnOnce(u32) -> u32) {
        let value = self.read(addr);
        self.write(addr, f(value));
    }
}

/// MAC base (the literals are absolute; offsets below are from it).
const BASE: u32 = 0x6003_3000;

/// The `hal_init` leaf/inline parts only (used by standalone tests).
/// `slow_clock` is the caller-supplied RTC slow clock calibration (the
/// `g_osi_funcs_p + 0x148` result, masked to 18 bits inside
/// `hal_timer_update_by_rtc`).
pub(crate) fn leaf_sequence(io: &mut impl MacIo, slow_clock: u32) {
    pre_txrx(io);
    filters(io);
    rate_autoack_init(io);
    low_rate_mac_writes(io);
    timer_update(io, slow_clock);
}

/// Inline prologue before `mac_txrx_init`.
pub(crate) fn pre_txrx(io: &mut impl MacIo) {
    // Handshake `+0xd14` (set bit 1, poll bit 0), interrupt enable
    // `+0xc34 = 0`, pending clear `+0xc40 = 0xffffffff`.
    io.modify(BASE + 0xd14, |v| v | (1 << 1));
    while io.read(BASE + 0xd14) & 1 == 0 {}
    io.write(BASE + 0xc34, 0);
    io.write(BASE + 0xc40, 0xffff_ffff);
}

/// Four filter-mask pairs on `0xd8 + 4*i`.
/// `mac_txrx_init` runs first, then this loop.
pub(crate) fn filters(io: &mut impl MacIo) {
    for i in 0..4u32 {
        let addr = BASE + 0xd8 + 4 * i;
        io.modify(addr, |v| v | 0x5);
        io.modify(addr, |v| v & 0xffff_f6ff);
        // Arguments in `hal_init`: index = i, all three actions 0.
        rx_policy_registers(io, i, 0, 0, 0);
    }
}

/// `hal_mac_rate_autoack_init` alone, for callers that interleave a PHY call.
pub(crate) fn rate_autoack_init(io: &mut impl MacIo) {
    hal_mac_rate_autoack_init(io);
}

/// `hal_mac_disable_low_rate` MAC writes alone (the PHY call is separate).
pub(crate) fn low_rate_mac_writes(io: &mut impl MacIo) {
    hal_mac_disable_low_rate(io);
}

/// `hal_timer_update_by_rtc(1, slow_clock)` alone.
pub(crate) fn timer_update(io: &mut impl MacIo, slow_clock: u32) {
    hal_timer_update_by_rtc(io, 1, slow_clock);
}

/// Late inline block from `hal_init` (after crypto/antenna, before the timer).
pub(crate) fn late_inline(io: &mut impl MacIo) {
    io.write(BASE + 0xc34, 0x19a8_79e0);
    io.modify(BASE + 0xc6c, |v| v | (1 << 28));
    io.modify(BASE + 0x9c, |v| (v & 0xffff_ff00) | 1);
    io.modify(BASE + 0x9c, |v| (v & 0xffff_00ff) | 0x200);
    io.modify(BASE + 0x9c, |v| v | (1 << 20));
}

/// PTI block after the timer: `hal_coex_pti_init` plus the three setters.
/// `rx_ack_pti` is event 3 and `wifi_default_pti` is event 15 from
/// `coex_pti_get`; the active setter receives literal zero.
pub(crate) fn pti(io: &mut impl MacIo, rx_ack_pti: u8, wifi_default_pti: u8) {
    hal_coex_pti_init(io);
    io.modify(BASE + 0x2ac, |v| v & 0xffff_fff0);
    io.modify(BASE + 0x2ac, |v| {
        (v & 0xffff_ff0f) | (u32::from(rx_ack_pti & 0xf) << 4)
    });
    io.modify(BASE + 0x2094, |v| {
        (v & 0xffff_f0ff) | (u32::from(wifi_default_pti & 0xf) << 8)
    });
}

/// Combined late sequence for tests and callers without separate phases.
#[allow(dead_code)]
pub(crate) fn finish(io: &mut impl MacIo, rx_ack_pti: u8, wifi_default_pti: u8) {
    late_inline(io);
    pti(io, rx_ack_pti, wifi_default_pti);
}

/// Configure the RX policy for one interface index:
/// register effects for `index = 0..3`. `hal_init` passes `(i, 0, 0, 0)`.
/// The address/BSSID table is not copied; the caller must supply that data
/// for `bssid_action >= 2`.
fn rx_policy_registers(
    io: &mut impl MacIo,
    index: u32,
    filter_mode: u32,
    bssid_action: u32,
    rx_action: u32,
) {
    // Guard: indices >= 3 return immediately.
    if index >= 3 {
        return;
    }
    io.modify(BASE + 0xd8 + 4 * index, |v| {
        if filter_mode < 2 {
            v & 0xffff_feef
        } else {
            v | 0x110
        }
    });
    let bssid_bank = BASE + 0x24 + 8 * index;
    if bssid_action == 0 {
        io.modify(bssid_bank, |v| v & 0xfffe_ffff);
    } else if bssid_action == 1 {
        io.modify(bssid_bank, |v| v | (1 << 16));
    } else {
        // Factory-default BSSID source.
        set_bssid(io, index, &[0xff; 6]);
    }
    let receiver_bank = BASE + 0x64 + 8 * index;
    io.modify(receiver_bank, |v| {
        if rx_action == 0 {
            v & 0xfffe_ffff
        } else {
            v | (1 << 16)
        }
    });
}

/// Set the BSSID to the broadcast BSSID (only reached with
/// `bssid_action >= 2`; `hal_init` passes 0).
fn set_bssid(io: &mut impl MacIo, index: u32, address: &[u8; 6]) {
    let low = u32::from_le_bytes(address[..4].try_into().unwrap());
    let high = u16::from_le_bytes(address[4..].try_into().unwrap());
    let bank = BASE + 0x24 + 8 * index;
    io.modify(bank, |v| v & 0xfffe_ffff);
    io.write(BASE + 8 * index, low);
    io.modify(BASE + 4 + 8 * index, |v| {
        (v & 0xffff_0000) | u32::from(high)
    });
    io.write(BASE + 0x20 + 8 * index, u32::MAX);
    io.write(bank, 0xffff);
    io.modify(bank, |v| v | (1 << 16));
}

/// `hal_mac_rate_autoack_init`: two plain writes.
fn hal_mac_rate_autoack_init(io: &mut impl MacIo) {
    io.write(BASE + 0x418, 0);
    io.write(BASE + 0x40c, 0x1919_1919);
}

/// `hal_mac_disable_low_rate`, MAC writes only (`phy_disable_low_rate()` is
/// issued separately by `ffi.rs`).
fn hal_mac_disable_low_rate(io: &mut impl MacIo) {
    io.write(BASE + 0x410, 0x0009_0a0b);
    io.write(BASE + 0x414, 0x0005_0100);
    io.write(BASE + 0x404, 0x0009_0a0b);
    io.write(BASE + 0x408, 0x0005_0100);
}

/// `hal_crypto_init`: five plain writes, then `+0x840 |= 25`.
pub(crate) fn hal_crypto_init(io: &mut impl MacIo) {
    io.write(BASE + 0x800, 0x0003_0000);
    io.write(BASE + 0x804, 0x0003_0000);
    io.write(BASE + 0x808, 0);
    io.write(BASE + 0x80c, 0);
    io.write(BASE + 0x810, 0);
    io.modify(BASE + 0x840, |v| v | 25);
}

/// `hal_attenna_init` (the register-name spelling): three phases over
/// `+0x1314 - 0x4c*k` for `k = 0..8` -- first `&= !7` for all eight,
/// then per register `&= !8`, `|= 32`, `&= !16` -- then `+0x2a8`:
/// `&= !7`, `|= 32`.
pub(crate) fn hal_attenna_init(io: &mut impl MacIo) {
    for k in 0..8u32 {
        let addr = BASE + 0x1314 - 0x4c * k;
        io.modify(addr, |v| v & !7);
    }
    for k in 0..8u32 {
        let addr = BASE + 0x1314 - 0x4c * k;
        io.modify(addr, |v| v & !8);
        io.modify(addr, |v| v | 32);
        io.modify(addr, |v| v & !16);
    }
    io.modify(BASE + 0x2a8, |v| v & !7);
    io.modify(BASE + 0x2a8, |v| v | 32);
}

/// `hal_timer_update_by_rtc`. `flag` is truncated to a byte; the nonzero
/// path sets `+0x2024` bit 25 and stores the low 18 bits of `slow_clock` into
/// `+0x2058` bits 17..0; the zero path only clears `+0x2024` bit 25.
fn hal_timer_update_by_rtc(io: &mut impl MacIo, flag: u32, slow_clock: u32) {
    if flag & 0xff != 0 {
        io.modify(BASE + 0x2024, |v| v | (1 << 25));
        io.modify(BASE + 0x2058, |v| {
            (v & 0xfffc_0000) | (slow_clock & 0x3_ffff)
        });
    } else {
        io.modify(BASE + 0x2024, |v| v & 0xfdff_ffff);
    }
}

/// `hal_coex_pti_init`: `BASE + 0x2084`, OR 2.
fn hal_coex_pti_init(io: &mut impl MacIo) {
    io.modify(BASE + 0x2084, |v| v | 2);
}

