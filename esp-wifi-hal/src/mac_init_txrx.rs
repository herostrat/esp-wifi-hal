#![cfg(feature = "esp32s3")]
#![allow(dead_code)]
//! ESP32-S3 `mac_txrx_init` register sequence, wired in `ffi.rs`.
//!
//! The body is a pure sequence of read-modify-writes in register order (no
//! calls, no plain writes); each load/store pair is one separate
//! [`MacIo::modify`] here, including consecutive RMWs on the same register
//! (each re-reads). The trait keeps reads/writes in program order. Its
//! production implementation in `ffi.rs` issues Xtensa `memw` before every
//! volatile access, matching the hardware barriers; host mocks only record the
//! trace.
//!
//! There are 29 static RMW sites; the two sites in the `+0xd8..+0xe4` loop
//! execute 4x, giving 35 dynamic RMWs.
//!
//! Register offsets are relative to `BASE`; every literal is written as
//! `BASE + offset`. Register-function names are not assigned (offsets only).

/// Register read/write access for this sequence. Callers pass absolute MAC
/// addresses (`BASE + offset`).
/// Separate from `mac_init::MacIo`; `ffi::hal_init` provides the
/// implementation.
pub(crate) trait MacIo {
    fn read(&mut self, addr: u32) -> u32;
    fn write(&mut self, addr: u32, v: u32);

    /// One read-modify-write: `read`, transform, `write` back.
    fn modify(&mut self, addr: u32, f: impl FnOnce(u32) -> u32) {
        let value = self.read(addr);
        self.write(addr, f(value));
    }
}

/// MAC base (the literals are absolute; offsets below are from it).
const BASE: u32 = 0x6003_3000;

/// `mac_txrx_init`: 29 static RMW sites, 35 dynamic executions.
pub(crate) fn sequence(io: &mut impl MacIo) {
    // +0xc6c, two separate RMWs.
    io.modify(BASE + 0xc6c, |v| v | 0x8080_a000);
    io.modify(BASE + 0xc6c, |v| v | 0x0000_0100);

    // +0xd8, +0xdc, +0xe0, +0xe4 (loop x4): set bit 6, then clear bit 5.
    for i in 0..4u32 {
        let addr = BASE + 0xd8 + 4 * i;
        io.modify(addr, |v| v | 0x40);
        io.modify(addr, |v| v & 0xffff_ffdf);
    }

    // +0xc74: set bit 3.
    io.modify(BASE + 0xc74, |v| v | 0x08);

    // +0x100..+0x10c: truncate to low 16 bits, one separate RMW per register.
    io.modify(BASE + 0x100, |v| v & 0x0000_ffff);
    io.modify(BASE + 0x104, |v| v & 0x0000_ffff);
    io.modify(BASE + 0x108, |v| v & 0x0000_ffff);
    io.modify(BASE + 0x10c, |v| v & 0x0000_ffff);

    // +0x100/+0x104: set bit 24 on both, then bit 26 on both (re-reads).
    io.modify(BASE + 0x100, |v| v | (1 << 24));
    io.modify(BASE + 0x104, |v| v | (1 << 24));
    io.modify(BASE + 0x100, |v| v | (1 << 26));
    io.modify(BASE + 0x104, |v| v | (1 << 26));

    // +0xc6c again: set bit 9.
    io.modify(BASE + 0xc6c, |v| v | 0x0000_0200);

    // +0x114: clear bits 4..7. +0x118: set bit 31, then replace
    // bits 20..27 with 27 (mask `0xf00fffff`, value `27 << 20`).
    io.modify(BASE + 0x114, |v| v & 0xffff_ff0f);
    io.modify(BASE + 0x118, |v| v | 0x8000_0000);
    io.modify(BASE + 0x118, |v| (v & 0xf00f_ffff) | (27 << 20));

    // +0xc78: set bits 0..1.
    io.modify(BASE + 0xc78, |v| v | 0x03);

    // +0xc10: replace low 12 bits with `0xf0`, then set bit 31, then
    // bit 30 (three separate RMWs). +0xc14/+0xc18: same low-12 replace.
    io.modify(BASE + 0xc10, |v| (v & 0xffff_f000) | 0xf0);
    io.modify(BASE + 0xc10, |v| v | 0x8000_0000);
    io.modify(BASE + 0xc10, |v| v | 0x4000_0000);
    io.modify(BASE + 0xc14, |v| (v & 0xffff_f000) | 0xf0);
    io.modify(BASE + 0xc18, |v| (v & 0xffff_f000) | 0xf0);

    // +0xc94: clear bits 4..7, set bit 6.
    io.modify(BASE + 0xc94, |v| (v & 0xffff_ff0f) | 0x40);

    // +0xc54: set bits 16..30, then bit 31 (two separate RMWs).
    io.modify(BASE + 0xc54, |v| v | 0x7fff_0000);
    io.modify(BASE + 0xc54, |v| v | 0x8000_0000);

    // +0xc88: clear bits 24..27. +0x2b8: set bit 1. +0x84: clear bit 31.
    io.modify(BASE + 0xc88, |v| v & 0xf0ff_ffff);
    io.modify(BASE + 0x2b8, |v| v | 0x02);
    io.modify(BASE + 0x84, |v| v & 0x7fff_ffff);
}

