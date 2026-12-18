#![cfg(feature = "esp32s3")]
#![allow(dead_code)]
//! ESP32-S3 `mac_rxbuf_init` and `mac_last_rxbuf_init` sequences, wired in
//! `ffi.rs`.
//!
//! Register literals are written as `BASE + offset`; register/field names are
//! not assigned (offsets only). Neither function calls or branches: each
//! load/store pair is one separate [`MacIo::modify`], every other store is a
//! plain write, in the same order. The trait performs accesses in order; its
//! production implementation in `ffi.rs` issues Xtensa `memw` before every
//! volatile access, matching the hardware barriers.
//!
//! `mac_rxbuf_init` writes `+0x88` with the supplied `rx_dma_base`; `ffi.rs`
//! passes `0` because RX is disabled here and `start_rx` programs the real
//! ring base before enabling reception. Passing the base explicitly avoids
//! relying on a fixed DRAM location that may overlap `.data`.

/// Register read/write access for these sequences. Callers pass absolute MAC
/// addresses (`BASE + offset`).
/// Separate trait from the other `MacIo` definitions; `ffi::hal_init` provides
/// the implementation.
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

/// `mac_rxbuf_init`: four RMWs, then a plain write of `rx_dma_base` to `+0x88`.
/// See the module docs for why the DMA base is passed explicitly.
pub(crate) fn mac_rxbuf_init(io: &mut impl MacIo, rx_dma_base: u32) {
    // +0xc5c: keep bits 20..31, set 31 << 15.
    io.modify(BASE + 0xc5c, |v| (v & 0xfff0_0000) | (31 << 15));
    // +0xc60: keep bits 20..31, set 33 << 14.
    io.modify(BASE + 0xc60, |v| (v & 0xfff0_0000) | (33 << 14));
    // +0xc64: keep bits 0..19, set 255 << 22.
    io.modify(BASE + 0xc64, |v| (v & 0x000f_ffff) | (255 << 22));
    // +0x80: clear bits 0..7.
    io.modify(BASE + 0x80, |v| v & 0xffff_ff00);
    // +0x88: plain write of the supplied RX-ring DMA base.
    io.write(BASE + 0x88, rx_dma_base);
}

/// `mac_last_rxbuf_init`: eighteen plain writes, then
/// `+0x11c |= 0x3f00`, a separate re-read `+0x11c |= 0x7e`, and
/// `+0x9c |= 1 << 27` (three RMWs; 21 writes total).
pub(crate) fn mac_last_rxbuf_init(io: &mut impl MacIo) {
    io.write(BASE + 0x120, 0x0002_3006);
    io.write(BASE + 0x13c, 0x0608);
    io.write(BASE + 0x158, 0xffff);
    io.write(BASE + 0x124, 0x0002_3006);
    io.write(BASE + 0x140, 0x0808);
    io.write(BASE + 0x15c, 0xffff);
    io.write(BASE + 0x128, 0x0002_3006);
    io.write(BASE + 0x144, 0x8e88);
    io.write(BASE + 0x160, 0xffff);
    io.write(BASE + 0x12c, 0x0002_301c);
    io.write(BASE + 0x148, 0x4400_4300);
    io.write(BASE + 0x164, 0xffff_ffff);
    io.write(BASE + 0x130, 0x0002_301c);
    io.write(BASE + 0x14c, 0x4300_4400);
    io.write(BASE + 0x168, 0xffff_ffff);
    io.write(BASE + 0x134, 0x0002_3011);
    io.write(BASE + 0x150, 1);
    io.write(BASE + 0x16c, 0xff);
    // +0x11c: two separate RMWs (the second re-reads), then +0x9c bit 27.
    io.modify(BASE + 0x11c, |v| v | (63 << 8));
    io.modify(BASE + 0x11c, |v| v | 126);
    io.modify(BASE + 0x9c, |v| v | (1 << 27));
}

