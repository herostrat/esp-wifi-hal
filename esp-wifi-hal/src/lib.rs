#![cfg_attr(target_arch = "xtensa", feature(asm_experimental_arch))]
#![cfg_attr(target_arch = "xtensa", allow(unused_features))]
//! # `esp-wifi-hal`
//! An experimental driver for the Wi-Fi peripheral on ESP32-series chips.
//! The plain ESP32 and the ESP32-S2 are supported; the ESP32-S3 port is
//! experimental.
//!
//! Receiving uses a DMA descriptor list: the hardware fills descriptors and
//! raises an interrupt, [`prelude::AsyncReceive::receive`] waits for a valid
//! frame and returns a [`prelude::BorrowedBuffer`], which is re-appended to the
//! list when dropped. Transmitting uses five hardware TX slots; a queue
//! assigns a slot, the driver programs the descriptor and rate parameters and
//! waits for a completion interrupt.
//!
//! MAC address filters (virtual interfaces) handle RX filtering, TX
//! acknowledgement matching, cryptography and TSF.

#![no_std]
#![allow(unexpected_cfgs)]
#![deny(missing_docs)]

#[macro_use]
extern crate defmt_or_log;

// This fixes defmt_or_log messing with important macros used in const eval.
#[macro_use]
extern crate core;

/// Asynchronous driver implementation.
pub mod async_driver;
/// Borrowed RX buffers.
pub mod borrowed_buffer;
/// Support structures for HW crypto.
pub mod crypto;
mod dma_list;
mod ffi;
pub mod ll;
mod mac_init;
mod mac_init_rxbuf;
mod mac_init_txrx;
/// Open PHY adapter (`open-phy`): `enable_phy()`/guard seam over `esp-phy-open`.
#[cfg(feature = "open-phy")]
pub mod phy_adapter;
mod rx_ring;
/// Sniffer/promiscuous-mode MAC register slice (ESP32-S3).
pub mod sniffer;
/// Support structures for data rates.
pub use esp_wifi_rates as rates;
mod sync;

mod edca;
cfg_select! {
    feature = "esp32" => {
        use esp32 as esp_pac;
        use esp_wifi_sys_esp32 as esp_wifi_sys;
    }
    feature = "esp32s2" => {
        use esp32s2 as esp_pac;
        use esp_wifi_sys_esp32s2 as esp_wifi_sys;
    }
    feature = "esp32s3" => {
        use esp32s3 as esp_pac;
        use esp_wifi_sys_esp32s3 as esp_wifi_sys;
    }
    _ => {
        compile_error!("Adjust this for a new chip.");
    }
}

// Exactly one PHY provider. `vendor-phy` is the default and uses esp-phy;
// `open-phy` is the open alternative.
#[cfg(all(feature = "vendor-phy", feature = "open-phy"))]
compile_error!("features `vendor-phy` and `open-phy` are mutually exclusive");
#[cfg(not(any(feature = "vendor-phy", feature = "open-phy")))]
compile_error!("select exactly one PHY provider: `vendor-phy` (default) or `open-phy`");
// `libpp-stub` pulls in `esp-phy-open` and its Rust `hal_init` calls
// `esp_phy_open::all::phy_disable_low_rate()`. Combining it with
// `vendor-phy` would mix two PHY providers in one image with no defined
// symbol-resolution winner, so the combination is rejected.
// `libpp-stub` requires `open-phy` (which also implies `esp32s3`).
#[cfg(all(feature = "vendor-phy", feature = "libpp-stub"))]
compile_error!(
    "features `vendor-phy` and `libpp-stub` are mutually exclusive: `libpp-stub` requires `open-phy`"
);

cfg_select! {
    feature = "critical_section" => {
        type DefaultRawMutex = embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
    }
    _ => {
        type DefaultRawMutex = embassy_sync::blocking_mutex::raw::NoopRawMutex;
    }
}

/// Useful items to include by default.
pub mod prelude {
    pub use crate::async_driver::*;
    pub use crate::borrowed_buffer::*;
    pub use crate::crypto::*;
    pub use crate::ll::{
        ChannelAccessError, ControlFrameFilterConfig, EdcaAccessCategory, HardwareTxQueue,
        INTERFACE_COUNT, KEY_SLOT_COUNT, MacProtocolError, RxFilterBank,
    };
    pub use crate::rates::*;
    pub use crate::sync::DropGuard;
}
