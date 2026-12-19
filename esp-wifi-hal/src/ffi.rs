// These implementations are taken from esp-wifi.

use esp_hal::{clock::xtal_clock, ram};

// C-ABI coexistence exports supplied by `esp-coex-open` when the optional
// `coex-open` integration is selected (ESP32-S3 only). The default feature
// matrix keeps its `None` / no-coexistence OSI table unchanged, and the
// `coex-open` feature in `Cargo.toml` supplies the optional dependency.
// `_coex_condition_set` has no documented `esp-coex-open` counterpart and
// intentionally stays `None`.
#[cfg(all(esp32s3, feature = "coex-open"))]
unsafe extern "C" {
    fn coex_init() -> i32;
    fn coex_deinit();
    fn coex_enable() -> i32;
    fn coex_disable();
    fn coex_osi_status_get() -> u32;
    fn coex_wifi_request(event: u32, latency: u32, duration: u32) -> i32;
    fn coex_wifi_release(event: u32) -> i32;
    fn coex_wifi_channel_set(primary: u8, secondary: u8) -> i32;
    fn coex_event_duration_get(event: u32, duration: *mut u32) -> i32;
    fn coex_pti_get(event: u32, pti: *mut u8) -> i32;
    fn coex_schm_status_bit_clear(type_: u32, status: u32);
    fn coex_schm_status_bit_set(type_: u32, status: u32);
    fn coex_schm_interval_set(interval: u32) -> i32;
    fn coex_schm_interval_get() -> u32;
    fn coex_schm_curr_period_get() -> u8;
    fn coex_schm_curr_phase_get() -> *mut core::ffi::c_void;
    fn coex_schm_process_restart() -> i32;
    fn coex_osi_schm_register_cb(
        type_: i32,
        callback: Option<unsafe extern "C" fn(i32) -> i32>,
    ) -> i32;
    fn coex_register_start_cb(callback: Option<unsafe extern "C" fn() -> i32>) -> i32;
    fn coex_schm_flexible_period_set(period: u8) -> i32;
    fn coex_schm_flexible_period_get() -> u8;
    fn coex_schm_get_phase_by_idx(phase_idx: i32) -> *mut core::ffi::c_void;
}
#[cfg(all(esp32s3, feature = "coex-open"))]
use esp_coex_open as _;

// Resolve an OSI field to the `esp-coex-open` symbol only when the
// integration is selected; otherwise keep the existing `None` field.
#[cfg(all(osi_funcs_required, esp32s3, feature = "coex-open"))]
macro_rules! coex_osi_field {
    ($symbol:path) => {
        Some($symbol)
    };
}
#[cfg(all(osi_funcs_required, not(all(esp32s3, feature = "coex-open"))))]
macro_rules! coex_osi_field {
    ($symbol:path) => {
        None
    };
}

#[cfg(osi_funcs_required)]
#[ram]
static WIFI_HAL_OSI_FUNCS: crate::esp_wifi_sys::include::wifi_osi_funcs_t =
    crate::esp_wifi_sys::include::wifi_osi_funcs_t {
        _version: crate::esp_wifi_sys::include::ESP_WIFI_OS_ADAPTER_VERSION as i32,
        _env_is_chip: None,
        _set_intr: None,
        _clear_intr: None,
        _set_isr: None,
        _ints_on: None,
        _ints_off: None,
        _is_from_isr: None,
        _spin_lock_create: None,
        _spin_lock_delete: None,
        _wifi_int_disable: None,
        _wifi_int_restore: None,
        _task_yield_from_isr: None,
        _semphr_create: None,
        _semphr_delete: None,
        _semphr_take: None,
        _semphr_give: None,
        _wifi_thread_semphr_get: None,
        _mutex_create: None,
        _recursive_mutex_create: None,
        _mutex_delete: None,
        _mutex_lock: None,
        _mutex_unlock: None,
        _queue_create: None,
        _queue_delete: None,
        _queue_send: None,
        _queue_send_from_isr: None,
        _queue_send_to_back: None,
        _queue_send_to_front: None,
        _queue_recv: None,
        _queue_msg_waiting: None,
        _event_group_create: None,
        _event_group_delete: None,
        _event_group_set_bits: None,
        _event_group_clear_bits: None,
        _event_group_wait_bits: None,
        _task_create_pinned_to_core: None,
        _task_create: None,
        _task_delete: None,
        _task_delay: None,
        _task_ms_to_tick: None,
        _task_get_current_task: None,
        _task_get_max_priority: None,
        _malloc: None,
        _free: None,
        _event_post: None,
        _get_free_heap_size: None,
        _rand: None,
        _dport_access_stall_other_cpu_start_wrap: None,
        _dport_access_stall_other_cpu_end_wrap: None,
        _wifi_pm_sleep_lock_acquire: None,
        _wifi_pm_sleep_lock_release: None,
        _phy_disable: None,
        _phy_enable: None,
        _phy_update_country_info: None,
        _read_mac: None,
        _timer_arm: None,
        _timer_disarm: None,
        _timer_done: None,
        _timer_setfn: None,
        _timer_arm_us: None,
        _wifi_reset_mac: None,
        _wifi_clock_enable: None,
        _wifi_clock_disable: None,
        _wifi_rtc_enable_iso: None,
        _wifi_rtc_disable_iso: None,
        _esp_timer_get_time: None,
        _nvs_set_i8: None,
        _nvs_get_i8: None,
        _nvs_set_u8: None,
        _nvs_get_u8: None,
        _nvs_set_u16: None,
        _nvs_get_u16: None,
        _nvs_open: None,
        _nvs_close: None,
        _nvs_commit: None,
        _nvs_set_blob: None,
        _nvs_get_blob: None,
        _nvs_erase_key: None,
        _get_random: None,
        _get_time: None,
        _random: None,
        #[cfg(feature = "print-logs-from-driver")]
        _log_write: None,
        #[cfg(not(feature = "print-logs-from-driver"))]
        _log_write: None,
        #[cfg(feature = "print-logs-from-driver")]
        _log_writev: None,
        #[cfg(not(feature = "print-logs-from-driver"))]
        _log_writev: None,
        _log_timestamp: None,
        _malloc_internal: None,
        _realloc_internal: None,
        _calloc_internal: None,
        _zalloc_internal: None,
        _wifi_malloc: None,
        _wifi_realloc: None,
        _wifi_calloc: None,
        _wifi_zalloc: None,
        _wifi_create_queue: None,
        _wifi_delete_queue: None,
        _coex_init: coex_osi_field!(coex_init),
        _coex_deinit: coex_osi_field!(coex_deinit),
        _coex_enable: coex_osi_field!(coex_enable),
        _coex_disable: coex_osi_field!(coex_disable),
        _coex_status_get: coex_osi_field!(coex_osi_status_get),
        _coex_condition_set: None,
        _coex_wifi_request: coex_osi_field!(coex_wifi_request),
        _coex_wifi_release: coex_osi_field!(coex_wifi_release),
        _coex_wifi_channel_set: coex_osi_field!(coex_wifi_channel_set),
        _coex_event_duration_get: coex_osi_field!(coex_event_duration_get),
        #[cfg(not(esp32s3))]
        _coex_pti_get: None,
        #[cfg(all(esp32s3, feature = "coex-open"))]
        _coex_pti_get: Some(coex_pti_get),
        #[cfg(all(esp32s3, not(feature = "coex-open")))]
        _coex_pti_get: Some(coex_pti_get_without_coex),
        _coex_schm_status_bit_clear: coex_osi_field!(coex_schm_status_bit_clear),
        _coex_schm_status_bit_set: coex_osi_field!(coex_schm_status_bit_set),
        _coex_schm_interval_set: coex_osi_field!(coex_schm_interval_set),
        _coex_schm_interval_get: coex_osi_field!(coex_schm_interval_get),
        _coex_schm_curr_period_get: coex_osi_field!(coex_schm_curr_period_get),
        _coex_schm_curr_phase_get: coex_osi_field!(coex_schm_curr_phase_get),
        #[cfg(any(
            esp32c3, esp32c2, esp32c5, esp32c6, esp32c61, esp32h2, esp32s3, esp32s2
        ))]
        _slowclk_cal_get: Some(slowclk_cal_get),
        #[cfg(any(esp32, esp32s2))]
        _phy_common_clock_disable: None,
        #[cfg(any(esp32, esp32s2))]
        _phy_common_clock_enable: None,
        _coex_register_start_cb: coex_osi_field!(coex_register_start_cb),

        #[cfg(any(esp32c6, esp32c5, esp32c61))]
        _regdma_link_set_write_wait_content: None,
        #[cfg(any(esp32c6, esp32c5, esp32c61))]
        _sleep_retention_find_link_by_id: None,
        _coex_schm_process_restart: coex_osi_field!(coex_schm_process_restart),
        _coex_schm_register_cb: coex_osi_field!(coex_osi_schm_register_cb),

        _coex_schm_flexible_period_set: coex_osi_field!(coex_schm_flexible_period_set),
        _coex_schm_flexible_period_get: coex_osi_field!(coex_schm_flexible_period_get),
        _coex_schm_get_phase_by_idx: coex_osi_field!(coex_schm_get_phase_by_idx),

        _magic: crate::esp_wifi_sys::include::ESP_WIFI_OS_ADAPTER_MAGIC as i32,
    };

// ESP32-S2 has no linker-script `g_osi_funcs_p`; keep the pointer static as
// the symbol definition.
#[cfg(all(osi_funcs_required, not(esp32s3)))]
#[allow(non_upper_case_globals)]
#[unsafe(no_mangle)]
#[ram]
static g_osi_funcs_p: &crate::esp_wifi_sys::include::wifi_osi_funcs_t = &WIFI_HAL_OSI_FUNCS;

/// ESP32-S3 linker script pins `g_osi_funcs_p` to a fixed RAM cell, so a
/// Rust `#[no_mangle] static g_osi_funcs_p` is overridden and its initializer
/// never runs. Install our OSI table pointer into that cell before the PHY/PP
/// code dereferences it.
///
/// # Safety
/// Must run before any PHY/PP code uses the OSI table, from a single
/// execution context.
#[cfg(all(osi_funcs_required, esp32s3))]
pub(crate) unsafe fn install_osi_funcs() {
    unsafe extern "C" {
        static mut g_osi_funcs_p: *const crate::esp_wifi_sys::include::wifi_osi_funcs_t;
    }
    unsafe {
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!(g_osi_funcs_p),
            &raw const WIFI_HAL_OSI_FUNCS,
        );
    }
}

#[cfg(esp32s3)]
const _: () = {
    use crate::esp_wifi_sys::include::wifi_osi_funcs_t;
    assert!(core::mem::offset_of!(wifi_osi_funcs_t, _slowclk_cal_get) == 0x148);
    assert!(core::mem::offset_of!(wifi_osi_funcs_t, _coex_pti_get) == 0x1a8);
};

#[cfg(esp32s3)]
unsafe extern "C" {
    /// PTI table pointer in the S3 data segment, exported by the linker script.
    /// `coex_rom_data_init` points it at its table once a coexistence
    /// scheduler is initialized; until then it is NULL.
    static mut coex_pti_tab_ptr: *const u8;
}

/// Number of entries in the S3 `coex_pti_tab` (`.dram1.2`, 42 bytes).
#[cfg(any(esp32s3, test))]
const COEX_PTI_TAB_LEN: usize = 42;

/// Bounds-checked lookup in a `coex_pti_tab` of [`COEX_PTI_TAB_LEN`] entries.
///
/// Returns `None` for an event outside the table; the table is not
/// bounds-checked, but the open coexistence core returns `0x102`
/// (`ESP_ERR_INVALID_ARG`) for `event >= 42`, and this mirrors it. A NULL
/// table means that no coexistence scheduler has initialized the table
/// yet; the documented zero default is returned in that case.
///
/// # Safety
/// `table` must be null or point to at least [`COEX_PTI_TAB_LEN`] readable
/// bytes.
#[cfg(any(esp32s3, test))]
unsafe fn pti_lookup(table: *const u8, event: u32) -> Option<u8> {
    if event as usize >= COEX_PTI_TAB_LEN {
        return None;
    }
    if table.is_null() {
        return Some(0);
    }
    Some(unsafe { table.add(event as usize).read() })
}

#[cfg(esp32s3)]
#[cfg_attr(all(esp32s3, feature = "coex-open"), allow(dead_code))]
unsafe extern "C" fn coex_pti_get_without_coex(event: u32, pti: *mut u8) -> i32 {
    // Mirrors `coex_core_pti_get`: a NULL output pointer or an event
    // outside the 42-byte `coex_pti_tab` returns `0x102`; otherwise the PTI
    // table byte for `event` is written and 0 is returned. Without a
    // coexistence scheduler the table pointer stays NULL
    // (`coex_rom_data_init` never ran), so keep the documented zero default
    // in that case.
    if pti.is_null() {
        return 0x102;
    }
    let table = unsafe { coex_pti_tab_ptr };
    let Some(value) = (unsafe { pti_lookup(table, event) }) else {
        return 0x102;
    };
    unsafe { pti.write(value) };
    0
}

// `hal_init` reads PTI for events 3 and 15. With the `coex-open`
// integration selected this goes through the linked `esp-coex-open`
// implementation (`coex_pti_get`); otherwise the documented no-coexistence
// table lookup remains the fallback. The local `coex_pti_get_without_coex`
// stays in the OSI table only in that fallback configuration.
#[cfg(all(esp32s3, feature = "libpp-stub", feature = "coex-open"))]
unsafe fn coex_pti_get_for_hal(event: u32, pti: *mut u8) -> i32 {
    // SAFETY: `pti` is a valid writable byte for the caller's local binding;
    // this forwards to `coex_pti_get`.
    unsafe { coex_pti_get(event, pti) }
}

#[cfg(all(esp32s3, feature = "libpp-stub", not(feature = "coex-open")))]
unsafe fn coex_pti_get_for_hal(event: u32, pti: *mut u8) -> i32 {
    // SAFETY: `pti` is a valid writable byte for the caller's local binding.
    unsafe { coex_pti_get_without_coex(event, pti) }
}


#[ram]
#[unsafe(no_mangle)]
unsafe extern "C" fn esp_dport_access_reg_read(reg: u32) -> u32 {
    unsafe { (reg as *mut u32).read_volatile() }
}

#[cfg(target_arch = "xtensa")]
#[ram]
#[unsafe(no_mangle)]
unsafe extern "C" fn phy_enter_critical() -> u32 {
    unsafe { core::mem::transmute(critical_section::acquire()) }
}

/// **************************************************************************
/// Name: phy_exit_critical
///
/// Description:
///   Exit from critical state
///
/// Input Parameters:
///   level - CPU PS value
///
/// Returned Value:
///   None
///
/// *************************************************************************
#[cfg(target_arch = "xtensa")]
#[ram]
#[unsafe(no_mangle)]
unsafe extern "C" fn phy_exit_critical(level: u32) {
    unsafe {
        critical_section::release(core::mem::transmute::<u32, critical_section::RestoreState>(
            level,
        ))
    };
}

/// **************************************************************************
/// Name: esp_clk_slowclk_cal_get_wrapper
///
/// Description:
///   Get the calibration value of RTC slow clock
///
/// Input Parameters:
///   None
///
/// Returned Value:
///   The calibration value obtained using rtc_clk_cal
///
/// *************************************************************************
#[allow(unused)]
pub unsafe extern "C" fn slowclk_cal_get() -> u32 {
    trace!("slowclk_cal_get");

    // Fixed per-chip slow-clock calibration constants.

    #[cfg(esp32s2)]
    return 44462;

    #[cfg(esp32s3)]
    return 44462;

    #[cfg(esp32c3)]
    return 28639;

    #[cfg(esp32c2)]
    return 28639;

    #[cfg(any(esp32c6, esp32h2, esp32c5, esp32c61))]
    return 0;

    #[cfg(esp32)]
    return 28639;
}

#[ram]
#[unsafe(no_mangle)]
unsafe extern "C" fn rtc_get_xtal() -> u32 {
    xtal_clock().as_mhz()
}

unsafe extern "C" {
    cfg_select! {
        nomac_channel_set => {
            pub fn chip_v7_set_chan_nomac(channel: u8, bandwidth: u8);
        }
        _ => {
            pub fn chip_v7_set_chan(channel: u8, bandwidth: u8);
        }
    }
    pub fn tx_pwctrl_background(_: u8, _: u8);
    #[cfg(not(esp32s3))]
    pub fn enable_wifi_agc();
    #[cfg(not(esp32s3))]
    pub fn disable_wifi_agc();
}

// `hal_init` keeps the C ABI (`extern "C" fn()`, no arguments and no return
// value) in both configurations below. By default it is an extern declaration
// resolved at link time.
#[cfg(not(all(feature = "libpp-stub", esp32s3)))]
unsafe extern "C" {
    pub fn hal_init();
}

#[cfg(all(feature = "libpp-stub", not(esp32s3)))]
compile_error!("`libpp-stub` is only supported on ESP32-S3 (requires the `esp32s3` feature)");
// This `hal_init` implementation (incl. its esp-phy-open low-rate call below)
// is only reachable with `open-phy`; `lib.rs` rejects `vendor-phy` +
// `libpp-stub` so the two PHY providers never mix in one image.
#[cfg(all(feature = "libpp-stub", esp32s3))]
use esp_phy_open as _;

/// Rust implementation of the S3 `hal_init` (feature `libpp-stub`).
///
/// The register sequence is implemented in Rust in this crate. It runs in
/// this order: handshake, MAC TX/RX init, RX
/// filters and policy, RX buffer pointers, rate tables, PHY low-rate disable,
/// crypto, antenna, interrupt enable, timer and PTI.
///
/// Documented deviations: the slow-clock calibration comes from this crate's
/// S3 OS adapter (`slowclk_cal_get`, which returns the constant `44462`); the
/// PTI values come from events 3 and 15 of the coexistence table
/// (`esp-coex-open::coex_pti_get` with the `coex-open` integration selected,
/// otherwise the documented zero-default fallback); and `mac_rxbuf_init` is
/// called with a zero RX ring base because RX is disabled here (`start_rx`
/// programs the real base later).
#[cfg(all(feature = "libpp-stub", esp32s3))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hal_init() {
    // MAC accesses pair volatile loads/stores with `memw`. The asm has no
    // `nomem` option, so it is also a compiler barrier around each volatile
    // access.
    struct Mmio;

    impl crate::mac_init::MacIo for Mmio {
        fn read(&mut self, addr: u32) -> u32 {
            unsafe {
                core::arch::asm!("memw", options(nostack));
                (addr as *const u32).read_volatile()
            }
        }

        fn write(&mut self, addr: u32, value: u32) {
            unsafe {
                core::arch::asm!("memw", options(nostack));
                (addr as *mut u32).write_volatile(value);
            }
        }
    }

    impl crate::mac_init_txrx::MacIo for Mmio {
        fn read(&mut self, addr: u32) -> u32 {
            unsafe {
                core::arch::asm!("memw", options(nostack));
                (addr as *const u32).read_volatile()
            }
        }

        fn write(&mut self, addr: u32, value: u32) {
            unsafe {
                core::arch::asm!("memw", options(nostack));
                (addr as *mut u32).write_volatile(value);
            }
        }
    }

    impl crate::mac_init_rxbuf::MacIo for Mmio {
        fn read(&mut self, addr: u32) -> u32 {
            unsafe {
                core::arch::asm!("memw", options(nostack));
                (addr as *const u32).read_volatile()
            }
        }

        fn write(&mut self, addr: u32, value: u32) {
            unsafe {
                core::arch::asm!("memw", options(nostack));
                (addr as *mut u32).write_volatile(value);
            }
        }
    }

    crate::mac_init::pre_txrx(&mut Mmio);
    crate::mac_init_txrx::sequence(&mut Mmio);
    crate::mac_init::filters(&mut Mmio);
    // RX is still disabled here (`+0x84` bit 31 was cleared by
    // `mac_txrx_init`), so a zero ring base is inert. The open HAL programs
    // the real base in `start_rx` before enabling reception.
    crate::mac_init_rxbuf::mac_rxbuf_init(&mut Mmio, 0);
    crate::mac_init_rxbuf::mac_last_rxbuf_init(&mut Mmio);
    crate::mac_init::rate_autoack_init(&mut Mmio);
    // `hal_mac_disable_low_rate` calls the PHY first.
    esp_phy_open::all::phy_disable_low_rate();
    crate::mac_init::low_rate_mac_writes(&mut Mmio);
    crate::mac_init::hal_crypto_init(&mut Mmio);
    crate::mac_init::hal_attenna_init(&mut Mmio);
    crate::mac_init::late_inline(&mut Mmio);
    // The slow clock is fetched through the OS adapter
    // (`g_osi_funcs_p + 0x148`); `slowclk_cal_get` is this crate's S3 adapter.
    crate::mac_init::timer_update(&mut Mmio, unsafe { slowclk_cal_get() });
    // Order: coex_pti_get(3), coex_pti_get(15), active(0), ack(event 3),
    // default(event 15). Without the `coex-open` integration a NULL
    // coexistence table yields the no-coexistence zero defaults; with it the
    // esp-coex-open PTI table values reach the MAC.
    let mut rx_ack_pti = 0u8;
    let mut wifi_default_pti = 0u8;
    unsafe {
        coex_pti_get_for_hal(3, &mut rx_ack_pti);
        coex_pti_get_for_hal(15, &mut wifi_default_pti);
    }
    crate::mac_init::pti(&mut Mmio, rx_ack_pti, wifi_default_pti);
}
