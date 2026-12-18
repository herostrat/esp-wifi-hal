//! Open PHY adapter (`open-phy`): the `enable_phy()` seam over `esp-phy-open`.
//!
//! The call site keeps the `enable_phy() -> PhyInitGuard` shape without
//! `esp-phy`. The real (non-`Send`)
//! [`esp_phy_open::api::PhyInitGuard`] lives in a global registry guarded by a
//! critical section; [`OpenPhyGuard`](crate::phy_adapter::OpenPhyGuard) is a
//! `Send + Sync` ZST token handed to the driver. The last token drop releases
//! the guard (digital backup, RF close, S3 tsens power-down).
//!
//! Modem clock/power stay with the MAC side ([`crate::ll::LowLevelDriver`]
//! enables them); persistence is a
//! [`PhyCalStore`](crate::phy_adapter::PhyCalStore) implementation. The PHY
//! initialization uses `Phy::init` with the default USB BBPLL policy
//! (`phy_bbpll_en_usb(true)` on ESP32-S3).

use core::{cell::RefCell, marker::PhantomData};

use critical_section::Mutex;
use esp_phy_open::{
    api::{CalData, CalResult, PHY_INIT_DATA_DEFAULT, Phy, PhyInitGuard},
    data::CalMode,
};

/// Why the adapter asks the calibration store to persist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistReason {
    /// A full calibration ran (default policy or no stored data); the store
    /// holds the freshly written calibration data.
    FullCalibration,
    /// Stored data was rejected (version/MAC/checksum); a full calibration ran
    /// and rewrote the calibration data.
    DataCheckFailed,
}

/// Calibration storage hook owned by the consumer (NVS/flash lives outside
/// this crate).
///
/// `Send` is a hard requirement: the adapter's [`OpenPhyGuard`] token is
/// `Send`, so its `Drop` (and therefore a store access) may run from another
/// thread or core. The adapter serializes all store access with a critical
/// section, so an implementation must be movable but need not be `Sync`.
///
/// Both [`Self::cal_mut`] and [`Self::persist`] run with interrupts disabled,
/// inside that critical section, and neither may block or touch flash: load the
/// stored calibration data into the `cal_mut` buffer beforehand and flush
/// `persist`'s data
/// afterwards, outside the section. Implementations must not call back into the
/// adapter (`enable_phy`, `set_cal_store`, ...) from either method: the
/// registry's `RefCell` is already borrowed and would panic (the adapter is not
/// reentrant).
///
/// The calibration itself ([`Phy::init`]) does not run inside the critical
/// section. The adapter snapshots the `cal_mut` buffer under the section,
/// runs `Phy::init` on that snapshot copy with interrupts enabled, then
/// copies the result back through a second `cal_mut` call and invokes
/// `persist` (still under the section). Both `cal_mut` calls must therefore
/// address the same persistent buffer; an implementation that returns a
/// different buffer per call would lose the calibration result.
pub trait PhyCalStore: Send {
    /// Calibration buffer passed to [`Phy::init`] (read and written there).
    fn cal_mut(&mut self) -> &mut CalData;

    /// Called once after a full init that should be persisted.
    fn persist(&mut self, reason: PersistReason);
}

/// RAM-only store: keeps the calibration data for this boot and drops it on
/// reset, so every boot runs a full calibration.
pub struct NoStore(pub CalData);

impl NoStore {
    /// Empty store (no stored calibration data).
    pub const fn new() -> Self {
        Self(CalData::empty())
    }
}

impl Default for NoStore {
    fn default() -> Self {
        Self::new()
    }
}

impl PhyCalStore for NoStore {
    fn cal_mut(&mut self) -> &mut CalData {
        &mut self.0
    }

    fn persist(&mut self, _reason: PersistReason) {}
}

/// How [`InitPolicy`] picks the [`CalMode`] for a full init.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InitPolicy {
    /// Always use [`CalMode::Full`].
    #[default]
    VendorDefault,
    /// Reuse non-empty stored calibration data with [`CalMode::Partial`];
    /// empty data still runs [`CalMode::Full`] (loaded calibration data logic).
    ReuseStored,
}

impl InitPolicy {
    /// Calibration mode for `cal` under this policy.
    pub fn cal_mode(self, cal: &CalData) -> CalMode {
        match self {
            InitPolicy::VendorDefault => CalMode::Full,
            InitPolicy::ReuseStored => {
                if cal.is_empty() {
                    CalMode::Full
                } else {
                    CalMode::Partial
                }
            }
        }
    }
}

/// Global adapter state, only accessed inside [`REGISTRY`]'s critical section
/// (the calibration snapshot taken under the section is the one exception:
/// [`Phy::init`] runs on that copy outside it, see [`Registry::snapshot_cal`]).
struct Registry {
    /// Number of live [`OpenPhyGuard`] tokens (and thus PHY references).
    /// The first reference is reserved (`refs == 1`) before a full init
    /// starts, so `set_cal_store`/`set_init_policy` keep rejecting changes
    /// while calibration is running.
    refs: u8,
    /// True while a first acquire runs [`Phy::init`] outside the critical
    /// section. A concurrent `enable_phy` in this window violates
    /// the single-execution-context contract and panics instead of racing
    /// the calibration or returning before the PHY is ready.
    initializing: bool,
    /// The underlying esp-phy-open guard, held while `refs > 0`.
    guard: Option<PhyInitGuard>,
    /// Default store: calibration stays in RAM.
    no_store: NoStore,
    /// Optional consumer store; replaces `no_store` when set. `dyn
    /// PhyCalStore` is `Send` through the trait's supertrait bound.
    store: Option<&'static mut dyn PhyCalStore>,
    /// Calibration mode selection for the first acquire.
    policy: InitPolicy,
}

// SAFETY: `Registry` is only ever accessed inside `critical_section::with`,
// which serializes every use, including drops of `OpenPhyGuard` tokens that
// may arrive from another thread or core (the token is `Send`). The one
// operation deliberately performed outside the section is `Phy::init` on a
// caller-owned snapshot copy of the calibration buffer; while it
// runs, `initializing` is set and any concurrent first acquire is rejected,
// so no other registry access can observe a half-initialized PHY. The
// `PhyInitGuard` is `!Send` only through its `PhantomData<*mut ()>` marker; it
// owns no thread-affine data and all of its state lives in the PHY globals,
// reachable under that same critical section. The `dyn PhyCalStore` is `Send`
// by its trait bound and is installed by `set_cal_store`, whose contract
// covers the remaining single-context requirements.
unsafe impl Send for Registry {}

impl Registry {
    const fn new() -> Self {
        Self {
            refs: 0,
            initializing: false,
            guard: None,
            no_store: NoStore::new(),
            store: None,
            policy: InitPolicy::VendorDefault,
        }
    }

    /// Calibration buffer of the active store.
    fn cal_mut(&mut self) -> &mut CalData {
        match self.store {
            Some(ref mut store) => store.cal_mut(),
            None => self.no_store.cal_mut(),
        }
    }

    /// Forward a persistence request to the active store.
    fn persist(&mut self, reason: PersistReason) {
        match self.store {
            Some(ref mut store) => store.persist(reason),
            None => self.no_store.persist(reason),
        }
    }

    /// Snapshot the calibration buffer and pick the init mode.
    ///
    /// Runs inside the critical section; the copy is short (1904 bytes), so
    /// the section is held only for the memcpy, not for the calibration that
    /// [`enable_phy`] then runs on the snapshot outside the section. Copying
    /// keeps the store's buffer (which lives inside the registry) from being
    /// lent across the section boundary.
    fn snapshot_cal(&mut self) -> (CalData, CalMode) {
        let mut cal = CalData::empty();
        cal.0.copy_from_slice(self.cal_mut().as_bytes());
        let mode = self.policy.cal_mode(&cal);
        (cal, mode)
    }

    /// Write a finished calibration back into the active store.
    ///
    /// Runs inside the critical section: copies the snapshot result into
    /// the store buffer, clears `initializing`, and forwards `reason` to
    /// [`Self::persist`] when the init asked for persistence. If the last
    /// token was (contract-violatingly) dropped while calibration ran, its
    /// release was deferred instead of dropping the guard mid-init; the
    /// reference reserved for the token `enable_phy` is about to return is
    /// restored here so the refcount matches the handed-out token again.
    fn finish_full_init(&mut self, cal: &CalData, reason: Option<PersistReason>) {
        self.cal_mut().0.copy_from_slice(cal.as_bytes());
        self.initializing = false;
        if self.refs == 0 {
            self.refs = 1;
        }
        if let Some(reason) = reason {
            self.persist(reason);
        }
    }
}

/// Reference-count step for an [`OpenPhyGuard`] drop.
///
/// Returns the new count and whether the stored esp-phy-open guard may be
/// dropped now. Saturating subtraction keeps a (contract-violating) extra
/// drop at zero instead of panicking in `Drop`, and while a calibration is
/// running (`initializing`) the guard release is deferred to
/// [`Registry::finish_full_init`] instead of dropping the guard mid-init.
fn release_ref(refs: u8, initializing: bool) -> (u8, bool) {
    let refs = refs.saturating_sub(1);
    (refs, refs == 0 && !initializing)
}

/// Reject a concurrent first acquire while calibration runs outside the
/// critical section. `enable_phy` is an `unsafe fn` whose contract
/// already requires a single PHY execution context; a caller in a second
/// context during init must fail loudly rather than race the calibration
/// or be handed a token for a PHY that is not ready yet.
fn ensure_not_initializing(initializing: bool) {
    assert!(
        !initializing,
        "enable_phy while a PHY calibration is in progress \
         (concurrent call violates the single-execution-context contract)"
    );
}

/// Persistence decision for one init: only a full run or rejected calibration
/// data is worth storing; an accepted partial run keeps the stored data
/// unchanged.
fn persist_reason(mode: CalMode, result: CalResult) -> Option<PersistReason> {
    match result {
        CalResult::DataCheckFailed => Some(PersistReason::DataCheckFailed),
        CalResult::Ok if mode == CalMode::Full => Some(PersistReason::FullCalibration),
        CalResult::Ok => None,
    }
}

static REGISTRY: Mutex<RefCell<Registry>> = Mutex::new(RefCell::new(Registry::new()));

/// Token keeping the PHY initialized while it is alive (adapter counterpart of
/// esp-phy's `PhyInitGuard`).
///
/// It is a ZST with a lifetime marker, so it is `Send + Sync`; the actual
/// non-`Send` guard stays in the global registry. Dropping the last token drops
/// that guard inside the critical section (deferred while a calibration is
/// in progress, see [`release_ref`]); the drop never panics.
#[must_use = "dropping the guard releases the PHY reference"]
pub struct OpenPhyGuard<'d> {
    _marker: PhantomData<&'d ()>,
}

impl OpenPhyGuard<'_> {
    /// Release the PHY reference explicitly (equivalent to dropping).
    pub fn release(self) {}
}

impl Drop for OpenPhyGuard<'_> {
    fn drop(&mut self) {
        // Panic-free by construction: `release_ref` saturates at
        // zero instead of expecting, so even a contract-violating extra
        // drop cannot abort from `Drop`.
        critical_section::with(|cs| {
            let mut registry = REGISTRY.borrow_ref_mut(cs);
            let (refs, drop_guard) = release_ref(registry.refs, registry.initializing);
            registry.refs = refs;
            if drop_guard {
                // Last reference: dropping the esp-phy-open guard backs up the
                // digital registers, closes the RF and powers down the S3 tsens.
                registry.guard = None;
            }
        });
    }
}

/// Enable the PHY and return a guard that keeps it enabled.
///
/// The first reference acquires [`PhyInitGuard`] and, if it reports that a full
/// init is needed, runs [`Phy::init`] with [`PHY_INIT_DATA_DEFAULT`] and the
/// mode selected by [`InitPolicy`]. Nested references only bump the count.
///
/// The long calibration (`Phy::init`) runs *outside* the registry
/// critical section, on a snapshot copy of the calibration buffer taken
/// inside a short section (see [`Registry::snapshot_cal`]); interrupts stay
/// enabled for its duration. The section is still held for the refcount
/// step, for `PhyInitGuard::acquire` (the no-init and register
/// wake+restore paths do no calibration), for the snapshot/copy-back
/// memcpys and for `persist`. The adapter always inits when `acquire`
/// reports `needs_full_init`: the port marks "calibrated" only through a
/// valid digital backup after the last drop, so skipping the init would
/// let the next acquire take the wake+restore path with uninitialized
/// registers.
///
/// # Safety
/// Same contract as [`PhyInitGuard::acquire`]/[`Phy::init`]: the modem clock
/// and power domain must be enabled and the PHY must be used from one
/// execution context. [`crate::ll::LowLevelDriver::new`] enables the clock
/// before calling this.
///
/// # Panics
/// Panics on reference-count overflow (>255), on a concurrent call while a
/// calibration from another execution context is in progress
/// ([`ensure_not_initializing`]), or if an internal invariant is violated.
pub unsafe fn enable_phy<'d>() -> OpenPhyGuard<'d> {
    /// Outcome of the first, short critical section.
    enum FirstPhase {
        /// Nested reference or wake+restore acquire: PHY is ready.
        Ready,
        /// Full init needed: calibration snapshot and mode to run outside
        /// the section.
        Calibrate { cal: CalData, mode: CalMode },
    }

    let phase = critical_section::with(|cs| {
        let mut registry = REGISTRY.borrow_ref_mut(cs);
        ensure_not_initializing(registry.initializing);
        let refs = registry
            .refs
            .checked_add(1)
            .expect("OpenPhyGuard refcount overflow (>255)");
        registry.refs = refs;
        if refs != 1 {
            FirstPhase::Ready
        } else {
            // SAFETY: modem clock/power are on (caller contract) and this runs
            // on the single PHY execution context, serialized by the critical
            // section.
            let (guard, needs_full_init) = unsafe { PhyInitGuard::acquire() };
            registry.guard = Some(guard);
            if needs_full_init {
                registry.initializing = true;
                let (cal, mode) = registry.snapshot_cal();
                FirstPhase::Calibrate { cal, mode }
            } else {
                FirstPhase::Ready
            }
        }
    });

    if let FirstPhase::Calibrate { mut cal, mode } = phase {
        // Outside the critical section (interrupts enabled): the full RF
        // calibration on the snapshot copy. Concurrent `enable_phy` calls
        // are rejected by `initializing` above; `set_cal_store` and
        // `set_init_policy` stay rejected because the first reference is
        // already reserved (`refs == 1`).
        //
        // SAFETY: the caller enabled the modem clock and this runs on the
        // single PHY execution context; `cal` is the adapter-owned
        // 1904-byte snapshot of the store buffer.
        let (_phy, result) = unsafe { Phy::init(Some(&PHY_INIT_DATA_DEFAULT), &mut cal, mode) };
        let reason = persist_reason(mode, result);
        critical_section::with(|cs| {
            REGISTRY.borrow_ref_mut(cs).finish_full_init(&cal, reason);
        });
    }

    OpenPhyGuard {
        _marker: PhantomData,
    }
}

/// Install the calibration store used by the adapter.
///
/// # Safety
/// The store is kept in a global and only accessed from the adapter's critical
/// section; because [`OpenPhyGuard`] is `Send`, that access can happen on
/// another thread or core. The caller must guarantee that `store` is not used
/// anywhere else, that it stays valid for the rest of the program, and that
/// [`PhyCalStore::persist`] does not block (no flash I/O under the section).
/// `Send` itself is enforced by the trait bound.
///
/// # Panics
/// Panics if the PHY is currently referenced (call it before creating the
/// driver).
pub unsafe fn set_cal_store(store: &'static mut dyn PhyCalStore) {
    critical_section::with(|cs| {
        let mut registry = REGISTRY.borrow_ref_mut(cs);
        assert_eq!(
            registry.refs, 0,
            "set_cal_store while the PHY is referenced"
        );
        registry.store = Some(store);
    });
}

/// Select the calibration-mode policy for the next first acquire.
///
/// The policy is read only when a first acquire needs a full init; it has no
/// effect on a wake+restore acquire or on an already running PHY.
///
/// # Panics
/// Panics if the PHY is currently referenced.
pub fn set_init_policy(policy: InitPolicy) {
    critical_section::with(|cs| {
        let mut registry = REGISTRY.borrow_ref_mut(cs);
        assert_eq!(
            registry.refs, 0,
            "set_init_policy while the PHY is referenced"
        );
        registry.policy = policy;
    });
}

// The token must be usable inside `Send` futures / a `Sync` driver, unlike
// esp-phy-open's guard. This is a type-check-only closure: the
// body is never executed in const eval.
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<OpenPhyGuard<'static>>();
};

// The registry keeps the consumer store behind `&'static mut`; its `Send`
// comes from the `PhyCalStore: Send` supertrait and backs the registry's
// `unsafe impl Send`.
const _: fn() = || {
    fn assert_send<T: Send>() {}
    assert_send::<&'static mut dyn PhyCalStore>();
};

// The calibration data exchanged through `PhyCalStore`/`Phy::init` has exactly
// the `esp_phy_calibration_data_t` layout (version + MAC + opaque).
const _: () = assert!(
    core::mem::size_of::<crate::esp_wifi_sys::include::esp_phy_calibration_data_t>()
        == esp_phy_open::api::CAL_DATA_LEN
);

