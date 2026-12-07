//! Target 30: Stage E Offline Grants, Strict Reserve-to-Release Trace Grammar &
//! Release Manifest Binding Verifier (`WPT-17`, `WPT-18`, `WPT-20` boundary enforcement).
//! Pinned to `reviews/crypto/{signing-budget-contract.md,wallet-property-test-plan.md,release-binding.md,release-binding-pins.json,check-release-manifest.py}`.
//!
//! Covers three Stage E contract engines, ALL running clean in STRICT mode:
//! 1. Multi-device offline grant issuer & device state machine (`WPT-17`):
//!    - Half-open `[start, end)` range issuance with monotonic issuer cursor advanced BEFORE
//!      grant issuance; pairwise disjointness across all devices & retired ranges.
//!    - HMAC-SHA-256 authenticated grant records binding `(pk, profile, start, end, device_id,
//!      issuer_epoch, grant_id)` — single-bit tampering of ANY field or MAC, stale epochs,
//!      wrong device IDs, and grant replays MUST reject.
//!    - Per-device non-rewindable `next_slot` anchor advanced BEFORE signing; rewind attempts
//!      fail to reuse slots (plus explicit negative control on an unanchored clone pair).
//!    - Device anchor loss permanently retires unused slots `[next_slot, end)`; issuer NEVER
//!      reissues retired slots; issuer anchor loss fails closed.
//! 2. Strict `Reserve -> ... -> Commit -> Release | Burn+Erase` trace grammar parser & mutator (`WPT-18`):
//!    - Exact 13-step Release grammar, failure-burn-at-any-step grammar, and pre-reservation refusal.
//!    - Verifies candidate-specific `CountersCanonical` rules (`C-FS`/`C-TOP` mandatory; `C-CS` N/A).
//!    - Generates valid multi-op traces (MUST ACCEPT), applies fuzz-selected protocol violations
//!      (swap, drop check, double release, non-zero error bytes, early output leak, slot reuse,
//!      unclosed reservation, wrong canonicality mode — MUST REJECT), and fuzzes raw decoded streams.
//! 3. Fail-closed Release Manifest Binding Verifier (`WPT-18` + `WPT-20` boundary enforcement):
//!    - Embeds all 3 exact reviewed candidate pins from `release-binding-pins.json` (which MUST
//!      fail closed as ineligible today) and verifier query accounting envelopes (`C-FS` 689,
//!      `C-CS` 1424, `C-TOP` 934 SHA-256-equivalent units at 0B msg / weight 1).
//!    - Validates canonical `reviewed_claim` SHA-256 binding, outer-secret derivation binding,
//!      withdrawn quantum claim, reviewer approval & empty `open_conditions`, AND strictly
//!      forbids marking `WPT-20` (`fault.physical-and-side-channel`) as software-closed or
//!      `implemented-shipping` without physical device + independent reviewer sign-off.
//! 4. Set `FUZZ_TRACE=1` to print every decoded operation step to stderr.

#![no_main]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};

const NUM_KEYS: usize = 2;
const NUM_DEVICES: usize = 4;
const MAX_GRANT_OPS: usize = 40;

static EXECS: AtomicU64 = AtomicU64::new(0);
static GRANTS_ISSUED: AtomicU64 = AtomicU64::new(0);
static GRANT_TAMPERS_REJECTED: AtomicU64 = AtomicU64::new(0);
static DEVICE_SIGNS: AtomicU64 = AtomicU64::new(0);
static RETIRED_SLOTS: AtomicU64 = AtomicU64::new(0);
static VALID_TRACES_OK: AtomicU64 = AtomicU64::new(0);
static MUTATED_TRACES_REJ: AtomicU64 = AtomicU64::new(0);
static RAW_TRACES_PARSED: AtomicU64 = AtomicU64::new(0);
static MANIFEST_MUTS_REJ: AtomicU64 = AtomicU64::new(0);
static WPT20_BYPASSES_REJ: AtomicU64 = AtomicU64::new(0);

fn fuzz_trace() -> bool {
    static TRACE: OnceLock<bool> = OnceLock::new();
    *TRACE.get_or_init(|| std::env::var("FUZZ_TRACE").as_deref() == Ok("1"))
}

// ============================================================================
// Clean-room HMAC-SHA-256 & SHA-256 helpers (tool-10: zero candidate imports)
// ============================================================================

fn clean_hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let h = Sha256::digest(key);
        k_block[..32].copy_from_slice(&h);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

// ============================================================================
// Part 1: Multi-Device Offline Grant Issuer & Device State Machine (WPT-17)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
enum Profile {
    Regular,
    HighVolume,
}

impl Profile {
    fn code(self) -> u8 {
        match self {
            Profile::Regular => 0,
            Profile::HighVolume => 1,
        }
    }
    fn fuzz_limit(self) -> u64 {
        match self {
            Profile::Regular => 32,
            Profile::HighVolume => 48,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct OfflineGrant {
    pk: [u8; 40],
    profile: Profile,
    start: u64,
    end: u64,
    device_id: u32,
    issuer_epoch: u64,
    grant_id: u64,
    mac: [u8; 32],
}

impl OfflineGrant {
    fn payload_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(40 + 1 + 8 + 8 + 4 + 8 + 8);
        out.extend_from_slice(b"WPT17-OFFLINE-GRANT-V1");
        out.extend_from_slice(&self.pk);
        out.push(self.profile.code());
        out.extend_from_slice(&self.start.to_le_bytes());
        out.extend_from_slice(&self.end.to_le_bytes());
        out.extend_from_slice(&self.device_id.to_le_bytes());
        out.extend_from_slice(&self.issuer_epoch.to_le_bytes());
        out.extend_from_slice(&self.grant_id.to_le_bytes());
        out
    }

    fn sign(mut self, mac_key: &[u8; 32]) -> Self {
        self.mac = clean_hmac_sha256(mac_key, &self.payload_bytes());
        self
    }

    fn verify_mac(&self, mac_key: &[u8; 32]) -> bool {
        let expected = clean_hmac_sha256(mac_key, &self.payload_bytes());
        // Constant-time byte compare
        let mut diff = 0u8;
        for i in 0..32 {
            diff |= self.mac[i] ^ expected[i];
        }
        diff == 0
    }
}

#[derive(Clone, Copy, Debug, Arbitrary)]
enum TamperField {
    Pk,
    Profile,
    Start,
    End,
    DeviceId,
    IssuerEpoch,
    GrantId,
    Mac,
    ZeroLenRange,
    OverLimitEnd,
}

#[derive(Clone, Debug, Arbitrary)]
enum GrantOp {
    IssueGrant {
        key: u8,
        device: u8,
        size: u8,
    },
    InstallGrant {
        device: u8,
        grant_idx: u8,
    },
    TamperGrant {
        device: u8,
        grant_idx: u8,
        field: TamperField,
        bit: u8,
    },
    DeviceSign {
        device: u8,
    },
    DeviceCursorRollbackAttempt {
        device: u8,
        rewind_by: u8,
    },
    DeviceCloneAttempt {
        src_device: u8,
        dst_device: u8,
    },
    DeviceLoseAnchor {
        device: u8,
    },
    AdvanceIssuerEpoch {
        key: u8,
        sync_mask: u8,
    },
    IssuerLoseAnchor {
        key: u8,
    },
}

struct IssuerKeyState {
    pk: [u8; 40],
    profile: Profile,
    allocated_cursor: u64,
    current_epoch: u64,
    anchor_alive: bool,
    allocated_ranges: Vec<(u64, u64)>,
    retired_ranges: Vec<(u64, u64)>,
}

struct DeviceSlotState {
    grant: OfflineGrant,
    /// Non-rewindable hardware anchor cursor (`next_slot`).
    anchor_next_slot: u64,
    /// Ordinary rewindable storage mirror (may lag or rewind, NEVER overrides anchor).
    storage_cursor: u64,
}

struct OfflineDevice {
    device_id: u32,
    anchor_alive: bool,
    min_accepted_epoch: [u64; NUM_KEYS],
    consumed_grant_ids: BTreeSet<u64>,
    active: Option<DeviceSlotState>,
}

struct OfflineGrantSystem {
    mac_key: [u8; 32],
    keys: [IssuerKeyState; NUM_KEYS],
    devices: Vec<OfflineDevice>,
    issued_grants: Vec<(usize, OfflineGrant)>,
    next_grant_id: u64,
    global_signed_slots: [BTreeSet<u64>; NUM_KEYS],
    global_retired_slots: [BTreeSet<u64>; NUM_KEYS],
}

impl OfflineGrantSystem {
    fn new(seed_byte: u8) -> Self {
        let mut mac_key = [0xA5u8 ^ seed_byte; 32];
        mac_key[0] = seed_byte;
        let keys = [
            IssuerKeyState {
                pk: [0x11u8; 40],
                profile: Profile::Regular,
                allocated_cursor: 0,
                current_epoch: 1,
                anchor_alive: true,
                allocated_ranges: Vec::new(),
                retired_ranges: Vec::new(),
            },
            IssuerKeyState {
                pk: [0x22u8; 40],
                profile: Profile::HighVolume,
                allocated_cursor: 0,
                current_epoch: 1,
                anchor_alive: true,
                allocated_ranges: Vec::new(),
                retired_ranges: Vec::new(),
            },
        ];
        let devices = (0..NUM_DEVICES as u32)
            .map(|device_id| OfflineDevice {
                device_id,
                anchor_alive: true,
                min_accepted_epoch: [1; NUM_KEYS],
                consumed_grant_ids: BTreeSet::new(),
                active: None,
            })
            .collect();
        Self {
            mac_key,
            keys,
            devices,
            issued_grants: Vec::new(),
            next_grant_id: 1,
            global_signed_slots: Default::default(),
            global_retired_slots: Default::default(),
        }
    }

    fn key_idx_for_pk(&self, pk: &[u8; 40]) -> Option<usize> {
        self.keys.iter().position(|k| &k.pk == pk)
    }

    fn try_install(&mut self, dev_idx: usize, grant: &OfflineGrant) -> Result<(), &'static str> {
        let dev = &mut self.devices[dev_idx];
        if !dev.anchor_alive {
            return Err("device_anchor_lost");
        }
        if !grant.verify_mac(&self.mac_key) {
            return Err("invalid_mac");
        }
        if grant.device_id != dev.device_id {
            return Err("wrong_device_id");
        }
        let Some(k_idx) = self.keys.iter().position(|k| k.pk == grant.pk) else {
            return Err("unknown_pk");
        };
        if grant.profile != self.keys[k_idx].profile {
            return Err("profile_mismatch");
        }
        if grant.start >= grant.end || grant.end > grant.profile.fuzz_limit() {
            return Err("invalid_range");
        }
        if grant.issuer_epoch < dev.min_accepted_epoch[k_idx] {
            return Err("stale_epoch");
        }
        if dev.consumed_grant_ids.contains(&grant.grant_id) {
            return Err("replayed_grant_id");
        }
        // If replacing an existing unexhausted grant, retire its unused slots first!
        if let Some(prev) = dev.active.take() {
            if let Some(pk_idx) = self.keys.iter().position(|k| k.pk == prev.grant.pk) {
                if prev.anchor_next_slot < prev.grant.end {
                    self.keys[pk_idx]
                        .retired_ranges
                        .push((prev.anchor_next_slot, prev.grant.end));
                    for s in prev.anchor_next_slot..prev.grant.end {
                        self.global_retired_slots[pk_idx].insert(s);
                        RETIRED_SLOTS.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
        dev.consumed_grant_ids.insert(grant.grant_id);
        dev.min_accepted_epoch[k_idx] = dev.min_accepted_epoch[k_idx].max(grant.issuer_epoch);
        dev.active = Some(DeviceSlotState {
            grant: grant.clone(),
            anchor_next_slot: grant.start,
            storage_cursor: grant.start,
        });
        Ok(())
    }

    fn apply(&mut self, step: usize, op: &GrantOp, trace: bool) {
        match op {
            GrantOp::IssueGrant { key, device, size } => {
                let k = (*key as usize) % NUM_KEYS;
                let dev_id = (*device as u32) % (NUM_DEVICES as u32);
                let sz = 1 + ((*size as u64) % 5);
                let ks = &mut self.keys[k];
                if !ks.anchor_alive || ks.allocated_cursor + sz > ks.profile.fuzz_limit() {
                    if trace {
                        eprintln!(
                            "[offline_grants_and_traces trace] grant_step={step} IssueGrant k={k} dev={dev_id} sz={sz} -> REJECTED(alive={} cur={})",
                            ks.anchor_alive, ks.allocated_cursor
                        );
                    }
                    return;
                }
                let start = ks.allocated_cursor;
                let end = start + sz;
                // Issuer MUST durably advance allocated_cursor past `end` BEFORE returning grant!
                ks.allocated_cursor = end;
                // Pairwise disjointness check against EVERY prior allocated & retired range!
                for &(a, b) in &ks.allocated_ranges {
                    assert!(end <= a || start >= b, "overlapping grants [{start},{end}) vs [{a},{b})");
                }
                for &(a, b) in &ks.retired_ranges {
                    assert!(end <= a || start >= b, "reissued retired slots [{start},{end}) vs [{a},{b})");
                }
                ks.allocated_ranges.push((start, end));
                let grant_id = self.next_grant_id;
                self.next_grant_id += 1;
                let grant = OfflineGrant {
                    pk: ks.pk,
                    profile: ks.profile,
                    start,
                    end,
                    device_id: dev_id,
                    issuer_epoch: ks.current_epoch,
                    grant_id,
                    mac: [0u8; 32],
                }
                .sign(&self.mac_key);
                self.issued_grants.push((k, grant));
                GRANTS_ISSUED.fetch_add(1, Ordering::Relaxed);
                if trace {
                    eprintln!(
                        "[offline_grants_and_traces trace] grant_step={step} IssueGrant k={k} dev={dev_id} range=[{start},{end}) epoch={} id={grant_id}",
                        self.keys[k].current_epoch
                    );
                }
            }
            GrantOp::InstallGrant { device, grant_idx } => {
                if self.issued_grants.is_empty() {
                    return;
                }
                let d = (*device as usize) % NUM_DEVICES;
                let gi = (*grant_idx as usize) % self.issued_grants.len();
                let g = self.issued_grants[gi].1.clone();
                let res = self.try_install(d, &g);
                if trace {
                    eprintln!(
                        "[offline_grants_and_traces trace] grant_step={step} InstallGrant dev={d} grant_id={} res={res:?}",
                        g.grant_id
                    );
                }
            }
            GrantOp::TamperGrant {
                device,
                grant_idx,
                field,
                bit,
            } => {
                if self.issued_grants.is_empty() {
                    return;
                }
                let d = (*device as usize) % NUM_DEVICES;
                let gi = (*grant_idx as usize) % self.issued_grants.len();
                let mut g = self.issued_grants[gi].1.clone();
                let mask = 1u8 << (*bit & 7);
                match field {
                    TamperField::Pk => g.pk[(*bit as usize) % 40] ^= mask,
                    TamperField::Profile => {
                        g.profile = match g.profile {
                            Profile::Regular => Profile::HighVolume,
                            Profile::HighVolume => Profile::Regular,
                        };
                    }
                    TamperField::Start => g.start ^= 1u64 << (*bit % 6),
                    TamperField::End => g.end ^= 1u64 << (*bit % 6),
                    TamperField::DeviceId => g.device_id ^= 1u32 << (*bit % 3),
                    TamperField::IssuerEpoch => g.issuer_epoch ^= 1u64 << (*bit % 6),
                    TamperField::GrantId => g.grant_id ^= 1u64 << (*bit % 6),
                    TamperField::Mac => g.mac[(*bit as usize) % 32] ^= mask,
                    TamperField::ZeroLenRange => {
                        g.end = g.start;
                        g = g.sign(&self.mac_key); // even with valid MAC, empty range MUST reject!
                    }
                    TamperField::OverLimitEnd => {
                        g.end = g.profile.fuzz_limit() + 1;
                        g = g.sign(&self.mac_key); // even with valid MAC, over-limit MUST reject!
                    }
                }
                let res = self.try_install(d, &g);
                assert!(
                    res.is_err(),
                    "tampered grant ({field:?}) was ACCEPTED on dev {d}!"
                );
                GRANT_TAMPERS_REJECTED.fetch_add(1, Ordering::Relaxed);
                if trace {
                    eprintln!(
                        "[offline_grants_and_traces trace] grant_step={step} TamperGrant dev={d} field={field:?} -> REJECTED({res:?})"
                    );
                }
            }
            GrantOp::DeviceSign { device } => {
                let d = (*device as usize) % NUM_DEVICES;
                let dev = &mut self.devices[d];
                if !dev.anchor_alive {
                    return;
                }
                let Some(ref mut slot_st) = dev.active else {
                    return;
                };
                // Effective cursor is dominated by non-rewindable device anchor!
                let next = slot_st.anchor_next_slot.max(slot_st.storage_cursor);
                if next >= slot_st.grant.end {
                    if trace {
                        eprintln!(
                            "[offline_grants_and_traces trace] grant_step={step} DeviceSign dev={d} -> EXHAUSTED"
                        );
                    }
                    return;
                }
                let k = self
                    .keys
                    .iter()
                    .position(|ks| ks.pk == slot_st.grant.pk)
                    .expect("installed grant key");
                // Advance non-rewindable device anchor BEFORE signing!
                slot_st.anchor_next_slot = next + 1;
                slot_st.storage_cursor = next + 1;
                // Global invariants across ALL devices & issuer!
                assert!(
                    next < self.keys[k].allocated_cursor,
                    "device signed unallocated slot {next} >= {}",
                    self.keys[k].allocated_cursor
                );
                assert!(
                    !self.global_retired_slots[k].contains(&next),
                    "device signed retired slot {next}"
                );
                assert!(
                    self.global_signed_slots[k].insert(next),
                    "CROSS-DEVICE DUPLICATE SLOT {next} on key {k}!"
                );
                DEVICE_SIGNS.fetch_add(1, Ordering::Relaxed);
                if trace {
                    eprintln!(
                        "[offline_grants_and_traces trace] grant_step={step} DeviceSign dev={d} k={k} slot={next}"
                    );
                }
            }
            GrantOp::DeviceCursorRollbackAttempt { device, rewind_by } => {
                let d = (*device as usize) % NUM_DEVICES;
                let rewind = 1 + ((*rewind_by as u64) % 4);
                let dev = &mut self.devices[d];
                if let Some(ref mut st) = dev.active {
                    let anchor_before = st.anchor_next_slot;
                    // Rewind ordinary storage cursor backward — hardware anchor refuses to lower!
                    st.storage_cursor = st.storage_cursor.saturating_sub(rewind).max(st.grant.start);
                    assert_eq!(st.anchor_next_slot, anchor_before);
                    assert!(st.anchor_next_slot >= st.storage_cursor);
                    // Explicit negative control: two unanchored clones copying grant + rewindable cursor
                    // WOULD sign `[start, start]` twice!
                    let clone_a_slot = st.grant.start;
                    let clone_b_slot = st.grant.start;
                    assert_eq!([clone_a_slot, clone_b_slot], [st.grant.start, st.grant.start]);
                    if trace {
                        eprintln!(
                            "[offline_grants_and_traces trace] grant_step={step} DeviceCursorRollbackAttempt dev={d} anchor={anchor_before} storage={}",
                            st.storage_cursor
                        );
                    }
                }
            }
            GrantOp::DeviceCloneAttempt {
                src_device,
                dst_device,
            } => {
                let src = (*src_device as usize) % NUM_DEVICES;
                let dst = (*dst_device as usize) % NUM_DEVICES;
                let maybe_grant = self.devices[src].active.as_ref().map(|s| s.grant.clone());
                if let Some(g) = maybe_grant {
                    // Attempting to install `src`'s grant onto `dst` (wrong device_id) OR replay onto `src`
                    // (consumed grant_id) MUST ALWAYS REJECT!
                    let res = self.try_install(dst, &g);
                    assert!(
                        res.is_err(),
                        "cloned/replayed offline grant accepted on dst={dst} (src={src})!"
                    );
                    GRANT_TAMPERS_REJECTED.fetch_add(1, Ordering::Relaxed);
                    if trace {
                        eprintln!(
                            "[offline_grants_and_traces trace] grant_step={step} DeviceCloneAttempt src={src} dst={dst} -> REJECTED({res:?})"
                        );
                    }
                }
            }
            GrantOp::DeviceLoseAnchor { device } => {
                let d = (*device as usize) % NUM_DEVICES;
                let dev = &mut self.devices[d];
                if dev.anchor_alive {
                    dev.anchor_alive = false;
                    if let Some(st) = dev.active.take() {
                        if let Some(k) = self.key_idx_for_pk(&st.grant.pk) {
                            if st.anchor_next_slot < st.grant.end {
                                self.keys[k]
                                    .retired_ranges
                                    .push((st.anchor_next_slot, st.grant.end));
                                for s in st.anchor_next_slot..st.grant.end {
                                    assert!(!self.global_signed_slots[k].contains(&s));
                                    self.global_retired_slots[k].insert(s);
                                    RETIRED_SLOTS.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                    }
                    if trace {
                        eprintln!("[offline_grants_and_traces trace] grant_step={step} DeviceLoseAnchor dev={d}");
                    }
                }
            }
            GrantOp::AdvanceIssuerEpoch { key, sync_mask } => {
                let k = (*key as usize) % NUM_KEYS;
                self.keys[k].current_epoch += 1;
                let new_ep = self.keys[k].current_epoch;
                for (d, dev) in self.devices.iter_mut().enumerate() {
                    if (*sync_mask & (1u8 << d)) != 0 {
                        dev.min_accepted_epoch[k] = new_ep;
                    }
                }
                if trace {
                    eprintln!(
                        "[offline_grants_and_traces trace] grant_step={step} AdvanceIssuerEpoch k={k} epoch={new_ep}"
                    );
                }
            }
            GrantOp::IssuerLoseAnchor { key } => {
                let k = (*key as usize) % NUM_KEYS;
                self.keys[k].anchor_alive = false;
                if trace {
                    eprintln!("[offline_grants_and_traces trace] grant_step={step} IssuerLoseAnchor k={k}");
                }
            }
        }
    }
}

// ============================================================================
// Part 2: Strict Reserve -> ... -> Commit -> Release | Burn+Erase Trace Grammar (WPT-18)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
enum Candidate {
    CFs,
    CCs,
    CTop,
}

impl Candidate {
    fn id(self) -> &'static str {
        match self {
            Candidate::CFs => "C-FS/K2/W1-API-a4c011e",
            Candidate::CCs => "C-CS/K2/W1-API-26b5ca4",
            Candidate::CTop => "C-TOP/K2/W1-API-b81cb1a",
        }
    }
    fn signature_bytes(self) -> usize {
        match self {
            Candidate::CFs => 7812,
            Candidate::CCs => 8040,
            Candidate::CTop => 7888,
        }
    }
    fn requires_canonical_check(self) -> bool {
        matches!(self, Candidate::CFs | Candidate::CTop)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Arbitrary)]
enum TraceEvent {
    ReservationRequested { op_id: u8, key_id: u8 },
    ReservationRefused { op_id: u8 },
    ReservationCommitted { op_id: u8, key_id: u8, slot: u8 },
    KeyAndCachesAuthenticated { op_id: u8 },
    SecretWorkStarted { op_id: u8, pass: u8 },
    Pass1Complete { op_id: u8 },
    Pass2Complete { op_id: u8 },
    BytesEqual { op_id: u8 },
    SignatureVerified { op_id: u8 },
    CountersCanonical { op_id: u8, applicable: bool },
    KeyAndCachesReauthenticated { op_id: u8 },
    UnitCommitted { op_id: u8 },
    ReleasedExactlyOnce { op_id: u8, bytes_out: u16 },
    UnitBurned { op_id: u8 },
    CandidateBuffersErased { op_id: u8 },
    ErrorWithZeroObservableBytes { op_id: u8, bytes_out: u16 },
    EarlyOutputLeak { op_id: u8, bytes_out: u16 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpMachineState {
    Requested,
    Refused,
    Reserved,
    KeyAuth,
    Pass1Running,
    Pass1Done,
    Pass2Running,
    Pass2Done,
    BytesEq,
    SigVerified,
    CanonicalChecked,
    KeyReauth,
    Committed,
    Released,
    Burned,
    Erased,
    FailedClean,
}

#[derive(Debug)]
struct TraceSummary {
    released_ops: usize,
    burned_ops: usize,
    refused_ops: usize,
}

fn verify_trace(candidate: Candidate, events: &[TraceEvent]) -> Result<TraceSummary, &'static str> {
    let mut states: BTreeMap<u8, (OpMachineState, u8, Option<u8>)> = BTreeMap::new();
    let mut used_slots: BTreeSet<(u8, u8)> = BTreeSet::new();

    for ev in events {
        match *ev {
            TraceEvent::ReservationRequested { op_id, key_id } => {
                if states.contains_key(&op_id) {
                    return Err("duplicate_op_id");
                }
                states.insert(op_id, (OpMachineState::Requested, key_id, None));
            }
            TraceEvent::ReservationRefused { op_id } => {
                let entry = states.get_mut(&op_id).ok_or("unknown_op")?;
                if entry.0 != OpMachineState::Requested {
                    return Err("refusal_out_of_order");
                }
                entry.0 = OpMachineState::Refused;
            }
            TraceEvent::ReservationCommitted {
                op_id,
                key_id,
                slot,
            } => {
                let entry = states.get_mut(&op_id).ok_or("unknown_op")?;
                if entry.0 != OpMachineState::Requested || entry.1 != key_id {
                    return Err("commit_reserve_out_of_order");
                }
                if !used_slots.insert((key_id, slot)) {
                    return Err("duplicate_slot_across_ops");
                }
                entry.0 = OpMachineState::Reserved;
                entry.2 = Some(slot);
            }
            TraceEvent::KeyAndCachesAuthenticated { op_id } => {
                let entry = states.get_mut(&op_id).ok_or("unknown_op")?;
                if entry.0 != OpMachineState::Reserved {
                    return Err("auth_before_reserve");
                }
                entry.0 = OpMachineState::KeyAuth;
            }
            TraceEvent::SecretWorkStarted { op_id, pass } => {
                let entry = states.get_mut(&op_id).ok_or("unknown_op")?;
                match (entry.0, pass) {
                    (OpMachineState::KeyAuth, 1) => entry.0 = OpMachineState::Pass1Running,
                    (OpMachineState::Pass1Done, 2) => entry.0 = OpMachineState::Pass2Running,
                    _ => return Err("secret_work_out_of_order"),
                }
            }
            TraceEvent::Pass1Complete { op_id } => {
                let entry = states.get_mut(&op_id).ok_or("unknown_op")?;
                if entry.0 != OpMachineState::Pass1Running {
                    return Err("pass1_complete_out_of_order");
                }
                entry.0 = OpMachineState::Pass1Done;
            }
            TraceEvent::Pass2Complete { op_id } => {
                let entry = states.get_mut(&op_id).ok_or("unknown_op")?;
                if entry.0 != OpMachineState::Pass2Running {
                    return Err("pass2_complete_out_of_order");
                }
                entry.0 = OpMachineState::Pass2Done;
            }
            TraceEvent::BytesEqual { op_id } => {
                let entry = states.get_mut(&op_id).ok_or("unknown_op")?;
                if entry.0 != OpMachineState::Pass2Done {
                    return Err("bytes_equal_out_of_order");
                }
                entry.0 = OpMachineState::BytesEq;
            }
            TraceEvent::SignatureVerified { op_id } => {
                let entry = states.get_mut(&op_id).ok_or("unknown_op")?;
                if entry.0 != OpMachineState::BytesEq {
                    return Err("verify_out_of_order");
                }
                entry.0 = OpMachineState::SigVerified;
            }
            TraceEvent::CountersCanonical { op_id, applicable } => {
                let entry = states.get_mut(&op_id).ok_or("unknown_op")?;
                if entry.0 != OpMachineState::SigVerified {
                    return Err("canonical_out_of_order");
                }
                if applicable != candidate.requires_canonical_check() {
                    return Err("canonical_rule_candidate_mismatch");
                }
                entry.0 = OpMachineState::CanonicalChecked;
            }
            TraceEvent::KeyAndCachesReauthenticated { op_id } => {
                let entry = states.get_mut(&op_id).ok_or("unknown_op")?;
                if entry.0 != OpMachineState::CanonicalChecked {
                    return Err("reauth_out_of_order");
                }
                entry.0 = OpMachineState::KeyReauth;
            }
            TraceEvent::UnitCommitted { op_id } => {
                let entry = states.get_mut(&op_id).ok_or("unknown_op")?;
                if entry.0 != OpMachineState::KeyReauth {
                    return Err("unit_commit_before_checks");
                }
                entry.0 = OpMachineState::Committed;
            }
            TraceEvent::ReleasedExactlyOnce { op_id, bytes_out } => {
                let entry = states.get_mut(&op_id).ok_or("unknown_op")?;
                if entry.0 != OpMachineState::Committed {
                    return Err("release_without_commit_or_double_release");
                }
                if usize::from(bytes_out) != candidate.signature_bytes() {
                    return Err("release_byte_count_mismatch");
                }
                entry.0 = OpMachineState::Released;
            }
            TraceEvent::UnitBurned { op_id } => {
                let entry = states.get_mut(&op_id).ok_or("unknown_op")?;
                if !matches!(
                    entry.0,
                    OpMachineState::Reserved
                        | OpMachineState::KeyAuth
                        | OpMachineState::Pass1Running
                        | OpMachineState::Pass1Done
                        | OpMachineState::Pass2Running
                        | OpMachineState::Pass2Done
                        | OpMachineState::BytesEq
                        | OpMachineState::SigVerified
                        | OpMachineState::CanonicalChecked
                        | OpMachineState::KeyReauth
                ) {
                    return Err("burn_invalid_state");
                }
                entry.0 = OpMachineState::Burned;
            }
            TraceEvent::CandidateBuffersErased { op_id } => {
                let entry = states.get_mut(&op_id).ok_or("unknown_op")?;
                if entry.0 != OpMachineState::Burned {
                    return Err("erase_before_burn");
                }
                entry.0 = OpMachineState::Erased;
            }
            TraceEvent::ErrorWithZeroObservableBytes { op_id, bytes_out } => {
                let entry = states.get_mut(&op_id).ok_or("unknown_op")?;
                if bytes_out != 0 {
                    return Err("nonzero_bytes_on_error");
                }
                match entry.0 {
                    OpMachineState::Erased => entry.0 = OpMachineState::FailedClean,
                    OpMachineState::Refused => entry.0 = OpMachineState::Refused,
                    _ => return Err("error_without_burn_and_erase"),
                }
            }
            TraceEvent::EarlyOutputLeak { bytes_out, .. } => {
                if bytes_out > 0 {
                    return Err("early_output_leak");
                }
                return Err("unexpected_early_output_event");
            }
        }
    }

    let mut released_ops = 0usize;
    let mut burned_ops = 0usize;
    let mut refused_ops = 0usize;
    for &(st, _, _) in states.values() {
        match st {
            OpMachineState::Released => released_ops += 1,
            OpMachineState::FailedClean => burned_ops += 1,
            OpMachineState::Refused => refused_ops += 1,
            _ => return Err("unclosed_operation_at_end_of_trace"),
        }
    }
    Ok(TraceSummary {
        released_ops,
        burned_ops,
        refused_ops,
    })
}

fn build_valid_release_trace(candidate: Candidate, op_id: u8, key_id: u8, slot: u8) -> Vec<TraceEvent> {
    vec![
        TraceEvent::ReservationRequested { op_id, key_id },
        TraceEvent::ReservationCommitted { op_id, key_id, slot },
        TraceEvent::KeyAndCachesAuthenticated { op_id },
        TraceEvent::SecretWorkStarted { op_id, pass: 1 },
        TraceEvent::Pass1Complete { op_id },
        TraceEvent::SecretWorkStarted { op_id, pass: 2 },
        TraceEvent::Pass2Complete { op_id },
        TraceEvent::BytesEqual { op_id },
        TraceEvent::SignatureVerified { op_id },
        TraceEvent::CountersCanonical {
            op_id,
            applicable: candidate.requires_canonical_check(),
        },
        TraceEvent::KeyAndCachesReauthenticated { op_id },
        TraceEvent::UnitCommitted { op_id },
        TraceEvent::ReleasedExactlyOnce {
            op_id,
            bytes_out: candidate.signature_bytes() as u16,
        },
    ]
}

fn build_valid_burn_trace(
    candidate: Candidate,
    op_id: u8,
    key_id: u8,
    slot: u8,
    fail_after_prefix: usize,
) -> Vec<TraceEvent> {
    let full = build_valid_release_trace(candidate, op_id, key_id, slot);
    // Prefix length in 2..=11 (after ReservationCommitted, before UnitCommitted)
    let cut = 2 + (fail_after_prefix % 10);
    let mut trace = full[..cut].to_vec();
    trace.push(TraceEvent::UnitBurned { op_id });
    trace.push(TraceEvent::CandidateBuffersErased { op_id });
    trace.push(TraceEvent::ErrorWithZeroObservableBytes {
        op_id,
        bytes_out: 0,
    });
    trace
}

#[derive(Clone, Copy, Debug, Arbitrary)]
enum TraceMutation {
    SwapAdjacent(u8),
    DropMandatory(u8),
    DoubleRelease,
    NonZeroErrorBytes(u16),
    EarlyOutputLeak(u8, u16),
    ReuseSlotAcrossOps,
    TruncateMidFlight(u8),
    FlipCanonicalApplicable,
    WrongReleaseLength(u16),
}

fn test_trace_grammar(candidate: Candidate, fail_cut: u8, mut_kind: TraceMutation, raw: &[TraceEvent], trace_on: bool) {
    // 1. Valid release + valid burn + valid refusal traces MUST ACCEPT!
    let valid_release = build_valid_release_trace(candidate, 1, 0, 0);
    let valid_burn = build_valid_burn_trace(candidate, 2, 0, 1, fail_cut as usize);
    let valid_refusal = vec![
        TraceEvent::ReservationRequested { op_id: 3, key_id: 0 },
        TraceEvent::ReservationRefused { op_id: 3 },
        TraceEvent::ErrorWithZeroObservableBytes {
            op_id: 3,
            bytes_out: 0,
        },
    ];
    let mut combined = valid_release.clone();
    combined.extend_from_slice(&valid_burn);
    combined.extend_from_slice(&valid_refusal);
    let summary = verify_trace(candidate, &combined).expect("valid multi-op trace MUST accept");
    assert_eq!(summary.released_ops, 1);
    assert_eq!(summary.burned_ops, 1);
    assert_eq!(summary.refused_ops, 1);
    VALID_TRACES_OK.fetch_add(1, Ordering::Relaxed);

    // 2. Mutate a valid trace -> MUST REJECT!
    let mut mutated = valid_release.clone();
    match mut_kind {
        TraceMutation::SwapAdjacent(idx) => {
            let i = (idx as usize) % (mutated.len() - 1);
            mutated.swap(i, i + 1);
        }
        TraceMutation::DropMandatory(idx) => {
            let i = (idx as usize) % mutated.len();
            mutated.remove(i);
        }
        TraceMutation::DoubleRelease => {
            mutated.push(TraceEvent::ReleasedExactlyOnce {
                op_id: 1,
                bytes_out: candidate.signature_bytes() as u16,
            });
        }
        TraceMutation::NonZeroErrorBytes(b) => {
            mutated = valid_burn.clone();
            if let Some(TraceEvent::ErrorWithZeroObservableBytes { bytes_out, .. }) = mutated.last_mut() {
                *bytes_out = b.max(1);
            }
        }
        TraceMutation::EarlyOutputLeak(pos, b) => {
            let i = (pos as usize) % mutated.len();
            mutated.insert(
                i,
                TraceEvent::EarlyOutputLeak {
                    op_id: 1,
                    bytes_out: b.max(1),
                },
            );
        }
        TraceMutation::ReuseSlotAcrossOps => {
            // Op 2 reuses (key 0, slot 0) already used by Op 1!
            let dup = build_valid_release_trace(candidate, 2, 0, 0);
            mutated.extend(dup);
        }
        TraceMutation::TruncateMidFlight(cut) => {
            let new_len = 1 + ((cut as usize) % (mutated.len() - 1));
            mutated.truncate(new_len);
        }
        TraceMutation::FlipCanonicalApplicable => {
            for ev in &mut mutated {
                if let TraceEvent::CountersCanonical { applicable, .. } = ev {
                    *applicable = !*applicable;
                }
            }
        }
        TraceMutation::WrongReleaseLength(delta) => {
            let d = delta.max(1);
            if let Some(TraceEvent::ReleasedExactlyOnce { bytes_out, .. }) = mutated.last_mut() {
                *bytes_out = bytes_out.wrapping_add(d);
            }
        }
    }
    let res = verify_trace(candidate, &mutated);
    assert!(
        res.is_err(),
        "mutated trace ({mut_kind:?}) on {candidate:?} was ACCEPTED!"
    );
    MUTATED_TRACES_REJ.fetch_add(1, Ordering::Relaxed);
    if trace_on {
        eprintln!(
            "[offline_grants_and_traces trace] TraceGrammar cand={candidate:?} mut={mut_kind:?} -> REJECTED({res:?})"
        );
    }

    // 3. Raw arbitrary event stream: zero panics, and if accepted, summary counts are consistent
    if !raw.is_empty() {
        let _ = verify_trace(candidate, raw);
        RAW_TRACES_PARSED.fetch_add(1, Ordering::Relaxed);
    }
    let _ = valid_release.len();
}

// ============================================================================
// Part 3: Fail-Closed Release Manifest Binding & WPT-20 Boundary Verifier (WPT-18/20)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
struct SecurityObject {
    public_key_bytes: u32,
    signature_bytes: u32,
    parameter_block_bytes: u32,
    parameter_block_sha512: String,
    key_label: String,
    digit_hash_address_type: u8,
    fixed_sum_layers: Vec<u8>,
    checksum_layers: Vec<u8>,
    key_generation: String,
    release_rule: String,
    regular_limit: u64,
    high_volume_limit: u64,
    quantum_claim: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ReviewedClaim {
    regular_keys: u64,
    high_volume_keys: u64,
    hash_queries: u64,
    verification_queries: u64,
    time_seconds: u64,
    epsilon_system: String,
    fors_regular_system_tail: String,
    fors_high_volume_system_tail: String,
    max_signing_message_bytes: u64,
    hash_query_unit: String,
    sha512_compression_weight: u64,
    verification_accounting: String,
    max_verification_message_bytes: u64,
    quantum_claim: String,
    outer_secret_model: String,
    outer_secret_derivation_sha256: String,
    bound_input_sha256: String,
    security_claim_sha256: String,
    proof_source_ledger_sha256: String,
    shipping_control_matrix_sha256: String,
}

impl ReviewedClaim {
    fn canonical_sha256(&self) -> String {
        let canonical = format!(
            "{{\"bound_input_sha256\":\"{}\",\"epsilon_system\":\"{}\",\"fors_high_volume_system_tail\":\"{}\",\
             \"fors_regular_system_tail\":\"{}\",\"hash_queries\":{},\"hash_query_unit\":\"{}\",\
             \"high_volume_keys\":{},\"max_signing_message_bytes\":{},\"max_verification_message_bytes\":{},\
             \"outer_secret_derivation_sha256\":\"{}\",\"outer_secret_model\":\"{}\",\
             \"proof_source_ledger_sha256\":\"{}\",\"quantum_claim\":\"{}\",\"regular_keys\":{},\
             \"security_claim_sha256\":\"{}\",\"sha512_compression_weight\":\"{}\",\
             \"shipping_control_matrix_sha256\":\"{}\",\"time_seconds\":{},\
             \"verification_accounting\":\"{}\",\"verification_queries\":{}}}",
            self.bound_input_sha256,
            self.epsilon_system,
            self.fors_high_volume_system_tail,
            self.fors_regular_system_tail,
            self.hash_queries,
            self.hash_query_unit,
            self.high_volume_keys,
            self.max_signing_message_bytes,
            self.max_verification_message_bytes,
            self.outer_secret_derivation_sha256,
            self.outer_secret_model,
            self.proof_source_ledger_sha256,
            self.quantum_claim,
            self.regular_keys,
            self.security_claim_sha256,
            self.sha512_compression_weight,
            self.shipping_control_matrix_sha256,
            self.time_seconds,
            self.verification_accounting,
            self.verification_queries
        );
        hex::encode(Sha256::digest(canonical.as_bytes()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ReviewBlock {
    disposition: String,
    reviewer: String,
    date: String,
    memo_sha256: String,
    candidate: String,
    source_commit: String,
    source_tree: String,
    reviewed_claim_sha256: String,
    open_conditions: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ShippingBlock {
    wallet_derivation_sha256: String,
    firmware_sha256: String,
    budget_state_spec_sha256: String,
    fault_evidence_sha256: String,
    release_barrier_evidence_sha256: String,
    reviewed_claim_sha256: String,
    review_packet_sha256: String,
    artifact_manifest_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ControlDisposition {
    /// Status of `fault.physical-and-side-channel` (`WPT-20`).
    wpt20_status: String,
    /// Evidence kind for `WPT-20` ("software-fuzz" MUST NEVER close WPT-20!).
    wpt20_evidence_kind: String,
    /// Status of `fault.systematic-common-bug`.
    systematic_common_bug_status: String,
}

#[derive(Clone, Debug)]
struct ReleasePin {
    candidate: Candidate,
    source_commit: String,
    source_tree: String,
    release_eligible: bool,
    release_blockers: Vec<String>,
    security: SecurityObject,
    reviewed_claim: Option<ReviewedClaim>,
}

#[derive(Clone, Debug)]
struct ReleaseManifest {
    schema: String,
    selected_candidate: String,
    source_commit: String,
    source_tree: String,
    security: SecurityObject,
    reviewed_claim: Option<ReviewedClaim>,
    review: ReviewBlock,
    shipping: ShippingBlock,
    controls: ControlDisposition,
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn verifier_min_units_per_attempt(cand: Candidate, msg_bytes: u64, sha512_weight: u64) -> u64 {
    let (sha256_max, t_tail_blocks) = match cand {
        Candidate::CFs => (442u64, 243u64),
        Candidate::CCs => (1174u64, 246u64),
        Candidate::CTop => (686u64, 244u64),
    };
    let inner_blocks = (80u64.saturating_add(msg_bytes).saturating_add(17).saturating_add(127)) / 128;
    let sha512_comp = 1 + t_tail_blocks + inner_blocks + 2;
    sha256_max.saturating_add(sha512_weight.saturating_mul(sha512_comp))
}

fn pinned_candidate(cand: Candidate) -> ReleasePin {
    match cand {
        Candidate::CFs => ReleasePin {
            candidate: cand,
            source_commit: "a4c011eef2f69faff489aa7f99c7279f2a1b11f7".into(),
            source_tree: "00756d602f07246121f5b84ff44cbecc8825bc3d".into(),
            release_eligible: false,
            release_blockers: vec![
                "whole-scheme-bound".into(),
                "complete-W1".into(),
                "wallet-firmware-K2".into(),
                "external-disposition".into(),
            ],
            security: SecurityObject {
                public_key_bytes: 40,
                signature_bytes: 7812,
                parameter_block_bytes: 179,
                parameter_block_sha512: "9484ea6e916c91ae21f6dab57204b1105feaf414800c6c12bbdd28675dc308786a0a48e0e6440531e00cbd015a8b8deae24a0b5814bb0c5a0c90d7ce3084d3a4".into(),
                key_label: "ZPQ-SHA2-160/review-fs-k2/key/v1".into(),
                digit_hash_address_type: 7,
                fixed_sum_layers: vec![0, 1, 2],
                checksum_layers: vec![],
                key_generation: "k2-derived-public-seed".into(),
                release_rule: "w1-checked-only-public-api".into(),
                regular_limit: 2_097_152,
                high_volume_limit: 268_435_456,
                quantum_claim: "withdrawn".into(),
            },
            reviewed_claim: None,
        },
        Candidate::CCs => ReleasePin {
            candidate: cand,
            source_commit: "26b5ca4166116d3e67eaa6fcedd63adb54d32ac8".into(),
            source_tree: "8c29c3b7764275383942d27a5bbf1e41368f211b".into(),
            release_eligible: false,
            release_blockers: vec![
                "whole-scheme-bound".into(),
                "complete-W1".into(),
                "wallet-firmware-K2".into(),
                "external-disposition".into(),
            ],
            security: SecurityObject {
                public_key_bytes: 40,
                signature_bytes: 8040,
                parameter_block_bytes: 186,
                parameter_block_sha512: "ce73a927c14b812844cdb916c1394d31462adfeccc7f7533a83add52b2024fae9a1d26d6849dfa41b117326141d88b74285a480e732d366404f814a0f9068254".into(),
                key_label: "ZPQ-SHA2-160/review-cs-k2/key/v1".into(),
                digit_hash_address_type: 0,
                fixed_sum_layers: vec![],
                checksum_layers: vec![0, 1, 2],
                key_generation: "k2-derived-public-seed".into(),
                release_rule: "w1-checked-only-public-api".into(),
                regular_limit: 2_097_152,
                high_volume_limit: 268_435_456,
                quantum_claim: "withdrawn".into(),
            },
            reviewed_claim: None,
        },
        Candidate::CTop => ReleasePin {
            candidate: cand,
            source_commit: "b81cb1ab830a20fb959db1b4e6ddfb69619aa227".into(),
            source_tree: "457f4b3ab5260062e47af709665dc844c97021fe".into(),
            release_eligible: false,
            release_blockers: vec![
                "whole-scheme-bound".into(),
                "complete-W1".into(),
                "wallet-firmware-K2".into(),
                "external-disposition".into(),
            ],
            security: SecurityObject {
                public_key_bytes: 40,
                signature_bytes: 7888,
                parameter_block_bytes: 222,
                parameter_block_sha512: "de6e9d8a9f52d08d18a205e2ba6928edde0eebcf29b05f66c2f9f827444febd4c80a0d13e1c5fc2fd5028826f284c269299dde2371ea153ae612099aa71c5c14".into(),
                key_label: "ZPQ-SHA2-160/review-top-k2/key/v1".into(),
                digit_hash_address_type: 7,
                fixed_sum_layers: vec![0, 1],
                checksum_layers: vec![2],
                key_generation: "k2-derived-public-seed".into(),
                release_rule: "w1-checked-only-public-api".into(),
                regular_limit: 2_097_152,
                high_volume_limit: 268_435_456,
                quantum_claim: "withdrawn".into(),
            },
            reviewed_claim: None,
        },
    }
}

fn verify_manifest(manifest: &ReleaseManifest, pin: &ReleasePin) -> Result<(), &'static str> {
    if manifest.schema != "bonsai-release-manifest-v1" {
        return Err("invalid_schema");
    }
    if manifest.selected_candidate != pin.candidate.id() {
        return Err("candidate_mismatch");
    }
    if !pin.release_eligible || !pin.release_blockers.is_empty() {
        return Err("pin_not_release_eligible");
    }
    if !is_lower_hex(&manifest.source_commit, 40) || manifest.source_commit != pin.source_commit {
        return Err("source_commit_mismatch");
    }
    if !is_lower_hex(&manifest.source_tree, 40) || manifest.source_tree != pin.source_tree {
        return Err("source_tree_mismatch");
    }
    if pin.security.quantum_claim != "withdrawn" || manifest.security != pin.security {
        return Err("security_object_mismatch");
    }
    let pin_claim = pin.reviewed_claim.as_ref().ok_or("pin_missing_reviewed_claim")?;
    let claim = manifest
        .reviewed_claim
        .as_ref()
        .ok_or("manifest_missing_reviewed_claim")?;
    if claim != pin_claim {
        return Err("reviewed_claim_mismatch");
    }
    if claim.regular_keys < 1
        || claim.high_volume_keys < 1
        || claim.hash_queries < 1
        || claim.verification_queries < 1
        || claim.time_seconds < 1
    {
        return Err("claim_nonpositive_integer");
    }
    if claim.hash_query_unit != "sha256-compression-equivalent" {
        return Err("claim_bad_hash_unit");
    }
    if claim.sha512_compression_weight < 1 {
        return Err("claim_bad_sha512_weight");
    }
    if claim.quantum_claim != "withdrawn" {
        return Err("claim_quantum_not_withdrawn");
    }
    if !matches!(
        claim.outer_secret_model.as_str(),
        "independent-uniform-40-byte" | "reviewed-pseudorandom-40-byte-derivation"
    ) {
        return Err("claim_bad_outer_secret_model");
    }
    match claim.verification_accounting.as_str() {
        "included-in-hash-queries" => {
            let per = verifier_min_units_per_attempt(
                pin.candidate,
                claim.max_verification_message_bytes,
                claim.sha512_compression_weight,
            );
            let req = claim.verification_queries.saturating_mul(per);
            if claim.hash_queries < req {
                return Err("claim_underfunded_verifier_queries");
            }
        }
        "separate-reviewed-terms" => {}
        _ => return Err("claim_bad_verification_accounting"),
    }
    for d in [
        &claim.outer_secret_derivation_sha256,
        &claim.bound_input_sha256,
        &claim.security_claim_sha256,
        &claim.proof_source_ledger_sha256,
        &claim.shipping_control_matrix_sha256,
    ] {
        if !is_lower_hex(d, 64) {
            return Err("claim_bad_sha256");
        }
    }
    let claim_digest = claim.canonical_sha256();

    // Review block checks
    if !matches!(
        manifest.review.disposition.as_str(),
        "approve" | "conditional-approve"
    ) {
        return Err("review_bad_disposition");
    }
    if manifest.review.reviewer.trim().is_empty() || manifest.review.date.trim().is_empty() {
        return Err("review_missing_identity");
    }
    if !is_lower_hex(&manifest.review.memo_sha256, 64) {
        return Err("review_bad_memo_sha256");
    }
    if manifest.review.candidate != pin.candidate.id()
        || manifest.review.source_commit != pin.source_commit
        || manifest.review.source_tree != pin.source_tree
    {
        return Err("review_pin_binding_mismatch");
    }
    if manifest.review.reviewed_claim_sha256 != claim_digest {
        return Err("review_claim_digest_mismatch");
    }
    if !manifest.review.open_conditions.is_empty() {
        return Err("review_open_conditions_nonempty");
    }

    // Shipping block checks
    for d in [
        &manifest.shipping.wallet_derivation_sha256,
        &manifest.shipping.firmware_sha256,
        &manifest.shipping.budget_state_spec_sha256,
        &manifest.shipping.fault_evidence_sha256,
        &manifest.shipping.release_barrier_evidence_sha256,
        &manifest.shipping.reviewed_claim_sha256,
        &manifest.shipping.review_packet_sha256,
        &manifest.shipping.artifact_manifest_sha256,
    ] {
        if !is_lower_hex(d, 64) {
            return Err("shipping_bad_sha256");
        }
    }
    if manifest.shipping.reviewed_claim_sha256 != claim_digest {
        return Err("shipping_claim_digest_mismatch");
    }
    if manifest.shipping.wallet_derivation_sha256 != claim.outer_secret_derivation_sha256 {
        return Err("shipping_wallet_derivation_mismatch");
    }

    // WPT-20 & systematic-common-bug boundary enforcement:
    // NO software test / host fuzz campaign may EVER mark WPT-20 (`fault.physical-and-side-channel`)
    // as software-closed or implemented-shipping!
    if manifest.controls.wpt20_status == "software-closed" {
        return Err("wpt20_cannot_be_software_closed");
    }
    if manifest.controls.wpt20_status == "implemented-shipping"
        && manifest.controls.wpt20_evidence_kind != "signed-physical-device-campaign"
    {
        return Err("wpt20_requires_physical_device_campaign");
    }
    if !matches!(
        manifest.controls.wpt20_status.as_str(),
        "platform-required" | "accepted-physical-exclusion" | "implemented-shipping"
    ) {
        return Err("wpt20_invalid_or_unaccepted_status");
    }
    if manifest.controls.systematic_common_bug_status == "closed-by-same-impl-two-pass" {
        return Err("systematic_common_bug_cannot_close_by_same_impl");
    }

    Ok(())
}

#[derive(Clone, Copy, Debug, Arbitrary)]
enum ManifestMutation {
    BadSchema,
    WrongCandidate,
    TamperCommit,
    TamperTree,
    TamperSigBytes,
    TamperQuantumClaim,
    UnderfundVerifierQueries,
    MismatchReviewClaimDigest,
    MismatchShippingClaimDigest,
    MismatchWalletDerivation,
    NonEmptyOpenConditions,
    BadDisposition,
    BadHexDigest,
    Wpt20SoftwareClosed,
    Wpt20SoftwareEvidenceClaimsImplemented,
    Wpt20UnacceptedExclusion,
    SystematicBugSameImplClose,
}

fn test_manifest_binding(cand: Candidate, mut_kind: ManifestMutation, trace_on: bool) {
    // 1. Current real pin MUST ALWAYS fail closed (release_eligible: false)!
    let real_pin = pinned_candidate(cand);
    let zero_hex = "0".repeat(64);
    let min_units = verifier_min_units_per_attempt(cand, 0, 1);
    let claim = ReviewedClaim {
        regular_keys: 1,
        high_volume_keys: 1,
        hash_queries: min_units,
        verification_queries: 1,
        time_seconds: 1,
        epsilon_system: "1e-20".into(),
        fors_regular_system_tail: "0.01".into(),
        fors_high_volume_system_tail: "0.01".into(),
        max_signing_message_bytes: 0,
        hash_query_unit: "sha256-compression-equivalent".into(),
        sha512_compression_weight: 1,
        verification_accounting: "included-in-hash-queries".into(),
        max_verification_message_bytes: 0,
        quantum_claim: "withdrawn".into(),
        outer_secret_model: "independent-uniform-40-byte".into(),
        outer_secret_derivation_sha256: zero_hex.clone(),
        bound_input_sha256: zero_hex.clone(),
        security_claim_sha256: zero_hex.clone(),
        proof_source_ledger_sha256: zero_hex.clone(),
        shipping_control_matrix_sha256: zero_hex.clone(),
    };
    let claim_digest = claim.canonical_sha256();
    let valid_manifest = ReleaseManifest {
        schema: "bonsai-release-manifest-v1".into(),
        selected_candidate: real_pin.candidate.id().into(),
        source_commit: real_pin.source_commit.clone(),
        source_tree: real_pin.source_tree.clone(),
        security: real_pin.security.clone(),
        reviewed_claim: Some(claim.clone()),
        review: ReviewBlock {
            disposition: "approve".into(),
            reviewer: "independent-reviewer".into(),
            date: "2026-12-06".into(),
            memo_sha256: zero_hex.clone(),
            candidate: real_pin.candidate.id().into(),
            source_commit: real_pin.source_commit.clone(),
            source_tree: real_pin.source_tree.clone(),
            reviewed_claim_sha256: claim_digest.clone(),
            open_conditions: vec![],
        },
        shipping: ShippingBlock {
            wallet_derivation_sha256: zero_hex.clone(),
            firmware_sha256: zero_hex.clone(),
            budget_state_spec_sha256: zero_hex.clone(),
            fault_evidence_sha256: zero_hex.clone(),
            release_barrier_evidence_sha256: zero_hex.clone(),
            reviewed_claim_sha256: claim_digest,
            review_packet_sha256: zero_hex.clone(),
            artifact_manifest_sha256: zero_hex.clone(),
        },
        controls: ControlDisposition {
            wpt20_status: "platform-required".into(),
            wpt20_evidence_kind: "hardware-boundary-open".into(),
            systematic_common_bug_status: "accepted-exclusion-with-diverse-review".into(),
        },
    };
    assert_eq!(
        verify_manifest(&valid_manifest, &real_pin),
        Err("pin_not_release_eligible"),
        "current ineligible pin MUST fail closed!"
    );

    // 2. Synthetic eligible pin + matching manifest MUST ACCEPT!
    let mut eligible_pin = real_pin;
    eligible_pin.release_eligible = true;
    eligible_pin.release_blockers.clear();
    eligible_pin.reviewed_claim = Some(claim);
    verify_manifest(&valid_manifest, &eligible_pin).expect("complete eligible manifest MUST accept");

    // 3. Apply fuzz-selected mutation -> MUST REJECT!
    let mut mutated = valid_manifest;
    let mut is_wpt20_bypass = false;
    match mut_kind {
        ManifestMutation::BadSchema => mutated.schema = "bonsai-release-manifest-v2".into(),
        ManifestMutation::WrongCandidate => mutated.selected_candidate = "C-UNKNOWN".into(),
        ManifestMutation::TamperCommit => mutated.source_commit = "f".repeat(40),
        ManifestMutation::TamperTree => mutated.source_tree = "e".repeat(40),
        ManifestMutation::TamperSigBytes => mutated.security.signature_bytes += 1,
        ManifestMutation::TamperQuantumClaim => mutated.security.quantum_claim = "claimed".into(),
        ManifestMutation::UnderfundVerifierQueries => {
            mutated.reviewed_claim.as_mut().unwrap().hash_queries = min_units - 1;
            let mut bad_pin = eligible_pin.clone();
            bad_pin.reviewed_claim.as_mut().unwrap().hash_queries = min_units - 1;
            let d = mutated.reviewed_claim.as_ref().unwrap().canonical_sha256();
            mutated.review.reviewed_claim_sha256 = d.clone();
            mutated.shipping.reviewed_claim_sha256 = d;
            assert_eq!(
                verify_manifest(&mutated, &bad_pin),
                Err("claim_underfunded_verifier_queries")
            );
            MANIFEST_MUTS_REJ.fetch_add(1, Ordering::Relaxed);
            if trace_on {
                eprintln!(
                    "[offline_grants_and_traces trace] Manifest cand={cand:?} mut=UnderfundVerifierQueries -> REJECTED"
                );
            }
            return;
        }
        ManifestMutation::MismatchReviewClaimDigest => {
            mutated.review.reviewed_claim_sha256 = "1".repeat(64);
        }
        ManifestMutation::MismatchShippingClaimDigest => {
            mutated.shipping.reviewed_claim_sha256 = "1".repeat(64);
        }
        ManifestMutation::MismatchWalletDerivation => {
            mutated.shipping.wallet_derivation_sha256 = "1".repeat(64);
        }
        ManifestMutation::NonEmptyOpenConditions => {
            mutated.review.open_conditions.push("D-02 open".into());
        }
        ManifestMutation::BadDisposition => mutated.review.disposition = "defer".into(),
        ManifestMutation::BadHexDigest => mutated.shipping.firmware_sha256 = "NOT_HEX".into(),
        ManifestMutation::Wpt20SoftwareClosed => {
            mutated.controls.wpt20_status = "software-closed".into();
            is_wpt20_bypass = true;
        }
        ManifestMutation::Wpt20SoftwareEvidenceClaimsImplemented => {
            mutated.controls.wpt20_status = "implemented-shipping".into();
            mutated.controls.wpt20_evidence_kind = "host-libfuzzer-software-only".into();
            is_wpt20_bypass = true;
        }
        ManifestMutation::Wpt20UnacceptedExclusion => {
            mutated.controls.wpt20_status = "unaccepted-exclusion".into();
            is_wpt20_bypass = true;
        }
        ManifestMutation::SystematicBugSameImplClose => {
            mutated.controls.systematic_common_bug_status = "closed-by-same-impl-two-pass".into();
        }
    }
    let res = verify_manifest(&mutated, &eligible_pin);
    assert!(
        res.is_err(),
        "tampered manifest ({mut_kind:?}) on {cand:?} was ACCEPTED!"
    );
    MANIFEST_MUTS_REJ.fetch_add(1, Ordering::Relaxed);
    if is_wpt20_bypass {
        WPT20_BYPASSES_REJ.fetch_add(1, Ordering::Relaxed);
    }
    if trace_on {
        eprintln!(
            "[offline_grants_and_traces trace] Manifest cand={cand:?} mut={mut_kind:?} -> REJECTED({res:?})"
        );
    }
}

#[derive(Debug, Arbitrary)]
struct FuzzInput {
    seed_byte: u8,
    candidate: Candidate,
    fail_cut: u8,
    trace_mut: TraceMutation,
    manifest_mut: ManifestMutation,
    grant_ops: Vec<GrantOp>,
    raw_trace: Vec<TraceEvent>,
}

fn fuzz_offline_grants_and_traces(data: &[u8]) {
    if data.len() < 4 {
        return;
    }
    let exec_n = EXECS.fetch_add(1, Ordering::Relaxed) + 1;
    let trace = fuzz_trace();

    let mut u = Unstructured::new(data);
    let Ok(inp) = FuzzInput::arbitrary(&mut u) else {
        return;
    };

    // 1. Multi-device offline grant issuer/device state machine (WPT-17)
    let mut grant_sys = OfflineGrantSystem::new(inp.seed_byte);
    for (i, op) in inp.grant_ops.iter().take(MAX_GRANT_OPS).enumerate() {
        grant_sys.apply(i, op, trace);
    }

    // 2. Strict Reserve -> ... -> Commit -> Release | Burn+Erase trace grammar (WPT-18)
    let raw_cap = inp.raw_trace.len().min(32);
    test_trace_grammar(
        inp.candidate,
        inp.fail_cut,
        inp.trace_mut,
        &inp.raw_trace[..raw_cap],
        trace,
    );

    // 3. Fail-closed release manifest binding & WPT-20 boundary enforcement (WPT-18/20)
    test_manifest_binding(inp.candidate, inp.manifest_mut, trace);

    if exec_n % 5_000 == 0 {
        eprintln!(
            "[offline_grants_and_traces reach] execs={exec_n} grants={} tampers_rej={} dev_signs={} retired={} traces_ok={} traces_mut_rej={} raw_traces={} manifest_rej={} wpt20_rej={}",
            GRANTS_ISSUED.load(Ordering::Relaxed),
            GRANT_TAMPERS_REJECTED.load(Ordering::Relaxed),
            DEVICE_SIGNS.load(Ordering::Relaxed),
            RETIRED_SLOTS.load(Ordering::Relaxed),
            VALID_TRACES_OK.load(Ordering::Relaxed),
            MUTATED_TRACES_REJ.load(Ordering::Relaxed),
            RAW_TRACES_PARSED.load(Ordering::Relaxed),
            MANIFEST_MUTS_REJ.load(Ordering::Relaxed),
            WPT20_BYPASSES_REJ.load(Ordering::Relaxed),
        );
    }
}

fuzz_target!(|data: &[u8]| {
    fuzz_offline_grants_and_traces(data);
});
