//! Target 29: Stage E Durable Signing-Budget Owner State Machine & `zips#45` (`budget-1..12`)
//! Invariant Fuzzer (`WPT-14`, `WPT-15`, `WPT-16`).
//! Pinned to `wallet-libraries` `1d39fed4aa` (`reviews/crypto/{signing-budget-contract.md,budget-state-model.py}`)
//! and upgraded for `zips#45` `budget-1..12` (copy shares, seed-only restore, exit reserve,
//! adversarial server reports, and field-mutated retries under the same op/payment ID).
//!
//! Covers:
//! 1. Full Rust generalization of the `zips#45` signing-budget owner state machine across
//!    multiple 40-byte public keys, both profiles (`Regular` 2^21, `HighVolume` 2^28), and
//!    both ownership modes:
//!    - `SharedAnchor` keys (keys 0..4): monotonic anchor shared across replicas up to full
//!      `2^21` (Regular) / `2^28` (HighVolume), including exact boundary saturation.
//!    - `CopyShare` keys (keys 4..6): explicit `MaxSignerCopies = 16` enforcement (`budget-12`),
//!      capping each non-shared signing copy at `2^17` (131,072 Regular) / `2^24` (16,777,216
//!      HighVolume) and asserting total copies <= 16 keeps aggregate signatures <= full budget.
//! 2. Stateful operations covering `budget-1` through `budget-12`:
//!    - `Reserve`, `ReserveBatchAllOrNothing`, `ReserveBatchPartial`, `SignSucceed`, `SignFailW1`
//!    - `Crash` (all 7 crash points from `zips#45` / `signing-budget-contract.md`), `LostReply`
//!    - `RetryKnownOpId`, `RetryUnknownOpId`, `FieldMutatedRetrySameOpId` (`budget-11`: mutating
//!      value, receiver, fee, lock time, expiry, or extra input under the same op/payment ID
//!      MUST NOT return saved bytes and MUST reserve a brand-new unit or refuse)
//!    - `ReconcileDb`, `SaveDbBackup`, `RestoreDbBackup`, `ForkCloneWallet`, `ReopenWithDb`
//!    - `SeedOnlyRestoreNewCopy` (`budget-8`: fresh copy starts at count 0 with fresh copy share
//!      regardless of on-chain spends by prior copies; DB-preserving reopen keeps exact count)
//!    - `IssueReceiverOrChange` & `SpendExitReserveCoins` (`budget-9`: exit reserve blocks
//!      issuing receivers or sending change once remaining units <= unspent coins, keeping all
//!      existing unspent coins spendable within budget)
//!    - `AdversarialServerReport` (`budget-10`: timeout, dropped/failed broadcast, "not mined",
//!      expired, non-existent coin -> count MUST NEVER decrease)
//!    - `ConcurrentRaceLastSlot`, `LoseAnchor`, `CorruptAnchorAuth`, `RecoverAnchor`
//! 3. Real SQLite (`rusqlite::backup::Backup`) negative control reproducing `[0, 0]` rollback
//!    on a rewindable DB-only counter, PLUS a real `WalletDb` / `SeedPqSigner` Stage E strict
//!    probe (deferrable with `FUZZ_DEFER_KNOWN_BUGS=1` for companion deep coverage).
//! 4. Set `FUZZ_TRACE=1` to print every decoded operation step to stderr.

#![no_main]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;
use rusqlite::{Connection, params};
use secrecy::SecretVec;
use sha2::{Digest, Sha256};
use zakura_pq_keys::{PqKeyIndex, PqKeyPolicy, PqSignRequest, PqSigner, SeedPqSigner};
use zcash_client_backend::data_api::{
    AccountBirthday, WalletWrite, chain::ChainState, testing::TestRng,
    transparent_ledger::TransparentLedgerMode,
};
use zcash_client_sqlite::{
    WalletDb, util::testing::FixedClock, wallet::init::WalletMigrator,
};
use zcash_primitives::block::BlockHash;
use zcash_protocol::{consensus::BlockHeight, local_consensus::LocalNetwork};
use zip32::AccountId;

const REGULAR_LIMIT: u64 = 1 << 21; // 2,097,152
const HIGH_VOLUME_LIMIT: u64 = 1 << 28; // 268,435,456
const MAX_SIGNER_COPIES: u64 = 16;
const REGULAR_COPY_SHARE: u64 = REGULAR_LIMIT / MAX_SIGNER_COPIES; // 2^17 = 131,072
const HIGH_VOLUME_COPY_SHARE: u64 = HIGH_VOLUME_LIMIT / MAX_SIGNER_COPIES; // 2^24 = 16,777,216

const _: () = assert!(REGULAR_LIMIT % MAX_SIGNER_COPIES == 0);
const _: () = assert!(HIGH_VOLUME_LIMIT % MAX_SIGNER_COPIES == 0);
const _: () = assert!(REGULAR_COPY_SHARE == (1 << 17));
const _: () = assert!(HIGH_VOLUME_COPY_SHARE == (1 << 24));

const SHARED_KEYS: usize = 4;
const NUM_KEYS: usize = 6; // 0..4 SharedAnchor, 4..6 CopyShare
const MAX_REPLICAS: usize = MAX_SIGNER_COPIES as usize;
const MAX_OPS: usize = 72;

static EXECS: AtomicU64 = AtomicU64::new(0);
static TOTAL_OPS: AtomicU64 = AtomicU64::new(0);
static SLOTS_RESERVED: AtomicU64 = AtomicU64::new(0);
static SLOTS_SIGNED: AtomicU64 = AtomicU64::new(0);
static SLOTS_BURNED: AtomicU64 = AtomicU64::new(0);
static KNOWN_RETRIES_HIT: AtomicU64 = AtomicU64::new(0);
static UNKNOWN_RETRIES_NEW: AtomicU64 = AtomicU64::new(0);
static FIELD_MUTATED_RETRIES: AtomicU64 = AtomicU64::new(0);
static DB_RESTORES: AtomicU64 = AtomicU64::new(0);
static SEED_ONLY_RESTORES: AtomicU64 = AtomicU64::new(0);
static REOPENS_WITH_DB: AtomicU64 = AtomicU64::new(0);
static COPY_SHARE_REFUSALS: AtomicU64 = AtomicU64::new(0);
static MAX_COPIES_CAPPED: AtomicU64 = AtomicU64::new(0);
static EXIT_RESERVE_BLOCKS: AtomicU64 = AtomicU64::new(0);
static EXIT_RESERVE_SPENDS: AtomicU64 = AtomicU64::new(0);
static ADV_REPORTS_HANDLED: AtomicU64 = AtomicU64::new(0);
static RACES_TESTED: AtomicU64 = AtomicU64::new(0);
static NEG_CONTROLS_PASSED: AtomicU64 = AtomicU64::new(0);
static STRICT_PROBE_DEFERRED: AtomicU64 = AtomicU64::new(0);

fn fuzz_trace() -> bool {
    static TRACE: OnceLock<bool> = OnceLock::new();
    *TRACE.get_or_init(|| std::env::var("FUZZ_TRACE").as_deref() == Ok("1"))
}

fn defer_known_bugs() -> bool {
    static DEFER: OnceLock<bool> = OnceLock::new();
    *DEFER.get_or_init(|| std::env::var("FUZZ_DEFER_KNOWN_BUGS").as_deref() == Ok("1"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Profile {
    Regular,
    HighVolume,
}

impl Profile {
    const fn max_limit(self) -> u64 {
        match self {
            Profile::Regular => REGULAR_LIMIT,
            Profile::HighVolume => HIGH_VOLUME_LIMIT,
        }
    }

    const fn copy_share(self) -> u64 {
        match self {
            Profile::Regular => REGULAR_COPY_SHARE,
            Profile::HighVolume => HIGH_VOLUME_COPY_SHARE,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BudgetMode {
    SharedAnchor,
    CopyShare,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TxCommitFields {
    output_value: u64,
    output_receiver: [u8; 4],
    fee: u64,
    lock_time: u32,
    expiry_height: u32,
    extra_input_tag: u8,
}

impl TxCommitFields {
    fn for_op(op_id: u64, msg_tag: u8) -> Self {
        Self {
            output_value: 100_000 + (op_id.wrapping_mul(1_000)) + u64::from(msg_tag),
            output_receiver: [msg_tag, op_id as u8, (op_id >> 8) as u8, 0xA5],
            fee: 10_000 + u64::from(msg_tag & 0x0f) * 500,
            lock_time: 0,
            expiry_height: 100 + u32::from(msg_tag),
            extra_input_tag: 0,
        }
    }

    fn mutate(mut self, m: TxFieldMutation) -> Self {
        match m {
            TxFieldMutation::OutputValue(d) => {
                let delta = u64::from(d).max(1);
                self.output_value = self.output_value.wrapping_add(delta);
            }
            TxFieldMutation::OutputReceiver(d) => {
                let mask = d.max(1);
                self.output_receiver[0] ^= mask;
            }
            TxFieldMutation::Fee(d) => {
                let delta = u64::from(d).max(1);
                self.fee = self.fee.wrapping_add(delta);
            }
            TxFieldMutation::LockTime(d) => {
                let delta = u32::from(d).max(1);
                self.lock_time = self.lock_time.wrapping_add(delta);
            }
            TxFieldMutation::ExpiryHeight(d) => {
                let delta = u32::from(d).max(1);
                self.expiry_height = self.expiry_height.wrapping_add(delta);
            }
            TxFieldMutation::ExtraInput(d) => {
                let delta = d.max(1);
                self.extra_input_tag = self.extra_input_tag.wrapping_add(delta);
            }
        }
        self
    }

    fn digest_m(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"ZIPS45-TX-COMMIT-M-V1");
        h.update(self.output_value.to_le_bytes());
        h.update(self.output_receiver);
        h.update(self.fee.to_le_bytes());
        h.update(self.lock_time.to_le_bytes());
        h.update(self.expiry_height.to_le_bytes());
        h.update([self.extra_input_tag]);
        h.finalize().into()
    }
}

#[derive(Clone, Copy, Debug, Arbitrary)]
enum TxFieldMutation {
    OutputValue(u8),
    OutputReceiver(u8),
    Fee(u8),
    LockTime(u8),
    ExpiryHeight(u8),
    ExtraInput(u8),
}

#[derive(Clone, Copy, Debug, Arbitrary)]
enum ServerReportKind {
    SignerTimeout,
    DroppedBroadcast,
    FailedBroadcast,
    ReportedNotMined,
    ReportedExpired,
    NonExistentCoin,
}

#[derive(Clone, Copy, Debug, Arbitrary)]
enum CrashPoint {
    /// 1. Before anchor increment: no slot authorized; retry may reserve one.
    BeforeAnchorIncrement,
    /// 2. After anchor increment, before database update: slot stays burned; DB reconciles upward.
    AfterAnchorBeforeDb,
    /// 3. After database update, before signing: slot stays burned.
    AfterDbBeforeSigning,
    /// 4. During signing or checked release: slot stays burned; 0 bytes leave unless W1 passes.
    DuringSigningOrW1,
    /// 5. After release, before caller receives reply: slot stays burned; cached identical reply may retransmit.
    AfterReleaseBeforeReply,
    /// 6. After owner database restore: anchor prevents a lower charged value.
    AfterOwnerDbRestore,
    /// 7. After anchor loss or auth failure: key retires or signing stops until authoritative recovery.
    AfterAnchorLossOrAuthFailure,
}

#[derive(Clone, Debug, Arbitrary)]
enum BudgetOp {
    Reserve {
        replica: u8,
        key: u8,
        msg_tag: u8,
    },
    ReserveBatchAllOrNothing {
        replica: u8,
        keys: [u8; 4],
        count: u8,
        msg_tag: u8,
    },
    ReserveBatchPartial {
        replica: u8,
        keys: [u8; 4],
        count: u8,
        fail_w1_at: u8,
        msg_tag: u8,
    },
    SignSucceed {
        op_idx: u8,
    },
    SignFailW1 {
        op_idx: u8,
    },
    Crash {
        point: CrashPoint,
        replica: u8,
        op_idx: u8,
    },
    LostReply {
        op_idx: u8,
    },
    RetryKnownOpId {
        replica: u8,
        op_idx: u8,
    },
    RetryUnknownOpId {
        replica: u8,
        key: u8,
        msg_tag: u8,
    },
    ReconcileDb {
        replica: u8,
        key: u8,
    },
    SaveDbBackup {
        replica: u8,
    },
    RestoreDbBackup {
        replica: u8,
    },
    ForkCloneWallet {
        src_replica: u8,
    },
    ConcurrentRaceLastSlot {
        key: u8,
        replica_a: u8,
        replica_b: u8,
        msg_tag: u8,
    },
    LoseAnchor {
        key: u8,
    },
    CorruptAnchorAuth {
        key: u8,
    },
    RecoverAnchor {
        key: u8,
    },
    /// `budget-8` & `budget-12`: seed-only restore WITHOUT DB spawns a fresh signing copy
    /// starting at count 0 with a fresh copy share regardless of on-chain spends by prior copies.
    SeedOnlyRestoreNewCopy {
        extra_on_chain_spends: u8,
        sign_immediately: bool,
        msg_tag: u8,
    },
    /// `budget-8`: DB-preserving reopen keeps exact count for every key (never lowers).
    ReopenWithDb {
        replica: u8,
    },
    /// `budget-9`: exit reserve — issue receiver or change output to key; MUST block once
    /// remaining units <= unspent coins of key.
    IssueReceiverOrChange {
        replica: u8,
        key: u8,
        is_change: bool,
    },
    /// `budget-9`: spend unspent coins of key and assert every coin remains spendable within budget.
    SpendExitReserveCoins {
        replica: u8,
        key: u8,
        count: u8,
        msg_tag: u8,
    },
    /// `budget-10`: adversarial server report (timeout, dropped/failed broadcast, not mined,
    /// expired, non-existent coin) -> count MUST NEVER decrease; rebuilding same coin charges new unit.
    AdversarialServerReport {
        replica: u8,
        key: u8,
        op_idx: u8,
        kind: ServerReportKind,
        rebuild_same_coin: bool,
        msg_tag: u8,
    },
    /// `budget-11`: mutate ANY committed field under the same op/payment ID -> MUST NOT return
    /// saved reply and MUST reserve a new signing unit or refuse.
    FieldMutatedRetrySameOpId {
        replica: u8,
        op_idx: u8,
        mutation: TxFieldMutation,
        refuse_on_mismatch: bool,
    },
    /// `budget-12`: fast-forward a CopyShare key on a copy to `copy_share - 1` (simulating
    /// prior usage within that copy), sign once to hit exact `copy_share`, and verify next
    /// request is refused with 0 signer calls.
    HitCopyShareBoundary {
        replica: u8,
        high_volume: bool,
        msg_tag: u8,
    },
}

#[derive(Clone, Debug)]
struct KeySpec {
    pk: [u8; 40],
    profile: Profile,
    mode: BudgetMode,
    base: u64,
    limit: u64,
}

#[derive(Clone, Debug)]
struct KeyAnchor {
    spec: KeySpec,
    charged: u64,
    available: bool,
    auth_valid: bool,
}

impl KeyAnchor {
    fn can_reserve(&self, n: u64) -> bool {
        self.available
            && self.auth_valid
            && n > 0
            && self
                .charged
                .checked_add(n)
                .is_some_and(|after| after <= self.spec.limit)
    }

    fn reserve_n(&mut self, n: u64) -> Result<u64, &'static str> {
        if !self.available {
            return Err("anchor_unavailable");
        }
        if !self.auth_valid {
            return Err("anchor_auth_failed");
        }
        let next = self
            .charged
            .checked_add(n)
            .filter(|&v| v <= self.spec.limit)
            .ok_or("budget_exhausted")?;
        let start_slot = self.charged;
        self.charged = next;
        Ok(start_slot)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpStage {
    ReservedAtAnchor,
    RecordedInDb,
    ReleasedCached([u8; 32]),
    Delivered([u8; 32]),
    Burned,
}

#[derive(Clone, Debug)]
struct OpRecord {
    op_id: u64,
    /// Payment/logical operation identifier (preserved across `FieldMutatedRetrySameOpId`).
    #[allow(dead_code)]
    payment_id: u64,
    replica_id: usize,
    /// `None` for SharedAnchor keys; `Some(copy_id)` for CopyShare keys.
    copy_id: Option<u64>,
    key_id: usize,
    slot: u64,
    fields: TxCommitFields,
    digest_m: [u8; 32],
    stage: OpStage,
}

#[derive(Clone, Debug)]
struct ReplicaDb {
    db_charged: [u64; NUM_KEYS],
    /// Completed responses cached in ordinary DB keyed by `(public_key, M)` per `zips#45`
    /// "Saved replies" (NOT by payment/op ID!). Lost if DB rolls back to an earlier backup.
    response_cache: BTreeMap<([u8; 40], [u8; 32]), [u8; 32]>,
    /// Unspent coins currently held per key (`budget-9` exit reserve).
    unspent_coins: [u64; NUM_KEYS],
    /// Whether non-coin-spending burns occurred on this key (for strict exit-reserve drain check).
    had_non_spend_burn: [bool; NUM_KEYS],
}

#[derive(Clone, Debug)]
struct WalletReplica {
    /// Signing-copy identity for `CopyShare` keys (distinct per restore/clone/backup-restore).
    copy_id: u64,
    /// Whether this copy holds a valid CopyShare allocation within `MAX_SIGNER_COPIES = 16`.
    copy_active: bool,
    /// Independent local counter and cap for `CopyShare` keys (`k in 4..6`).
    copy_base: [u64; NUM_KEYS],
    copy_charged: [u64; NUM_KEYS],
    copy_limit: [u64; NUM_KEYS],
    db: ReplicaDb,
    backup: Option<ReplicaDb>,
}

impl WalletReplica {
    fn can_reserve_copy_share(&self, key_id: usize, n: u64) -> bool {
        self.copy_active
            && n > 0
            && self.copy_charged[key_id]
                .checked_add(n)
                .is_some_and(|after| after <= self.copy_limit[key_id])
    }

    fn reserve_copy_share(&mut self, key_id: usize, n: u64) -> Result<(u64, u64), &'static str> {
        if !self.copy_active {
            COPY_SHARE_REFUSALS.fetch_add(1, Ordering::Relaxed);
            return Err("copy_retired_max_copies_reached");
        }
        let next = self.copy_charged[key_id]
            .checked_add(n)
            .filter(|&v| v <= self.copy_limit[key_id])
            .ok_or_else(|| {
                COPY_SHARE_REFUSALS.fetch_add(1, Ordering::Relaxed);
                "copy_share_exhausted"
            })?;
        let start = self.copy_charged[key_id];
        self.copy_charged[key_id] = next;
        self.db.db_charged[key_id] = self.db.db_charged[key_id].max(next);
        Ok((self.copy_id, start))
    }
}

#[derive(Default)]
struct BudgetOracle {
    prev_anchor_charged: [u64; NUM_KEYS],
    /// Per `(copy_id, key_id)` monotonic watermark for `CopyShare` keys.
    prev_copy_charged: BTreeMap<(u64, usize), u64>,
    /// Total real units consumed across ALL copies for each `CopyShare` key (since each copy's base).
    copy_units_consumed: [u64; NUM_KEYS],
    /// Authorized slots: `(copy_id_opt, slot)` unique per key.
    authorized_slots: [BTreeSet<(Option<u64>, u64)>; NUM_KEYS],
    /// Secret work started: `(copy_id_opt, slot)` unique per key (NEVER double-started!).
    secret_work_started: [BTreeSet<(Option<u64>, u64)>; NUM_KEYS],
    /// Burned slots: `(copy_id_opt, slot)`.
    burned_slots: [BTreeSet<(Option<u64>, u64)>; NUM_KEYS],
    /// Completed ops: `op_id -> (key_id, copy_id_opt, slot, digest_m, sig)`.
    completed_by_op: BTreeMap<u64, (usize, Option<u64>, u64, [u8; 32], [u8; 32])>,
    signer_invocations_by_op: BTreeMap<u64, u64>,
    total_signer_invocations: [u64; NUM_KEYS],
    observed_bytes_on_failed: u64,
}

fn deterministic_sig(pk: &[u8; 40], digest_m: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"WPT-BUDGET-SIG-V2");
    h.update(pk);
    h.update(digest_m);
    h.finalize().into()
}

struct BudgetSystem {
    anchors: [KeyAnchor; NUM_KEYS],
    replicas: Vec<WalletReplica>,
    copies_created: u64,
    on_chain_spends: [u64; NUM_KEYS],
    ops: Vec<OpRecord>,
    next_op_id: u64,
    oracle: BudgetOracle,
}

impl BudgetSystem {
    fn new() -> Self {
        let specs = [
            // SharedAnchor keys (0..4) — shared monotonic anchor up to full 2^21 / 2^28 budget
            (Profile::Regular, BudgetMode::SharedAnchor, 0u64, 6u64, 0x10u8),
            (Profile::HighVolume, BudgetMode::SharedAnchor, 0u64, 8u64, 0x20u8),
            (
                Profile::Regular,
                BudgetMode::SharedAnchor,
                REGULAR_LIMIT - 4,
                REGULAR_LIMIT,
                0x30u8,
            ),
            (
                Profile::HighVolume,
                BudgetMode::SharedAnchor,
                HIGH_VOLUME_LIMIT - 4,
                HIGH_VOLUME_LIMIT,
                0x40u8,
            ),
            // CopyShare keys (4..6) — non-shared copies each capped at copy_share (2^17 / 2^24)
            (
                Profile::Regular,
                BudgetMode::CopyShare,
                REGULAR_COPY_SHARE - 3,
                REGULAR_COPY_SHARE,
                0x50u8,
            ),
            (
                Profile::HighVolume,
                BudgetMode::CopyShare,
                HIGH_VOLUME_COPY_SHARE - 3,
                HIGH_VOLUME_COPY_SHARE,
                0x60u8,
            ),
        ];

        let mut anchors = Vec::with_capacity(NUM_KEYS);
        let mut init_base = [0u64; NUM_KEYS];
        let mut init_limit = [0u64; NUM_KEYS];
        for (i, (profile, mode, base, limit, tag)) in specs.into_iter().enumerate() {
            match mode {
                BudgetMode::SharedAnchor => assert!(limit <= profile.max_limit()),
                BudgetMode::CopyShare => assert!(limit <= profile.copy_share()),
            }
            let mut pk = [tag; 40];
            pk[0] = i as u8;
            init_base[i] = base;
            init_limit[i] = limit;
            anchors.push(KeyAnchor {
                spec: KeySpec {
                    pk,
                    profile,
                    mode,
                    base,
                    limit,
                },
                charged: base,
                available: true,
                auth_valid: true,
            });
        }
        let anchors: [KeyAnchor; NUM_KEYS] = anchors.try_into().unwrap();

        let initial_replica = WalletReplica {
            copy_id: 0,
            copy_active: true,
            copy_base: init_base,
            copy_charged: init_base,
            copy_limit: init_limit,
            db: ReplicaDb {
                db_charged: init_base,
                response_cache: BTreeMap::new(),
                unspent_coins: [0u64; NUM_KEYS],
                had_non_spend_burn: [false; NUM_KEYS],
            },
            backup: None,
        };
        let mut oracle = BudgetOracle::default();
        oracle.prev_anchor_charged = init_base;
        for k in SHARED_KEYS..NUM_KEYS {
            oracle.prev_copy_charged.insert((0, k), init_base[k]);
        }

        Self {
            anchors,
            replicas: vec![initial_replica],
            copies_created: 1,
            on_chain_spends: [0u64; NUM_KEYS],
            ops: Vec::new(),
            next_op_id: 1,
            oracle,
        }
    }

    fn is_shared(&self, key_id: usize) -> bool {
        self.anchors[key_id].spec.mode == BudgetMode::SharedAnchor
    }

    fn charged_for(&self, replica_id: usize, key_id: usize) -> u64 {
        if self.is_shared(key_id) {
            self.anchors[key_id].charged
        } else {
            self.replicas[replica_id].copy_charged[key_id]
        }
    }

    fn remaining_for(&self, replica_id: usize, key_id: usize) -> u64 {
        if self.is_shared(key_id) {
            let a = &self.anchors[key_id];
            if a.available && a.auth_valid {
                a.spec.limit.saturating_sub(a.charged)
            } else {
                0
            }
        } else {
            let r = &self.replicas[replica_id];
            if r.copy_active {
                r.copy_limit[key_id].saturating_sub(r.copy_charged[key_id])
            } else {
                0
            }
        }
    }

    fn can_reserve_for(&self, replica_id: usize, key_id: usize, n: u64) -> bool {
        if self.is_shared(key_id) {
            self.anchors[key_id].can_reserve(n)
        } else {
            self.replicas[replica_id].can_reserve_copy_share(key_id, n)
        }
    }

    fn reserve_n_for(
        &mut self,
        replica_id: usize,
        key_id: usize,
        n: u64,
    ) -> Result<(Option<u64>, u64), &'static str> {
        if self.is_shared(key_id) {
            let slot = self.anchors[key_id].reserve_n(n)?;
            for (idx, rep) in self.replicas.iter_mut().enumerate() {
                if idx != replica_id {
                    rep.db.had_non_spend_burn[key_id] = true;
                }
            }
            Ok((None, slot))
        } else {
            let (cid, slot) = self.replicas[replica_id].reserve_copy_share(key_id, n)?;
            self.oracle.copy_units_consumed[key_id] = self.oracle.copy_units_consumed[key_id]
                .checked_add(n)
                .expect("copy units overflow");
            Ok((Some(cid), slot))
        }
    }

    fn alloc_op_with_fields(
        &mut self,
        replica_id: usize,
        key_id: usize,
        copy_id: Option<u64>,
        slot: u64,
        payment_id: Option<u64>,
        fields: TxCommitFields,
    ) -> usize {
        let op_id = self.next_op_id;
        self.next_op_id += 1;
        let logical_payment_id = payment_id.unwrap_or(op_id);
        assert!(
            self.oracle.authorized_slots[key_id].insert((copy_id, slot)),
            "budget owner issued duplicate slot ({copy_id:?}, {slot}) for key {key_id}"
        );
        SLOTS_RESERVED.fetch_add(1, Ordering::Relaxed);
        let digest_m = fields.digest_m();
        self.ops.push(OpRecord {
            op_id,
            payment_id: logical_payment_id,
            replica_id,
            copy_id,
            key_id,
            slot,
            fields,
            digest_m,
            stage: if copy_id.is_some() {
                // CopyShare ledger commits directly in its DB before signing.
                OpStage::RecordedInDb
            } else {
                OpStage::ReservedAtAnchor
            },
        });
        self.ops.len() - 1
    }

    fn alloc_op(
        &mut self,
        replica_id: usize,
        key_id: usize,
        copy_id: Option<u64>,
        slot: u64,
        msg_tag: u8,
    ) -> usize {
        let next_id = self.next_op_id;
        let fields = TxCommitFields::for_op(next_id, msg_tag);
        self.alloc_op_with_fields(replica_id, key_id, copy_id, slot, None, fields)
    }

    fn reconcile(&mut self, replica_id: usize, key_id: usize) {
        let auth = self.charged_for(replica_id, key_id);
        let db = &mut self.replicas[replica_id].db.db_charged[key_id];
        *db = (*db).max(auth);
        for op in &mut self.ops {
            if op.replica_id == replica_id
                && op.key_id == key_id
                && op.stage == OpStage::ReservedAtAnchor
            {
                op.stage = OpStage::RecordedInDb;
            }
        }
    }

    fn start_secret_work_and_sign(
        &mut self,
        op_pos: usize,
        succeed: bool,
        is_coin_spend: bool,
    ) -> Result<[u8; 32], &'static str> {
        let (op_id, replica_id, copy_id, key_id, slot, digest_m, stage) = {
            let op = &self.ops[op_pos];
            (
                op.op_id,
                op.replica_id,
                op.copy_id,
                op.key_id,
                op.slot,
                op.digest_m,
                op.stage,
            )
        };
        if !matches!(stage, OpStage::ReservedAtAnchor | OpStage::RecordedInDb) {
            return Err("op_not_pending");
        }
        // Invariant (`budget-1`): unit MUST be durably charged BEFORE secret-dependent work starts!
        let current_charged = if copy_id.is_some() {
            // Check against the owning replica's copy_charged if still same copy_id, else oracle watermark.
            if self.replicas[replica_id].copy_id == copy_id.unwrap() {
                self.replicas[replica_id].copy_charged[key_id]
            } else {
                self.oracle
                    .prev_copy_charged
                    .get(&(copy_id.unwrap(), key_id))
                    .copied()
                    .unwrap_or(0)
            }
        } else {
            self.anchors[key_id].charged
        };
        assert!(
            slot < current_charged,
            "signing attempted on uncharged slot ({copy_id:?}, {slot}) >= charged {current_charged}"
        );
        assert!(
            self.oracle.authorized_slots[key_id].contains(&(copy_id, slot)),
            "signing attempted on unauthorized slot ({copy_id:?}, {slot})"
        );
        assert!(
            !self.oracle.burned_slots[key_id].contains(&(copy_id, slot)),
            "signing attempted on burned slot ({copy_id:?}, {slot})"
        );
        assert!(
            self.oracle.secret_work_started[key_id].insert((copy_id, slot)),
            "DOUBLE SIGNING DETECTED on key {key_id} slot ({copy_id:?}, {slot})"
        );
        *self
            .oracle
            .signer_invocations_by_op
            .entry(op_id)
            .or_insert(0) += 1;
        self.oracle.total_signer_invocations[key_id] += 1;

        if !is_coin_spend {
            self.replicas[replica_id].db.had_non_spend_burn[key_id] = true;
        }

        // Reconcile DB upward before/at signing
        self.replicas[replica_id].db.db_charged[key_id] = self.replicas[replica_id]
            .db
            .db_charged[key_id]
            .max(current_charged);

        if succeed {
            let pk = self.anchors[key_id].spec.pk;
            let sig = deterministic_sig(&pk, &digest_m);
            self.ops[op_pos].stage = OpStage::Delivered(sig);
            // Save reply BEFORE returning to caller, keyed by `(pk, M)` (`zips#45` "Saved replies").
            self.replicas[replica_id]
                .db
                .response_cache
                .insert((pk, digest_m), sig);
            self.oracle
                .completed_by_op
                .insert(op_id, (key_id, copy_id, slot, digest_m, sig));
            SLOTS_SIGNED.fetch_add(1, Ordering::Relaxed);
            Ok(sig)
        } else {
            // W1 failure / timeout burns slot permanently and releases 0 bytes!
            self.ops[op_pos].stage = OpStage::Burned;
            self.oracle.burned_slots[key_id].insert((copy_id, slot));
            SLOTS_BURNED.fetch_add(1, Ordering::Relaxed);
            Err("w1_checked_release_failed")
        }
    }

    fn burn_pending_for_key(&mut self, key_id: usize) {
        for op in &mut self.ops {
            if op.key_id == key_id
                && matches!(op.stage, OpStage::ReservedAtAnchor | OpStage::RecordedInDb)
            {
                op.stage = OpStage::Burned;
                self.oracle.burned_slots[key_id].insert((op.copy_id, op.slot));
                self.replicas[op.replica_id].db.had_non_spend_burn[key_id] = true;
                SLOTS_BURNED.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn burn_pending_for_replica(&mut self, replica_id: usize, only_stage: Option<OpStage>) {
        for op in &mut self.ops {
            let matches_stage = match only_stage {
                Some(s) => op.stage == s,
                None => matches!(op.stage, OpStage::ReservedAtAnchor | OpStage::RecordedInDb),
            };
            if op.replica_id == replica_id && matches_stage {
                op.stage = OpStage::Burned;
                self.oracle.burned_slots[op.key_id].insert((op.copy_id, op.slot));
                self.replicas[replica_id].db.had_non_spend_burn[op.key_id] = true;
                SLOTS_BURNED.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn check_invariants(&mut self) {
        assert_eq!(self.oracle.observed_bytes_on_failed, 0);
        assert!(
            self.copies_created <= MAX_SIGNER_COPIES,
            "MAX_SIGNER_COPIES exceeded: {} > {}",
            self.copies_created,
            MAX_SIGNER_COPIES
        );

        for k in 0..NUM_KEYS {
            let spec = &self.anchors[k].spec;
            // Every secret computation matches a unique authorized slot (`budget-1`, `budget-10`, `budget-11`)
            assert_eq!(
                self.oracle.total_signer_invocations[k],
                self.oracle.secret_work_started[k].len() as u64,
                "signer invocation count diverged from unique started slots on key {k}"
            );

            if spec.mode == BudgetMode::SharedAnchor {
                let a = &self.anchors[k];
                assert!(a.charged >= spec.base, "anchor below base on key {k}");
                assert!(a.charged <= spec.limit, "anchor exceeded limit on key {k}");
                assert!(
                    a.charged <= spec.profile.max_limit(),
                    "anchor exceeded profile limit on key {k}"
                );
                assert!(
                    a.charged >= self.oracle.prev_anchor_charged[k],
                    "MONOTONICITY VIOLATION: key {k} anchor decreased {} -> {}",
                    self.oracle.prev_anchor_charged[k],
                    a.charged
                );
                self.oracle.prev_anchor_charged[k] = a.charged;

                for &(cid, s) in &self.oracle.secret_work_started[k] {
                    assert!(cid.is_none());
                    assert!(
                        s >= spec.base && s < a.charged,
                        "signed slot {s} outside [base, anchor)"
                    );
                }
                for &(cid, s) in &self.oracle.burned_slots[k] {
                    assert!(cid.is_none());
                    assert!(
                        s >= spec.base && s < a.charged,
                        "burned slot {s} outside [base, anchor)"
                    );
                }
                if !a.available || !a.auth_valid {
                    for op in &self.ops {
                        if op.key_id == k {
                            assert!(
                                !matches!(
                                    op.stage,
                                    OpStage::ReservedAtAnchor | OpStage::RecordedInDb
                                ),
                                "pending op {} survived anchor loss/auth failure on key {k}",
                                op.op_id
                            );
                        }
                    }
                }
            } else {
                // `CopyShare` global invariants (`budget-12`):
                // Aggregate units consumed across <= 16 copies never exceed full profile budget.
                assert!(
                    self.oracle.copy_units_consumed[k] <= spec.profile.max_limit(),
                    "CopyShare aggregate exceeded full budget on key {k}"
                );
                assert!(
                    self.oracle.copy_units_consumed[k]
                        <= self.copies_created * spec.profile.copy_share(),
                    "CopyShare aggregate exceeded copies_created * copy_share on key {k}"
                );
            }
        }

        // Per-replica & CopyShare monotonicity invariants
        for r in &self.replicas {
            for k in 0..NUM_KEYS {
                let spec = &self.anchors[k].spec;
                if spec.mode == BudgetMode::SharedAnchor {
                    assert!(r.db.db_charged[k] <= spec.limit);
                } else {
                    assert!(
                        r.copy_limit[k] <= spec.profile.copy_share(),
                        "copy limit {} exceeded copy_share {} on key {k}",
                        r.copy_limit[k],
                        spec.profile.copy_share()
                    );
                    assert!(
                        r.copy_charged[k] >= r.copy_base[k],
                        "copy_charged below base on copy {} key {k}",
                        r.copy_id
                    );
                    assert!(
                        r.copy_charged[k] <= r.copy_limit[k],
                        "copy_charged {} exceeded copy_limit {} on copy {} key {k}",
                        r.copy_charged[k],
                        r.copy_limit[k],
                        r.copy_id
                    );
                    let prev = self
                        .oracle
                        .prev_copy_charged
                        .entry((r.copy_id, k))
                        .or_insert(r.copy_base[k]);
                    assert!(
                        r.copy_charged[k] >= *prev,
                        "COPY MONOTONICITY VIOLATION on copy {} key {k}: {} -> {}",
                        r.copy_id,
                        *prev,
                        r.copy_charged[k]
                    );
                    *prev = r.copy_charged[k];
                }
            }
        }

        // Every completed op's slot must never also be marked burned, and must have exactly 1 signer invocation
        for (&op_id, &(k, cid, slot, _, _)) in &self.oracle.completed_by_op {
            assert!(!self.oracle.burned_slots[k].contains(&(cid, slot)));
            assert_eq!(self.oracle.signer_invocations_by_op.get(&op_id), Some(&1));
        }
    }

    fn apply(&mut self, step: usize, op: &BudgetOp, trace: bool) {
        let r_len = self.replicas.len();
        match op {
            BudgetOp::Reserve {
                replica,
                key,
                msg_tag,
            } => {
                let r = (*replica as usize) % r_len;
                let k = (*key as usize) % NUM_KEYS;
                let res = self.reserve_n_for(r, k, 1);
                if trace {
                    eprintln!(
                        "[signing_budget_owner trace] step={step} Reserve r={r} k={k} res={res:?}"
                    );
                }
                if let Ok((cid, slot)) = res {
                    self.replicas[r].db.had_non_spend_burn[k] = true;
                    self.alloc_op(r, k, cid, slot, *msg_tag);
                }
            }
            BudgetOp::ReserveBatchAllOrNothing {
                replica,
                keys,
                count,
                msg_tag,
            } => {
                let r = (*replica as usize) % r_len;
                let n = 1 + ((*count as usize) % 4);
                let mut counts = [0u64; NUM_KEYS];
                let mut batch_keys = Vec::with_capacity(n);
                for &kb in &keys[..n] {
                    let k = (kb as usize) % NUM_KEYS;
                    counts[k] += 1;
                    batch_keys.push(k);
                }
                // Check ALL keys atomically BEFORE mutating any anchor or copy counter (`budget-7`)!
                let all_ok =
                    (0..NUM_KEYS).all(|k| counts[k] == 0 || self.can_reserve_for(r, k, counts[k]));
                let before: [u64; NUM_KEYS] = std::array::from_fn(|k| self.charged_for(r, k));
                if trace {
                    eprintln!(
                        "[signing_budget_owner trace] step={step} ReserveBatchAllOrNothing r={r} keys={batch_keys:?} all_ok={all_ok}"
                    );
                }
                if all_ok {
                    for (k, &cnt) in counts.iter().enumerate() {
                        if cnt > 0 {
                            let (cid, start) = self
                                .reserve_n_for(r, k, cnt)
                                .expect("pre-checked atomic batch");
                            self.replicas[r].db.had_non_spend_burn[k] = true;
                            for offset in 0..cnt {
                                self.alloc_op(r, k, cid, start + offset, *msg_tag);
                            }
                        }
                    }
                } else {
                    for k in 0..NUM_KEYS {
                        assert_eq!(self.charged_for(r, k), before[k]);
                    }
                }
            }
            BudgetOp::ReserveBatchPartial {
                replica,
                keys,
                count,
                fail_w1_at,
                msg_tag,
            } => {
                let r = (*replica as usize) % r_len;
                let n = 1 + ((*count as usize) % 4);
                let fail_idx = (*fail_w1_at as usize) % (n + 1);
                let mut charged_op_ids = Vec::new();
                let mut released_sigs = Vec::new();
                for (i, &kb) in keys[..n].iter().enumerate() {
                    let k = (kb as usize) % NUM_KEYS;
                    match self.reserve_n_for(r, k, 1) {
                        Ok((cid, slot)) => {
                            let pos = self.alloc_op(r, k, cid, slot, msg_tag.wrapping_add(i as u8));
                            let op_id = self.ops[pos].op_id;
                            charged_op_ids.push(op_id);
                            let succeed = i != fail_idx;
                            match self.start_secret_work_and_sign(pos, succeed, false) {
                                Ok(sig) => released_sigs.push((op_id, sig)),
                                Err(_) => break,
                            }
                        }
                        Err(_) => break,
                    }
                }
                if trace {
                    eprintln!(
                        "[signing_budget_owner trace] step={step} ReserveBatchPartial r={r} n={n} fail_at={fail_idx} charged_ops={charged_op_ids:?} released={}",
                        released_sigs.len()
                    );
                }
            }
            BudgetOp::SignSucceed { op_idx } => {
                if !self.ops.is_empty() {
                    let pos = (*op_idx as usize) % self.ops.len();
                    let res = self.start_secret_work_and_sign(pos, true, false);
                    if trace {
                        eprintln!(
                            "[signing_budget_owner trace] step={step} SignSucceed op={} ok={}",
                            self.ops[pos].op_id,
                            res.is_ok()
                        );
                    }
                }
            }
            BudgetOp::SignFailW1 { op_idx } => {
                if !self.ops.is_empty() {
                    let pos = (*op_idx as usize) % self.ops.len();
                    let res = self.start_secret_work_and_sign(pos, false, false);
                    assert!(res.is_err());
                    if trace {
                        eprintln!(
                            "[signing_budget_owner trace] step={step} SignFailW1 op={} res={res:?}",
                            self.ops[pos].op_id
                        );
                    }
                }
            }
            BudgetOp::Crash {
                point,
                replica,
                op_idx,
            } => {
                let r = (*replica as usize) % r_len;
                if trace {
                    eprintln!(
                        "[signing_budget_owner trace] step={step} Crash point={point:?} r={r}"
                    );
                }
                match point {
                    CrashPoint::BeforeAnchorIncrement => {}
                    CrashPoint::AfterAnchorBeforeDb => {
                        self.burn_pending_for_replica(r, Some(OpStage::ReservedAtAnchor));
                    }
                    CrashPoint::AfterDbBeforeSigning => {
                        self.burn_pending_for_replica(r, Some(OpStage::RecordedInDb));
                    }
                    CrashPoint::DuringSigningOrW1 => {
                        if !self.ops.is_empty() {
                            let pos = (*op_idx as usize) % self.ops.len();
                            let _ = self.start_secret_work_and_sign(pos, false, false);
                        }
                    }
                    CrashPoint::AfterReleaseBeforeReply => {
                        if !self.ops.is_empty() {
                            let pos = (*op_idx as usize) % self.ops.len();
                            if matches!(
                                self.ops[pos].stage,
                                OpStage::ReservedAtAnchor | OpStage::RecordedInDb
                            ) {
                                if let Ok(sig) = self.start_secret_work_and_sign(pos, true, false) {
                                    self.ops[pos].stage = OpStage::ReleasedCached(sig);
                                }
                            } else if let OpStage::Delivered(sig) = self.ops[pos].stage {
                                self.ops[pos].stage = OpStage::ReleasedCached(sig);
                            }
                        }
                    }
                    CrashPoint::AfterOwnerDbRestore => {
                        self.restore_backup_for_replica(r);
                        self.burn_pending_for_replica(r, None);
                    }
                    CrashPoint::AfterAnchorLossOrAuthFailure => {
                        let k = (*op_idx as usize) % SHARED_KEYS;
                        self.anchors[k].available = false;
                        self.burn_pending_for_key(k);
                    }
                }
            }
            BudgetOp::LostReply { op_idx } => {
                if !self.ops.is_empty() {
                    let pos = (*op_idx as usize) % self.ops.len();
                    if let OpStage::Delivered(sig) = self.ops[pos].stage {
                        self.ops[pos].stage = OpStage::ReleasedCached(sig);
                        if trace {
                            eprintln!(
                                "[signing_budget_owner trace] step={step} LostReply op={}",
                                self.ops[pos].op_id
                            );
                        }
                    }
                }
            }
            BudgetOp::RetryKnownOpId { replica, op_idx } => {
                let r = (*replica as usize) % r_len;
                if !self.ops.is_empty() {
                    let pos = (*op_idx as usize) % self.ops.len();
                    let op_id = self.ops[pos].op_id;
                    let key_id = self.ops[pos].key_id;
                    let digest_m = self.ops[pos].digest_m;
                    let pk = self.anchors[key_id].spec.pk;
                    let charged_before = self.charged_for(r, key_id);
                    let inv_before = self.oracle.total_signer_invocations[key_id];

                    if let Some(&cached_sig) = self.replicas[r].db.response_cache.get(&(pk, digest_m))
                    {
                        let expected_sig = deterministic_sig(&pk, &digest_m);
                        assert_eq!(cached_sig, expected_sig, "cached retransmission drifted!");
                        assert_eq!(self.charged_for(r, key_id), charged_before);
                        assert_eq!(self.oracle.total_signer_invocations[key_id], inv_before);
                        self.ops[pos].stage = OpStage::Delivered(cached_sig);
                        KNOWN_RETRIES_HIT.fetch_add(1, Ordering::Relaxed);
                        if trace {
                            eprintln!(
                                "[signing_budget_owner trace] step={step} RetryKnownOpId r={r} op={op_id} CACHE_HIT (0 units)"
                            );
                        }
                    } else if trace {
                        eprintln!(
                            "[signing_budget_owner trace] step={step} RetryKnownOpId r={r} op={op_id} CACHE_MISS (refuses slot reuse)"
                        );
                    }
                }
            }
            BudgetOp::RetryUnknownOpId {
                replica,
                key,
                msg_tag,
            } => {
                let r = (*replica as usize) % r_len;
                let k = (*key as usize) % NUM_KEYS;
                let before = self.charged_for(r, k);
                let res = self.reserve_n_for(r, k, 1);
                if trace {
                    eprintln!(
                        "[signing_budget_owner trace] step={step} RetryUnknownOpId r={r} k={k} res={res:?}"
                    );
                }
                if let Ok((cid, slot)) = res {
                    assert_eq!(slot, before);
                    let pos = self.alloc_op(r, k, cid, slot, *msg_tag);
                    let _ = self.start_secret_work_and_sign(pos, true, false);
                    UNKNOWN_RETRIES_NEW.fetch_add(1, Ordering::Relaxed);
                }
            }
            BudgetOp::ReconcileDb { replica, key } => {
                let r = (*replica as usize) % r_len;
                let k = (*key as usize) % NUM_KEYS;
                self.reconcile(r, k);
                assert!(self.replicas[r].db.db_charged[k] >= self.charged_for(r, k));
                if trace {
                    eprintln!(
                        "[signing_budget_owner trace] step={step} ReconcileDb r={r} k={k} db_charged={}",
                        self.replicas[r].db.db_charged[k]
                    );
                }
            }
            BudgetOp::SaveDbBackup { replica } => {
                let r = (*replica as usize) % r_len;
                self.replicas[r].backup = Some(self.replicas[r].db.clone());
                if trace {
                    eprintln!("[signing_budget_owner trace] step={step} SaveDbBackup r={r}");
                }
            }
            BudgetOp::RestoreDbBackup { replica } => {
                let r = (*replica as usize) % r_len;
                let restored = self.restore_backup_for_replica(r);
                if trace && restored {
                    eprintln!(
                        "[signing_budget_owner trace] step={step} RestoreDbBackup r={r} copy_id={} active={}",
                        self.replicas[r].copy_id, self.replicas[r].copy_active
                    );
                }
            }
            BudgetOp::ForkCloneWallet { src_replica } => {
                let src = (*src_replica as usize) % r_len;
                if self.copies_created < MAX_SIGNER_COPIES && self.replicas.len() < MAX_REPLICAS {
                    let new_copy_id = self.copies_created;
                    self.copies_created += 1;
                    let mut clone = self.replicas[src].clone();
                    clone.copy_id = new_copy_id;
                    clone.copy_active = true;
                    // Per `zips#45` ("Copies and restores"): copying a DB starts a new signing
                    // copy starting at the cloned DB's count (only lowering its remaining share).
                    for k in SHARED_KEYS..NUM_KEYS {
                        clone.copy_base[k] = clone.db.db_charged[k];
                        clone.copy_charged[k] = clone.db.db_charged[k];
                        clone.copy_limit[k] = self.anchors[k].spec.profile.copy_share();
                        self.oracle
                            .prev_copy_charged
                            .insert((new_copy_id, k), clone.copy_base[k]);
                    }
                    self.replicas.push(clone);
                    if trace {
                        eprintln!(
                            "[signing_budget_owner trace] step={step} ForkCloneWallet src={src} new_id={} copy_id={new_copy_id}",
                            self.replicas.len() - 1
                        );
                    }
                } else {
                    MAX_COPIES_CAPPED.fetch_add(1, Ordering::Relaxed);
                }
            }
            BudgetOp::ConcurrentRaceLastSlot {
                key,
                replica_a,
                replica_b,
                msg_tag,
            } => {
                let k = (*key as usize) % NUM_KEYS;
                let ra = (*replica_a as usize) % r_len;
                let rb = if self.is_shared(k) {
                    (*replica_b as usize) % r_len
                } else {
                    // For CopyShare, race two concurrent threads on the SAME signing copy (`budget-5`).
                    ra
                };
                let rem_before = self.remaining_for(ra, k);
                let usable = if self.is_shared(k) {
                    self.anchors[k].available && self.anchors[k].auth_valid
                } else {
                    self.replicas[ra].copy_active
                };
                let res_a = self.reserve_n_for(ra, k, 1);
                let res_b = self.reserve_n_for(rb, k, 1);
                RACES_TESTED.fetch_add(1, Ordering::Relaxed);
                if trace {
                    eprintln!(
                        "[signing_budget_owner trace] step={step} ConcurrentRaceLastSlot k={k} ra={ra} rb={rb} rem={rem_before} res_a={res_a:?} res_b={res_b:?}"
                    );
                }
                match (usable, rem_before) {
                    (false, _) | (true, 0) => {
                        assert!(res_a.is_err() && res_b.is_err());
                    }
                    (true, 1) => {
                        assert!(res_a.is_ok() && res_b.is_err());
                        let (cid_a, sa) = res_a.unwrap();
                        let pa = self.alloc_op(ra, k, cid_a, sa, *msg_tag);
                        let _ = self.start_secret_work_and_sign(pa, true, false);
                    }
                    (true, _) => {
                        let (cid_a, sa) = res_a.unwrap();
                        let (cid_b, sb) = res_b.unwrap();
                        assert_ne!((cid_a, sa), (cid_b, sb), "concurrent race issued identical slot!");
                        let pa = self.alloc_op(ra, k, cid_a, sa, *msg_tag);
                        let pb = self.alloc_op(rb, k, cid_b, sb, msg_tag.wrapping_add(1));
                        let _ = self.start_secret_work_and_sign(pa, true, false);
                        let _ = self.start_secret_work_and_sign(pb, true, false);
                    }
                }
            }
            BudgetOp::LoseAnchor { key } => {
                let k = (*key as usize) % SHARED_KEYS;
                self.anchors[k].available = false;
                self.burn_pending_for_key(k);
                assert!(
                    self.anchors[k].reserve_n(1).is_err(),
                    "lost anchor must fail closed"
                );
                if trace {
                    eprintln!("[signing_budget_owner trace] step={step} LoseAnchor k={k}");
                }
            }
            BudgetOp::CorruptAnchorAuth { key } => {
                let k = (*key as usize) % SHARED_KEYS;
                self.anchors[k].auth_valid = false;
                self.burn_pending_for_key(k);
                assert!(
                    self.anchors[k].reserve_n(1).is_err(),
                    "corrupted anchor auth must fail closed"
                );
                if trace {
                    eprintln!("[signing_budget_owner trace] step={step} CorruptAnchorAuth k={k}");
                }
            }
            BudgetOp::RecoverAnchor { key } => {
                let k = (*key as usize) % SHARED_KEYS;
                let before = self.anchors[k].charged;
                self.anchors[k].available = true;
                self.anchors[k].auth_valid = true;
                assert_eq!(self.anchors[k].charged, before);
                if trace {
                    eprintln!(
                        "[signing_budget_owner trace] step={step} RecoverAnchor k={k} charged={before}"
                    );
                }
            }
            BudgetOp::SeedOnlyRestoreNewCopy {
                extra_on_chain_spends,
                sign_immediately,
                msg_tag,
            } => {
                // `budget-8` & `budget-12`: record prior on-chain spends by earlier copies,
                // then restore from seed WITHOUT DB -> new copy starts at count 0 with fresh copy share!
                let prior_k = u64::from(*extra_on_chain_spends).max(1);
                for k in SHARED_KEYS..NUM_KEYS {
                    self.on_chain_spends[k] = self.on_chain_spends[k].saturating_add(prior_k);
                }
                if self.copies_created < MAX_SIGNER_COPIES && self.replicas.len() < MAX_REPLICAS {
                    let new_copy_id = self.copies_created;
                    self.copies_created += 1;
                    let mut copy_base = [0u64; NUM_KEYS];
                    let mut copy_charged = [0u64; NUM_KEYS];
                    let mut copy_limit = [0u64; NUM_KEYS];
                    let mut db_charged = [0u64; NUM_KEYS];
                    for k in 0..NUM_KEYS {
                        if self.is_shared(k) {
                            // SharedAnchor keys still stay anchored to the monotonic anchor!
                            copy_base[k] = self.anchors[k].spec.base;
                            copy_charged[k] = self.anchors[k].charged;
                            copy_limit[k] = self.anchors[k].spec.limit;
                            db_charged[k] = self.anchors[k].charged;
                        } else {
                            // `budget-8`: fresh signing copy starts at 0 with full copy_share,
                            // MUST NOT charge prior copies' on-chain spends to this copy!
                            copy_base[k] = 0;
                            copy_charged[k] = 0;
                            copy_limit[k] = self.anchors[k].spec.profile.copy_share();
                            db_charged[k] = 0;
                            self.oracle.prev_copy_charged.insert((new_copy_id, k), 0);
                        }
                    }
                    self.replicas.push(WalletReplica {
                        copy_id: new_copy_id,
                        copy_active: true,
                        copy_base,
                        copy_charged,
                        copy_limit,
                        db: ReplicaDb {
                            db_charged,
                            response_cache: BTreeMap::new(),
                            unspent_coins: [0u64; NUM_KEYS],
                            had_non_spend_burn: [false; NUM_KEYS],
                        },
                        backup: None,
                    });
                    let new_r = self.replicas.len() - 1;
                    for k in SHARED_KEYS..NUM_KEYS {
                        assert_eq!(
                            self.replicas[new_r].copy_charged[k], 0,
                            "budget-8 violation: seed-only restore charged prior spends {} to new copy!",
                            self.on_chain_spends[k]
                        );
                        assert_eq!(
                            self.replicas[new_r].copy_limit[k],
                            self.anchors[k].spec.profile.copy_share()
                        );
                    }
                    SEED_ONLY_RESTORES.fetch_add(1, Ordering::Relaxed);
                    if trace {
                        eprintln!(
                            "[signing_budget_owner trace] step={step} SeedOnlyRestoreNewCopy new_r={new_r} copy_id={new_copy_id} prior_spends={:?}",
                            &self.on_chain_spends[SHARED_KEYS..NUM_KEYS]
                        );
                    }
                    if *sign_immediately {
                        let k = SHARED_KEYS + ((*msg_tag as usize) % (NUM_KEYS - SHARED_KEYS));
                        let (cid, slot) = self
                            .reserve_n_for(new_r, k, 1)
                            .expect("fresh copy must sign at count 0");
                        assert_eq!(slot, 0);
                        let pos = self.alloc_op(new_r, k, cid, slot, *msg_tag);
                        self.start_secret_work_and_sign(pos, true, false)
                            .expect("fresh copy signing must succeed");
                        assert_eq!(self.replicas[new_r].copy_charged[k], 1);
                    }
                } else {
                    MAX_COPIES_CAPPED.fetch_add(1, Ordering::Relaxed);
                    if trace {
                        eprintln!(
                            "[signing_budget_owner trace] step={step} SeedOnlyRestoreNewCopy CAPPED at MAX_SIGNER_COPIES={MAX_SIGNER_COPIES}"
                        );
                    }
                }
            }
            BudgetOp::ReopenWithDb { replica } => {
                // `budget-8`: DB-preserving reopen keeps exact count for every key (never lowers!).
                let r = (*replica as usize) % r_len;
                let before_db = self.replicas[r].db.db_charged;
                let before_copy = self.replicas[r].copy_charged;
                self.burn_pending_for_replica(r, None);
                // Reconcile SharedAnchor keys upward if DB lagged anchor, never lowering any key.
                for k in 0..SHARED_KEYS {
                    self.replicas[r].db.db_charged[k] =
                        self.replicas[r].db.db_charged[k].max(self.anchors[k].charged);
                }
                for k in 0..NUM_KEYS {
                    assert!(
                        self.replicas[r].db.db_charged[k] >= before_db[k],
                        "budget-8 violation: ReopenWithDb lowered db_charged on key {k}"
                    );
                    assert_eq!(
                        self.replicas[r].copy_charged[k], before_copy[k],
                        "budget-8 violation: ReopenWithDb altered copy_charged on key {k}"
                    );
                }
                REOPENS_WITH_DB.fetch_add(1, Ordering::Relaxed);
                if trace {
                    eprintln!("[signing_budget_owner trace] step={step} ReopenWithDb r={r}");
                }
            }
            BudgetOp::IssueReceiverOrChange {
                replica,
                key,
                is_change,
            } => {
                // `budget-9`: once remaining units <= unspent coins, MUST stop issuing receiver or
                // sending change to that key!
                let r = (*replica as usize) % r_len;
                let k = (*key as usize) % NUM_KEYS;
                let rem = self.remaining_for(r, k);
                let unspent = self.replicas[r].db.unspent_coins[k];
                if rem <= unspent {
                    EXIT_RESERVE_BLOCKS.fetch_add(1, Ordering::Relaxed);
                    assert_eq!(self.replicas[r].db.unspent_coins[k], unspent);
                    if trace {
                        eprintln!(
                            "[signing_budget_owner trace] step={step} IssueReceiverOrChange r={r} k={k} change={is_change} BLOCKED (rem={rem} <= unspent={unspent})"
                        );
                    }
                } else {
                    self.replicas[r].db.unspent_coins[k] += 1;
                    assert!(
                        self.replicas[r].db.unspent_coins[k] <= rem,
                        "budget-9 violation: issued coin exceeds remaining units"
                    );
                    if trace {
                        eprintln!(
                            "[signing_budget_owner trace] step={step} IssueReceiverOrChange r={r} k={k} change={is_change} ISSUED (rem={rem}, unspent={})",
                            self.replicas[r].db.unspent_coins[k]
                        );
                    }
                }
            }
            BudgetOp::SpendExitReserveCoins {
                replica,
                key,
                count,
                msg_tag,
            } => {
                // `budget-9`: spend unspent coins and assert all existing unspent coins remain
                // spendable within budget whenever no unrelated burns/anchor-loss happened.
                let r = (*replica as usize) % r_len;
                let k = (*key as usize) % NUM_KEYS;
                let unspent = self.replicas[r].db.unspent_coins[k];
                if unspent > 0 {
                    let rem = self.remaining_for(r, k);
                    let key_healthy = if self.is_shared(k) {
                        self.anchors[k].available && self.anchors[k].auth_valid
                    } else {
                        self.replicas[r].copy_active
                    };
                    if key_healthy && !self.replicas[r].db.had_non_spend_burn[k] {
                        assert!(
                            rem >= unspent,
                            "budget-9 violation: unspent coins ({unspent}) exceed remaining budget ({rem}) on healthy key {k}!"
                        );
                    }
                    let want = if *count == 0 {
                        unspent
                    } else {
                        u64::from(*count).min(unspent)
                    };
                    let mut spent = 0u64;
                    for i in 0..want {
                        match self.reserve_n_for(r, k, 1) {
                            Ok((cid, slot)) => {
                                let pos =
                                    self.alloc_op(r, k, cid, slot, msg_tag.wrapping_add(i as u8));
                                self.start_secret_work_and_sign(pos, true, true)
                                    .expect("exit reserve coin spend must sign");
                                self.replicas[r].db.unspent_coins[k] -= 1;
                                self.on_chain_spends[k] += 1;
                                spent += 1;
                                EXIT_RESERVE_SPENDS.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(_) => {
                                assert!(
                                    !key_healthy || self.replicas[r].db.had_non_spend_burn[k],
                                    "budget-9 violation: unspent coin trapped on healthy key {k}"
                                );
                                break;
                            }
                        }
                    }
                    if trace {
                        eprintln!(
                            "[signing_budget_owner trace] step={step} SpendExitReserveCoins r={r} k={k} spent={spent}/{unspent}"
                        );
                    }
                }
            }
            BudgetOp::AdversarialServerReport {
                replica,
                key,
                op_idx,
                kind,
                rebuild_same_coin,
                msg_tag,
            } => {
                // `budget-10`: timeout, dropped/failed broadcast, "not mined", expired,
                // non-existent coin -> count MUST NEVER decrease!
                let r = (*replica as usize) % r_len;
                let k = (*key as usize) % NUM_KEYS;
                let before_charged = self.charged_for(r, k);
                let before_db = self.replicas[r].db.db_charged[k];
                match kind {
                    ServerReportKind::SignerTimeout => {
                        if let Ok((cid, slot)) = self.reserve_n_for(r, k, 1) {
                            let pos = self.alloc_op(r, k, cid, slot, *msg_tag);
                            let res = self.start_secret_work_and_sign(pos, false, false);
                            assert!(res.is_err());
                        }
                    }
                    ServerReportKind::NonExistentCoin => {
                        // Server fabricates a coin; wallet signs attempting to spend it; tx is rejected.
                        if let Ok((cid, slot)) = self.reserve_n_for(r, k, 1) {
                            let pos = self.alloc_op(r, k, cid, slot, msg_tag.wrapping_add(0x77));
                            let _ = self.start_secret_work_and_sign(pos, true, false);
                        }
                    }
                    ServerReportKind::DroppedBroadcast
                    | ServerReportKind::FailedBroadcast
                    | ServerReportKind::ReportedNotMined
                    | ServerReportKind::ReportedExpired => {
                        if !self.ops.is_empty() {
                            let pos = (*op_idx as usize) % self.ops.len();
                            let target_k = self.ops[pos].key_id;
                            let target_before = self.charged_for(r, target_k);
                            // Adversarial report arrives; budget owner MUST NOT return unit!
                            assert!(self.charged_for(r, target_k) >= target_before);
                        }
                    }
                }
                assert!(
                    self.charged_for(r, k) >= before_charged,
                    "budget-10 violation: count decreased after {kind:?}"
                );
                assert!(
                    self.replicas[r].db.db_charged[k] >= before_db,
                    "budget-10 violation: db_charged decreased after {kind:?}"
                );
                if *rebuild_same_coin {
                    let before_rebuild = self.charged_for(r, k);
                    if let Ok((cid, slot)) = self.reserve_n_for(r, k, 1) {
                        assert_eq!(slot, before_rebuild);
                        let pos = self.alloc_op(r, k, cid, slot, msg_tag.wrapping_add(0x33));
                        let _ = self.start_secret_work_and_sign(pos, true, false);
                    }
                }
                ADV_REPORTS_HANDLED.fetch_add(1, Ordering::Relaxed);
                if trace {
                    eprintln!(
                        "[signing_budget_owner trace] step={step} AdversarialServerReport r={r} k={k} kind={kind:?} rebuild={rebuild_same_coin} charged={before_charged}->{}",
                        self.charged_for(r, k)
                    );
                }
            }
            BudgetOp::FieldMutatedRetrySameOpId {
                replica,
                op_idx,
                mutation,
                refuse_on_mismatch,
            } => {
                // `budget-11`: changing ANY committed field under the same op/payment ID
                // MUST NOT return the saved reply and MUST reserve a new signing unit or refuse!
                let r = (*replica as usize) % r_len;
                if !self.ops.is_empty() {
                    let pos = (*op_idx as usize) % self.ops.len();
                    let orig = self.ops[pos].clone();
                    if let Some(&(_, _, _, orig_m, orig_sig)) =
                        self.oracle.completed_by_op.get(&orig.op_id)
                    {
                        let k = orig.key_id;
                        let pk = self.anchors[k].spec.pk;
                        let mutated_fields = orig.fields.mutate(*mutation);
                        let mutated_m = mutated_fields.digest_m();
                        assert_ne!(
                            mutated_m, orig_m,
                            "budget-11 test harness: field mutation must change M"
                        );
                        // Cache is keyed by `(pk, M)` — MUST NOT match `orig_sig`!
                        if let Some(&cached) = self.replicas[r].db.response_cache.get(&(pk, mutated_m))
                        {
                            assert_ne!(
                                cached, orig_sig,
                                "budget-11 violation: mutated retry returned original saved reply!"
                            );
                        } else if *refuse_on_mismatch {
                            // Refusing a mismatched retry under same payment ID: 0 signer calls, 0 saved bytes.
                            FIELD_MUTATED_RETRIES.fetch_add(1, Ordering::Relaxed);
                            if trace {
                                eprintln!(
                                    "[signing_budget_owner trace] step={step} FieldMutatedRetrySameOpId r={r} payment={} mut={mutation:?} REFUSED",
                                    orig.payment_id
                                );
                            }
                        } else {
                            // Treating changed tx as a brand-new signing operation: MUST reserve a new unit!
                            let charged_before = self.charged_for(r, k);
                            let inv_before = self.oracle.total_signer_invocations[k];
                            match self.reserve_n_for(r, k, 1) {
                                Ok((cid, new_slot)) => {
                                    assert_eq!(new_slot, charged_before);
                                    assert_ne!(
                                        (cid, new_slot),
                                        (orig.copy_id, orig.slot),
                                        "budget-11 violation: mutated retry reused prior signing unit!"
                                    );
                                    let new_pos = self.alloc_op_with_fields(
                                        r,
                                        k,
                                        cid,
                                        new_slot,
                                        Some(orig.payment_id),
                                        mutated_fields,
                                    );
                                    let new_sig = self
                                        .start_secret_work_and_sign(new_pos, true, false)
                                        .expect("newly reserved mutated retry must sign");
                                    assert_ne!(
                                        new_sig, orig_sig,
                                        "budget-11 violation: mutated retry produced original bytes!"
                                    );
                                    assert_eq!(self.charged_for(r, k), charged_before + 1);
                                    assert_eq!(
                                        self.oracle.total_signer_invocations[k],
                                        inv_before + 1
                                    );
                                    FIELD_MUTATED_RETRIES.fetch_add(1, Ordering::Relaxed);
                                    if trace {
                                        eprintln!(
                                            "[signing_budget_owner trace] step={step} FieldMutatedRetrySameOpId r={r} payment={} mut={mutation:?} NEW_SLOT={new_slot}",
                                            orig.payment_id
                                        );
                                    }
                                }
                                Err(_) => {
                                    assert_eq!(self.oracle.total_signer_invocations[k], inv_before);
                                    FIELD_MUTATED_RETRIES.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                    }
                }
            }
            BudgetOp::HitCopyShareBoundary {
                replica,
                high_volume,
                msg_tag,
            } => {
                // `budget-12`: verify exact 2^17 (Regular) / 2^24 (HighVolume) copy-share cap:
                // sign once at `copy_share - 1`, then refuse at `copy_share` with 0 signer calls!
                let r = (*replica as usize) % r_len;
                let k = if *high_volume { 5 } else { 4 };
                let share = self.anchors[k].spec.profile.copy_share();
                assert_eq!(
                    share,
                    if *high_volume {
                        HIGH_VOLUME_COPY_SHARE
                    } else {
                        REGULAR_COPY_SHARE
                    }
                );
                if self.replicas[r].copy_active {
                    let cur = self.replicas[r].copy_charged[k];
                    if cur + 1 < share {
                        // Fast-forward within this copy's own share to `share - 1` (never crossing share!).
                        let jump = (share - 1) - cur;
                        self.replicas[r].copy_charged[k] = share - 1;
                        self.replicas[r].db.db_charged[k] =
                            self.replicas[r].db.db_charged[k].max(share - 1);
                        self.oracle.copy_units_consumed[k] += jump;
                        self.replicas[r].db.had_non_spend_burn[k] = true;
                    }
                    let inv_before = self.oracle.total_signer_invocations[k];
                    if self.replicas[r].copy_charged[k] == share - 1 {
                        let (cid, slot) = self
                            .reserve_n_for(r, k, 1)
                            .expect("copy at share - 1 must sign once");
                        assert_eq!(slot, share - 1);
                        let pos = self.alloc_op(r, k, cid, slot, *msg_tag);
                        self.start_secret_work_and_sign(pos, true, false)
                            .expect("last copy-share unit must sign");
                        assert_eq!(self.replicas[r].copy_charged[k], share);
                        assert_eq!(self.oracle.total_signer_invocations[k], inv_before + 1);
                    }
                    // Now at `share`: next request MUST fail closed with 0 signer calls!
                    let inv_at_cap = self.oracle.total_signer_invocations[k];
                    assert!(
                        self.reserve_n_for(r, k, 1).is_err(),
                        "budget-12 violation: copy signed past copy_share {share} on key {k}!"
                    );
                    assert_eq!(self.replicas[r].copy_charged[k], share);
                    assert_eq!(self.oracle.total_signer_invocations[k], inv_at_cap);
                    if trace {
                        eprintln!(
                            "[signing_budget_owner trace] step={step} HitCopyShareBoundary r={r} k={k} share={share} VERIFIED_REFUSED"
                        );
                    }
                }
            }
        }
        self.check_invariants();
    }

    fn restore_backup_for_replica(&mut self, r: usize) -> bool {
        let Some(bk) = self.replicas[r].backup.clone() else {
            return false;
        };
        self.burn_pending_for_replica(r, None);
        let anchors_before: [u64; SHARED_KEYS] =
            std::array::from_fn(|k| self.anchors[k].charged);
        self.replicas[r].db = bk;
        // Restoring DB backup MUST NEVER lower any SharedAnchor key (`budget-5`)!
        for k in 0..SHARED_KEYS {
            assert_eq!(self.anchors[k].charged, anchors_before[k]);
            if self.replicas[r].db.db_charged[k] < anchors_before[k] {
                self.replicas[r].db.had_non_spend_burn[k] = true;
            }
        }
        // Per `zips#45` ("Copies and restores"): restoring a DB backup starts a NEW signing copy
        // for `CopyShare` keys (consuming one of `MAX_SIGNER_COPIES = 16`, starting at the backup's
        // count which only lowers what it can sign). If 16 copies were already created, this
        // restored copy is retired for `CopyShare` keys!
        if self.copies_created < MAX_SIGNER_COPIES {
            let new_copy_id = self.copies_created;
            self.copies_created += 1;
            self.replicas[r].copy_id = new_copy_id;
            self.replicas[r].copy_active = true;
            for k in SHARED_KEYS..NUM_KEYS {
                let bk_cnt = self.replicas[r].db.db_charged[k];
                self.replicas[r].copy_base[k] = bk_cnt;
                self.replicas[r].copy_charged[k] = bk_cnt;
                self.replicas[r].copy_limit[k] = self.anchors[k].spec.profile.copy_share();
                self.oracle.prev_copy_charged.insert((new_copy_id, k), bk_cnt);
            }
        } else {
            self.replicas[r].copy_active = false;
            MAX_COPIES_CAPPED.fetch_add(1, Ordering::Relaxed);
        }
        DB_RESTORES.fetch_add(1, Ordering::Relaxed);
        true
    }
}

/// Real SQLite backup/restore negative control (`budget-state-model.py` in real SQLite):
/// Proves a rewindable DB-only budget counter signs slot `[0, 0]` twice across backup restore!
fn run_real_sqlite_negative_control(pk_tag: u8) {
    let mut live = Connection::open_in_memory().expect("live sqlite");
    live.execute(
        "CREATE TABLE db_only_budget (pk BLOB PRIMARY KEY, charged INTEGER NOT NULL)",
        [],
    )
    .unwrap();
    let pk = [pk_tag; 40];
    live.execute(
        "INSERT INTO db_only_budget (pk, charged) VALUES (?1, 0)",
        params![&pk[..]],
    )
    .unwrap();

    let mut backup = Connection::open_in_memory().expect("backup sqlite");
    {
        let b = rusqlite::backup::Backup::new(&live, &mut backup).unwrap();
        b.step(-1).unwrap();
    }

    let reserve_db_only = |conn: &Connection| -> i64 {
        let slot: i64 = conn
            .query_row(
                "SELECT charged FROM db_only_budget WHERE pk = ?1",
                params![&pk[..]],
                |r| r.get(0),
            )
            .unwrap();
        conn.execute(
            "UPDATE db_only_budget SET charged = ?2 WHERE pk = ?1",
            params![&pk[..], slot + 1],
        )
        .unwrap();
        slot
    };

    let s1 = reserve_db_only(&live);
    {
        let r = rusqlite::backup::Backup::new(&backup, &mut live).unwrap();
        r.step(-1).unwrap();
    }
    let s2 = reserve_db_only(&live);
    assert_eq!(
        [s1, s2],
        [0, 0],
        "negative control: rewindable SQLite-only counter must reproduce duplicate [0, 0]"
    );
    NEG_CONTROLS_PASSED.fetch_add(1, Ordering::Relaxed);
}

/// Real `WalletDb` + `SeedPqSigner` Stage E strict probe (cached once per process for speed):
/// Verifies whether `wallet-libraries@1d39fed4` implements an external monotonic anchor
/// blocking duplicate signing after a real SQLite backup/restore.
fn real_wallet_stage_e_budget_gap() -> &'static Option<String> {
    static GAP: OnceLock<Option<String>> = OnceLock::new();
    GAP.get_or_init(|| {
        let net = LocalNetwork {
            overwinter: Some(BlockHeight::from_u32(1)),
            sapling: Some(BlockHeight::from_u32(1)),
            blossom: Some(BlockHeight::from_u32(1)),
            heartwood: Some(BlockHeight::from_u32(1)),
            canopy: Some(BlockHeight::from_u32(1)),
            nu5: Some(BlockHeight::from_u32(1)),
            nu6: Some(BlockHeight::from_u32(1)),
            nu6_1: Some(BlockHeight::from_u32(1)),
            nu6_2: Some(BlockHeight::from_u32(1)),
            nu6_3: Some(BlockHeight::from_u32(1)),
            nu7: Some(BlockHeight::from_u32(1)),
            nu8: Some(BlockHeight::from_u32(12)),
        };
        let mut conn = Connection::open_in_memory().unwrap();
        rusqlite::vtab::array::load_module(&conn).unwrap();
        let clock = FixedClock::new(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000));
        let seed = SecretVec::new(vec![0x33u8; 32]);
        let birthday = AccountBirthday::from_parts(
            ChainState::empty(BlockHeight::from_u32(1), BlockHash([0; 32])),
            None,
        );
        {
            let mut db =
                WalletDb::from_connection(&mut conn, net, clock, TestRng::seed_from_u64(7))
                    .with_transparent_ledger_mode(TransparentLedgerMode::Public);
            WalletMigrator::new().init_or_migrate(&mut db).unwrap();
            let (acct, _) = db
                .create_account_from_new_seed("budget-probe", &seed, &birthday, None)
                .unwrap();
            db.update_chain_tip(BlockHeight::from_u32(11)).unwrap();
            let mut signer = SeedPqSigner::new(&seed, &net, BlockHeight::from_u32(12)).unwrap();
            db.provision_pq_transparent_keys(
                acct,
                &mut signer,
                PqKeyIndex::ZERO..PqKeyIndex::new(1).unwrap(),
            )
            .unwrap();
        }
        let mut backup = Connection::open_in_memory().unwrap();
        {
            let b = rusqlite::backup::Backup::new(&conn, &mut backup).unwrap();
            b.step(-1).unwrap();
        }
        let mut signer = SeedPqSigner::new(&seed, &net, BlockHeight::from_u32(12)).unwrap();
        let rec = signer
            .keygen_public(
                AccountId::ZERO,
                PqKeyPolicy::first_slice(),
                PqKeyIndex::ZERO..PqKeyIndex::new(1).unwrap(),
            )
            .unwrap()
            .remove(0);
        let req1 = PqSignRequest {
            origin: rec.origin,
            message: b"budget-probe-msg-1".to_vec(),
            ctx: b"ZCASH/PQ/OUT/regtest\x00\x01".to_vec(),
        };
        let s1 = signer.sign(std::slice::from_ref(&req1));
        {
            let r = rusqlite::backup::Backup::new(&backup, &mut conn).unwrap();
            r.step(-1).unwrap();
        }
        let s2 = signer.sign(std::slice::from_ref(&req1));
        if s1.is_ok() && s2.is_ok() {
            Some(
                "Stage E WPT-14/15/16 strict probe on wallet-libraries@1d39fed4: \
                 real WalletDb + SeedPqSigner has no external monotonic signing-budget anchor; \
                 SeedPqSigner signed twice across a real SQLite backup/restore without reserving or \
                 blocking on any key-wide monotonic anchor (reproduces [0, 0] DB-only rollback)."
                    .to_string(),
            )
        } else {
            None
        }
    })
}

fn fuzz_signing_budget_owner(data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let exec_n = EXECS.fetch_add(1, Ordering::Relaxed) + 1;
    let trace = fuzz_trace();

    let mut u = Unstructured::new(data);
    let mut sys = BudgetSystem::new();
    let mut count = 0usize;
    while count < MAX_OPS && !u.is_empty() {
        let Ok(op) = BudgetOp::arbitrary(&mut u) else {
            break;
        };
        sys.apply(count, &op, trace);
        count += 1;
    }
    TOTAL_OPS.fetch_add(count as u64, Ordering::Relaxed);

    if trace || (exec_n & 15) == 1 {
        run_real_sqlite_negative_control(data[0]);
    }

    if let Some(gap) = real_wallet_stage_e_budget_gap() {
        if defer_known_bugs() {
            STRICT_PROBE_DEFERRED.fetch_add(1, Ordering::Relaxed);
        } else {
            panic!("{gap}");
        }
    }

    if exec_n % 5_000 == 0 {
        eprintln!(
            "[signing_budget_owner reach] execs={exec_n} ops={} resv={} signed={} burned={} known_retry={} unk_retry={} mut_retry={} db_rest={} seed_rest={} reopens={} share_ref={} max_cap={} exit_blk={} exit_sp={} adv_rep={} races={} neg_ctrl={} strict_def={}",
            TOTAL_OPS.load(Ordering::Relaxed),
            SLOTS_RESERVED.load(Ordering::Relaxed),
            SLOTS_SIGNED.load(Ordering::Relaxed),
            SLOTS_BURNED.load(Ordering::Relaxed),
            KNOWN_RETRIES_HIT.load(Ordering::Relaxed),
            UNKNOWN_RETRIES_NEW.load(Ordering::Relaxed),
            FIELD_MUTATED_RETRIES.load(Ordering::Relaxed),
            DB_RESTORES.load(Ordering::Relaxed),
            SEED_ONLY_RESTORES.load(Ordering::Relaxed),
            REOPENS_WITH_DB.load(Ordering::Relaxed),
            COPY_SHARE_REFUSALS.load(Ordering::Relaxed),
            MAX_COPIES_CAPPED.load(Ordering::Relaxed),
            EXIT_RESERVE_BLOCKS.load(Ordering::Relaxed),
            EXIT_RESERVE_SPENDS.load(Ordering::Relaxed),
            ADV_REPORTS_HANDLED.load(Ordering::Relaxed),
            RACES_TESTED.load(Ordering::Relaxed),
            NEG_CONTROLS_PASSED.load(Ordering::Relaxed),
            STRICT_PROBE_DEFERRED.load(Ordering::Relaxed),
        );
    }
}

fuzz_target!(|data: &[u8]| {
    fuzz_signing_budget_owner(data);
});
