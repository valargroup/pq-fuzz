//! zcashd-compat as a party, through `libzcashd_nu8diff.so` (valargroup/zcashd#60).
//!
//! The library answers with a stage. This party turns a stage into an [`Answer`]:
//!
//! - `NU8DIFF_STAGE_UNAVAILABLE` is a skip whose reason names the lane that fills the export
//!   (`pools-1`, `coins-1`, `im-wallet-4`, ...).
//! - A v7 input that the library cannot decode yet is a skip for `codec-1`; [`parses_v7`]
//!   probes the library once with a v7 transaction stock Zakura builds.
//! - A rejection by one of codec-1's temporary v7 guards (decision cc-7) is a skip for the lane
//!   that lifts it.
//! - `NU8DIFF_STAGE_EXCEPTION` and `NU8DIFF_STAGE_FATAL` are rejections whose reason starts
//!   with the stage, and [`aborted`] finds them for oracle A (D-16 option 1).
//!
//! Without the `zcashd` feature the library is not linked, and the party skips every check.

use super::{Answer, Context, Env, Party};
#[cfg(feature = "zcashd")]
use super::{CoinOp, Parsed, Policy, SetCoin, Sigops};
use crate::zakura::Coin;

/// The zcashd-compat party.
pub struct Zcashd;

/// The zcashd-compat party's one instance.
pub const ZCASHD: Zcashd = Zcashd;

/// Whether a rejection reason records an exception or a caught panic (oracle A).
pub fn aborted<T>(answer: &Answer<T>) -> bool {
    matches!(answer, Answer::Reject(reason) if reason.starts_with("EXCEPTION") || reason.starts_with("FATAL"))
}

/// ZIP 317's grace actions.
pub const GRACE_ACTIONS: u32 = 2;

/// codec-1's temporary v7 guards (decision cc-7) and the lanes that lift them.
pub const V7_GUARDS: [(&str, &str); 2] = [
    (
        "bad-tx-v7-unsupported",
        "coins-1 (PQ inputs and outputs) and pools-1 (NSM delta)",
    ),
    ("bad-cb-v7-unsupported", "coinbase-1"),
];

#[cfg(not(feature = "zcashd"))]
const UNLINKED: &str = "built without the zcashd feature: libzcashd_nu8diff.so is not linked";

#[cfg(not(feature = "zcashd"))]
impl Party for Zcashd {
    fn name(&self) -> &'static str {
        "zcashd"
    }

    fn check_tx(&self, _env: &Env, _tx: &[u8], _context: Context) -> Answer<()> {
        Answer::Skip(UNLINKED.into())
    }

    fn verify(&self, _env: &Env, _tx: &[u8], _coins: &[Coin], _context: Context) -> Answer<i64> {
        Answer::Skip(UNLINKED.into())
    }
}

#[cfg(feature = "zcashd")]
pub use linked::*;

#[cfg(feature = "zcashd")]
mod linked {
    use std::{
        collections::HashMap,
        sync::{Mutex, OnceLock},
    };

    use zakura_chain::transparent::CreatedOutput;

    use super::*;
    use crate::party::{
        ffi::{self, nu8diff_coins_result, nu8diff_verdict},
        is_v7, Net,
    };

    /// The parameters of the last `nu8diff_init`, guarded by [`ffi::lock`].
    static CURRENT: Mutex<Option<(u32, [i32; ffi::UPGRADE_COUNT])>> = Mutex::new(None);

    /// The `nu8diff_init` arguments of a chain.
    fn init_args(net: Net) -> (u32, [i32; ffi::UPGRADE_COUNT]) {
        let mut heights = [ffi::HEIGHT_DEFAULT; ffi::UPGRADE_COUNT];
        match net {
            Net::Regtest { nu8 } => {
                for height in &mut heights[ffi::UPGRADE_OVERWINTER..ffi::UPGRADE_NU8] {
                    *height = 1;
                }
                heights[ffi::UPGRADE_NU8] = i32::try_from(nu8).expect("NU8 height fits i32");
                (ffi::NETWORK_REGTEST, heights)
            }
            Net::Testnet => (ffi::NETWORK_TESTNET, heights),
        }
    }

    /// Selects `env`'s chain in the library. The caller holds [`ffi::lock`].
    fn init(env: &Env) -> Result<(), String> {
        static ABI: OnceLock<u32> = OnceLock::new();
        // SAFETY: needs no initialization and takes no arguments.
        let abi = *ABI.get_or_init(|| unsafe { ffi::nu8diff_abi_version() });
        if abi != ffi::NU8DIFF_ABI_VERSION {
            return Err(format!(
                "the library has ABI version {abi}; nu8x binds version {}",
                ffi::NU8DIFF_ABI_VERSION
            ));
        }
        let args = init_args(env.net);
        let mut current = CURRENT.lock().unwrap_or_else(|p| p.into_inner());
        if current.as_ref() == Some(&args) {
            return Ok(());
        }
        let heights = match env.net {
            Net::Regtest { .. } => args.1.as_ptr(),
            Net::Testnet => std::ptr::null(),
        };
        // SAFETY: `heights` is null or points at UPGRADE_COUNT entries.
        let stage = unsafe { ffi::nu8diff_init(args.0, heights) };
        if stage != ffi::STAGE_OK {
            *current = None;
            return Err(format!("nu8diff_init: {}", ffi::stage_name(stage)));
        }
        *current = Some(args);
        Ok(())
    }

    /// Whether the library decodes v7 transactions (`codec-1`). Probes once with a v7
    /// transaction stock Zakura builds.
    pub fn parses_v7() -> bool {
        let _guard = ffi::lock();
        ensure_init();
        parses_v7_locked()
    }

    /// [`parses_v7`] for a caller that holds [`ffi::lock`] after an `nu8diff_init`.
    fn parses_v7_locked() -> bool {
        static PARSES: OnceLock<bool> = OnceLock::new();
        *PARSES.get_or_init(|| {
            let probe = crate::party::probe_v7();
            let mut out: nu8diff_verdict = ffi::zeroed();
            // SAFETY: valid buffer and result pointers.
            let stage = unsafe { ffi::nu8diff_parse_tx(probe.as_ptr(), probe.len(), &mut out) };
            stage == ffi::STAGE_OK
        })
    }

    /// Runs `nu8diff_init` for the default chain unless an earlier call selected one. The
    /// caller holds [`ffi::lock`]. Panics when the library cannot start, because every
    /// answer would then be a skip and a run would compare nothing.
    fn ensure_init() {
        let initialized = CURRENT.lock().unwrap_or_else(|p| p.into_inner()).is_some();
        if !initialized {
            if let Err(error) = init(&Env::nu8()) {
                panic!("zcashd-compat: {error}");
            }
        }
    }

    /// The skip reason for a stage and reason, if the answer waits for a work package.
    fn waits_for(stage: i32, reason: &str, tx: &[u8]) -> Option<String> {
        if stage == ffi::STAGE_UNAVAILABLE {
            return Some(reason.to_string());
        }
        if is_v7(tx) && stage == ffi::STAGE_PARSE && !parses_v7_locked() {
            return Some("codec-1: this zcashd-compat build does not decode v7".into());
        }
        V7_GUARDS
            .iter()
            .find(|(guard, _)| reason.contains(guard))
            .map(|(guard, owner)| format!("{owner}: temporary guard {guard} (decision cc-7)"))
    }

    /// The answer for a verdict.
    fn answer<T>(
        out: &nu8diff_verdict,
        tx: &[u8],
        value: impl FnOnce(&nu8diff_verdict) -> T,
    ) -> Answer<T> {
        let reason = ffi::reason(&out.reason);
        if out.stage == ffi::STAGE_OK {
            return Answer::Accept(value(out));
        }
        if let Some(waits) = waits_for(out.stage, &reason, tx) {
            return Answer::Skip(waits);
        }
        if out.stage == ffi::STAGE_BAD_ARGUMENT {
            bad_argument(&reason);
        }
        Answer::Reject(format!("{}: {reason}", ffi::stage_name(out.stage)))
    }

    /// The coin list of `nu8diff.h`.
    /// Why the library's coin list cannot hold `coins`, whose outpoints can come from fuzz
    /// bytes: an output index that no transaction within the size limit has, or two coins
    /// of one txid that differ in height or coinbase flag, since zcashd-compat keeps those
    /// per transaction (`nu8diff.cpp` coin decoding).
    fn unlisted(coins: &[Coin]) -> Option<String> {
        // MAX_TX_SIZE_AFTER_SAPLING / 9, as the library bounds an index.
        const MAX_INDEX: u32 = 2_000_000 / 9;
        if let Some(coin) = coins.iter().find(|coin| coin.outpoint.index >= MAX_INDEX) {
            return Some(format!(
                "zcashd-compat's coin list holds no output index {}",
                coin.outpoint.index
            ));
        }
        let mut per_txid = HashMap::new();
        for coin in coins {
            let shape = (coin.height, coin.coinbase);
            if *per_txid.entry(coin.outpoint.hash).or_insert(shape) != shape {
                return Some(
                    "zcashd-compat's coin list keeps one height and coinbase flag per txid".into(),
                );
            }
        }
        None
    }

    pub fn encode_coins(coins: &[Coin]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(u32::try_from(coins.len()).expect("few coins").to_le_bytes());
        for coin in coins {
            bytes.extend(coin.outpoint.hash.0);
            bytes.extend(coin.outpoint.index.to_le_bytes());
            let (kind, value, script) = match &coin.output {
                CreatedOutput::Legacy(output) => (
                    ffi::COIN_LEGACY,
                    i64::from(output.value),
                    output.lock_script.as_raw_bytes().to_vec(),
                ),
                CreatedOutput::Pq(output) => (
                    ffi::COIN_PQ,
                    i64::from(output.value),
                    output.lock.lookup_key().to_vec(),
                ),
            };
            bytes.push(kind);
            bytes.push(u8::from(coin.coinbase));
            bytes.extend(coin.height.0.to_le_bytes());
            bytes.extend(value.to_le_bytes());
            bytes.extend(
                u32::try_from(script.len())
                    .expect("short script")
                    .to_le_bytes(),
            );
            bytes.extend(script);
        }
        bytes
    }

    /// Reads a coin list that the library wrote.
    pub fn decode_coins(bytes: &[u8]) -> Result<Vec<SetCoin>, String> {
        let mut at = 0;
        let mut take = |n: usize| -> Result<&[u8], String> {
            let slice = bytes.get(at..at + n).ok_or("the coin list ends early")?;
            at += n;
            Ok(slice)
        };
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        let count = u32::from_le_bytes(take(4)?.try_into().expect("4 bytes"));
        let mut coins = Vec::new();
        for _ in 0..count {
            let txid: [u8; 32] = take(32)?.try_into().expect("32 bytes");
            let index = u32::from_le_bytes(take(4)?.try_into().expect("4 bytes"));
            let kind = take(1)?[0];
            let coinbase = take(1)?[0] != 0;
            let height = u32::from_le_bytes(take(4)?.try_into().expect("4 bytes"));
            let value = i64::from_le_bytes(take(8)?.try_into().expect("8 bytes"));
            let len = u32::from_le_bytes(take(4)?.try_into().expect("4 bytes")) as usize;
            let script = take(len)?.to_vec();
            coins.push(SetCoin {
                txid,
                index,
                pq: kind == ffi::COIN_PQ,
                coinbase,
                height,
                value,
                script,
            });
        }
        coins.sort();
        Ok(coins)
    }

    /// Panics on `NU8DIFF_STAGE_BAD_ARGUMENT`: nu8x encodes every argument itself, so the
    /// library refusing one is a harness or ABI bug, never a verdict.
    fn bad_argument(reason: &str) -> ! {
        panic!("zcashd-compat refused nu8x's arguments (a harness or ABI bug): {reason}")
    }

    fn height(env: &Env) -> i32 {
        i32::try_from(env.height).expect("heights fit i32")
    }

    /// Runs `call` under the lock after selecting `env`'s chain.
    fn with_env<T>(env: &Env, call: impl FnOnce() -> Answer<T>) -> Answer<T> {
        let _guard = ffi::lock();
        if let Err(error) = init(env) {
            panic!("zcashd-compat: {error}");
        }
        call()
    }

    fn check_tx_locked(env: &Env, tx: &[u8], context: Context) -> Answer<()> {
        let mut out: nu8diff_verdict = ffi::zeroed();
        let mined = i32::from(context == Context::Block);
        // SAFETY: valid buffer and result pointers.
        unsafe { ffi::nu8diff_check_tx(tx.as_ptr(), tx.len(), height(env), mined, &mut out) };
        answer(&out, tx, |_| ())
    }

    fn policy_locked(env: &Env, tx: &[u8], fee: i64) -> Answer<Policy> {
        let mut out: nu8diff_verdict = ffi::zeroed();
        // SAFETY: valid buffer and result pointers.
        unsafe { ffi::nu8diff_policy(tx.as_ptr(), tx.len(), height(env), fee, &mut out) };
        let reason = ffi::reason(&out.reason);
        let nonstandard = (out.stage == ffi::STAGE_POLICY).then(|| reason.clone());
        if out.stage != ffi::STAGE_OK && out.stage != ffi::STAGE_POLICY {
            return answer(&out, tx, |_| unreachable!("not OK"));
        }
        Answer::Accept(Policy {
            nonstandard,
            dust_outputs: out.dust_outputs,
            conventional_actions: out.logical_actions.max(GRACE_ACTIONS),
            conventional_fee: out.conventional_fee,
            unpaid_actions: out.unpaid_actions,
        })
    }

    fn coins_answer(out: &nu8diff_coins_result) -> Result<Vec<SetCoin>, Answer<Vec<Vec<SetCoin>>>> {
        let reason = ffi::reason(&out.reason);
        if out.stage != ffi::STAGE_OK {
            return Err(if let Some(waits) = waits_for(out.stage, &reason, &[]) {
                Answer::Skip(waits)
            } else if out.stage == ffi::STAGE_BAD_ARGUMENT {
                bad_argument(&reason)
            } else {
                Answer::Reject(format!("{}: {reason}", ffi::stage_name(out.stage)))
            });
        }
        // SAFETY: a buffer of this result, read under the lock before the next call.
        decode_coins(&unsafe { ffi::copy(out.coins, out.coins_len) }).map_err(Answer::Reject)
    }

    impl Party for Zcashd {
        fn name(&self) -> &'static str {
            "zcashd"
        }

        fn parse(&self, tx: &[u8]) -> Answer<Parsed> {
            let _guard = ffi::lock();
            ensure_init();
            let mut out: nu8diff_verdict = ffi::zeroed();
            // SAFETY: valid buffer and result pointers.
            unsafe { ffi::nu8diff_parse_tx(tx.as_ptr(), tx.len(), &mut out) };
            answer(&out, tx, |out| Parsed {
                version: u32::try_from(out.version).unwrap_or(0),
                txid: out.txid,
                auth_digest: out.auth_digest,
                // SAFETY: a buffer of this result, read under the lock before the next call.
                bytes: unsafe { ffi::copy(out.bytes, out.bytes_len) },
            })
        }

        fn check_tx(&self, env: &Env, tx: &[u8], context: Context) -> Answer<()> {
            with_env(env, || check_tx_locked(env, tx, context))
        }

        /// `check_tx`, then in the mempool `IsStandardTx`, then `nu8diff_check_inputs` under
        /// the flags of `context`: the checks `ConnectBlock` or `AcceptToMemoryPool` run on
        /// one transaction, without the fee policy.
        fn verify(&self, env: &Env, tx: &[u8], coins: &[Coin], context: Context) -> Answer<i64> {
            with_env(env, || {
                match check_tx_locked(env, tx, context) {
                    Answer::Accept(()) => {}
                    other => return other.map(|()| 0),
                }
                if context == Context::Mempool {
                    match policy_locked(env, tx, 0) {
                        Answer::Accept(Policy {
                            nonstandard: Some(reason),
                            ..
                        }) => return Answer::Reject(format!("POLICY: {reason}")),
                        Answer::Accept(_) => {}
                        other => return other.map(|_| 0),
                    }
                }
                if let Some(reason) = unlisted(coins) {
                    return Answer::Skip(reason);
                }
                let coin_list = encode_coins(coins);
                let mode = match context {
                    Context::Block => ffi::MODE_BLOCK,
                    Context::Mempool => ffi::MODE_MEMPOOL,
                };
                let mut out: nu8diff_verdict = ffi::zeroed();
                // SAFETY: valid buffer and result pointers.
                unsafe {
                    ffi::nu8diff_check_inputs(
                        tx.as_ptr(),
                        tx.len(),
                        height(env),
                        i64::from(env.lock_time_cutoff(context)),
                        coin_list.as_ptr(),
                        coin_list.len(),
                        mode,
                        &mut out,
                    )
                };
                answer(&out, tx, |out| out.fee)
            })
        }

        fn sigops(&self, tx: &[u8], coins: &[Coin]) -> Answer<Sigops> {
            let _guard = ffi::lock();
            ensure_init();
            if let Some(reason) = unlisted(coins) {
                return Answer::Skip(reason);
            }
            let coin_list = encode_coins(coins);
            let mut out: nu8diff_verdict = ffi::zeroed();
            // SAFETY: valid buffer and result pointers.
            unsafe {
                ffi::nu8diff_sigops(
                    tx.as_ptr(),
                    tx.len(),
                    coin_list.as_ptr(),
                    coin_list.len(),
                    &mut out,
                )
            };
            answer(&out, tx, |out| Sigops {
                legacy: out.legacy_sigops,
                p2sh: out.p2sh_sigops,
                pq: out.pq_sigops,
            })
        }

        fn coins(&self, start: &[Coin], ops: &[CoinOp]) -> Answer<Vec<Vec<SetCoin>>> {
            let _guard = ffi::lock();
            ensure_init();
            if let Some(reason) = unlisted(start) {
                return Answer::Skip(reason);
            }
            let coin_list = encode_coins(start);
            let mut out: nu8diff_coins_result = ffi::zeroed();
            // SAFETY: valid buffer and result pointers.
            unsafe { ffi::nu8diff_coins_reset(coin_list.as_ptr(), coin_list.len(), &mut out) };
            if let Err(answer) = coins_answer(&out) {
                return answer;
            }
            let mut sets = Vec::new();
            for op in ops {
                let mut out: nu8diff_coins_result = ffi::zeroed();
                match op {
                    CoinOp::Apply { tx, height } => {
                        let height = i32::try_from(*height).expect("heights fit i32");
                        // SAFETY: valid buffer and result pointers.
                        unsafe {
                            ffi::nu8diff_coins_apply(tx.as_ptr(), tx.len(), height, &mut out)
                        };
                        if out.stage != ffi::STAGE_OK {
                            let reason = ffi::reason(&out.reason);
                            if let Some(waits) = waits_for(out.stage, &reason, tx) {
                                return Answer::Skip(waits);
                            }
                        }
                    }
                    // SAFETY: a valid result pointer.
                    CoinOp::Undo => unsafe {
                        ffi::nu8diff_coins_undo(&mut out);
                    },
                }
                match coins_answer(&out) {
                    Ok(set) => sets.push(set),
                    Err(answer) => return answer,
                }
            }
            Answer::Accept(sets)
        }

        fn coinbase(&self, env: &Env, tx: &[u8], fees: i64, nsm: i64, lockbox: i64) -> Answer<()> {
            with_env(env, || {
                let mut out: nu8diff_verdict = ffi::zeroed();
                // SAFETY: valid buffer and result pointers.
                unsafe {
                    ffi::nu8diff_check_coinbase(
                        tx.as_ptr(),
                        tx.len(),
                        height(env),
                        fees,
                        nsm,
                        lockbox,
                        &mut out,
                    )
                };
                answer(&out, tx, |_| ())
            })
        }

        fn policy(&self, env: &Env, tx: &[u8], fee: i64) -> Answer<Policy> {
            with_env(env, || policy_locked(env, tx, fee))
        }
    }

    /// Calls bridge entry point `entry` with `input`, and returns the stage and reason.
    pub fn bridge_call(entry: u32, input: &[u8]) -> (i32, String) {
        let _guard = ffi::lock();
        ensure_init();
        let mut out: nu8diff_verdict = ffi::zeroed();
        // SAFETY: valid buffer and result pointers.
        let stage =
            unsafe { ffi::nu8diff_bridge_call(entry, input.as_ptr(), input.len(), &mut out) };
        (stage, ffi::reason(&out.reason))
    }

    /// What `nu8diff_wallet_build` returned.
    pub struct WalletBuild {
        /// The stage.
        pub stage: i32,
        /// The builder's status, valid when the stage is OK.
        pub status: i32,
        /// The network the request ran on.
        pub network: u32,
        /// The height of the next block.
        pub next_height: u32,
        /// The refusal or error text.
        pub reason: String,
        /// The built transaction.
        pub tx: Vec<u8>,
        /// The coins the request held, as a coin list.
        pub coins: Vec<SetCoin>,
    }

    /// Builds a wallet transaction from fuzz bytes.
    pub fn wallet_build(input: &[u8]) -> Result<WalletBuild, String> {
        let _guard = ffi::lock();
        ensure_init();
        let mut out: ffi::nu8diff_wallet_result = ffi::zeroed();
        // SAFETY: valid buffer and result pointers.
        unsafe { ffi::nu8diff_wallet_build(input.as_ptr(), input.len(), &mut out) };
        Ok(WalletBuild {
            stage: out.stage,
            status: out.status,
            network: out.network,
            next_height: out.next_height,
            reason: ffi::reason(&out.reason),
            // SAFETY: a buffer of this result, read under the lock before the next call.
            tx: unsafe { ffi::copy(out.tx, out.tx_len) },
            // SAFETY: a buffer of this result, read under the lock before the next call.
            coins: decode_coins(&unsafe { ffi::copy(out.coins, out.coins_len) })?,
        })
    }

    /// Runs `nu8diff_init` for `env`, for exports that take no chain.
    pub fn select(env: &Env) -> Result<(), String> {
        let _guard = ffi::lock();
        init(env)
    }
}
