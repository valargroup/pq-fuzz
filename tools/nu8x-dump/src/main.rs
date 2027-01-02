//! `nu8x_dump`: Zakura's side of the NU8 differential dump.
//!
//! zcashd-compat's `qa/zcash/nu8-diff/SPEC.md` defines the scenarios, the quantities and the
//! JSONL format. This binary computes every quantity with Zakura's public production
//! functions and changes no Zakura code. It is a port of Zakura's NU7 dump,
//! `crates/zakura-consensus/tests/nu7_diff_dump.rs`, to the NU8 activation height.
//!
//! ```sh
//! nu8x_dump [--window] [--only SCENARIO] OUT.jsonl
//! ```
//!
//! `--window` limits section A to `A ± 10` and skips section D, for CI. Timing notes go to
//! `OUT.jsonl.runlog`.

use std::{
    any::Any,
    collections::{BTreeMap, BTreeSet},
    io::Write,
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    },
    time::Instant,
};

use chrono::{DateTime, TimeZone, Utc};
use zakura_chain::{
    amount::{Amount, NonNegative, MAX_MONEY},
    block::Height,
    parameters::{
        subsidy::{
            block_subsidy, block_subsidy_fraction_numerator, funding_stream_address_period,
            funding_stream_values, halving, halving_block_subsidy, height_for_halving,
            miner_fee_share, miner_subsidy, nsm_reissuance_height, reissuance_bonus,
            FundingStreamReceiver, V7CoinbaseIssuance,
        },
        testnet::{
            self, ConfiguredActivationHeights, ConfiguredFundingStreamRecipient,
            ConfiguredFundingStreams, RegtestParameters,
        },
        ConsensusBranchId, Network, NetworkUpgrade,
    },
    transaction::v7::LockboxId,
    work::difficulty::{CompactDifficulty, ParameterDifficulty as _},
};
use zakura_consensus::funding_stream_address;
use zakura_header_chain::{pow_adjustment_block_span_for_height, AdjustedDifficulty};

/// The funding stream receivers, in record order. `Fdldf` is the ZIP 1018 lockbox stream
/// that takes over the Major Grants share at NU8.
const RECEIVERS: [FundingStreamReceiver; 5] = [
    FundingStreamReceiver::Ecc,
    FundingStreamReceiver::ZcashFoundation,
    FundingStreamReceiver::MajorGrants,
    FundingStreamReceiver::Deferred,
    FundingStreamReceiver::Fdldf,
];

/// The ZIP 248 lockboxes: the ZIP 1015 deferred pool and the ZIP 1018 FDLDF pool.
const LOCKBOXES: [LockboxId; 2] = [LockboxId::DEFERRED_POOL, LockboxId::FDLDF_POOL];

/// Parent NSM balances for the per-height NSM quantities.
const NSM_BALANCES: [i64; 7] = [
    0,
    1,
    100_000_000,
    1_000_000_000_000,
    21_000_000_000_000,
    500_000_000_000_000,
    1_050_000_000_000_000,
];

/// Parent NSM balances for `nsm_reissuance_bonus`, around the rounding edges (case-102).
const BONUS_BALANCES: [i64; 6] = [
    0,
    1,
    9_999_999_999,
    10_000_000_000,
    10_000_000_001,
    MAX_MONEY,
];

/// Aggregate block fees for section C.
const FEES: [i64; 19] = [
    0,
    1,
    2,
    3,
    4,
    5,
    6,
    7,
    8,
    9,
    10,
    11,
    99,
    100,
    101,
    999,
    12345,
    100000001,
    1099511627783,
];

/// The half-width of the `--window` scan around the NU8 activation height.
const WINDOW: u32 = 10;

/// One JSONL record.
struct Rec {
    q: &'static str,
    key: String,
    h: Option<u32>,
    v: String,
}

/// Escapes `s` for a JSON string.
fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', " ")
}

/// Runs `f`, turning a panic into an `ERR:panic:` value.
fn guard(f: impl FnOnce() -> String) -> String {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(panic_value)
}

/// Formats a caught panic as an `ERR:panic:` value.
fn panic_value(e: Box<dyn Any + Send>) -> String {
    let msg = e
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap_or_default();
    format!("ERR:panic:{}", msg.chars().take(160).collect::<String>())
}

/// Formats an amount in zatoshis.
fn amt<C>(a: Amount<C>) -> String {
    i64::from(a).to_string()
}

/// Returns `b` as an amount. Every balance in this file is between 0 and `MAX_MONEY`.
fn money(b: i64) -> Amount<NonNegative> {
    Amount::try_from(b).expect("balances and fees in this file are between 0 and MAX_MONEY")
}

/// The receiver name used as a record key.
fn rname(r: FundingStreamReceiver) -> String {
    format!("{r:?}")
}

/// The block subsidy at `h` after a parent NSM balance of `balance`, as the block verifier
/// computes it, or an `ERR:` value.
fn subsidy_with(net: &Network, h: Height, balance: i64) -> Result<Amount<NonNegative>, String> {
    match catch_unwind(AssertUnwindSafe(|| {
        block_subsidy(h, net, Some(money(balance)))
    })) {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) => Err(format!("ERR:{e}")),
        Err(e) => Err(panic_value(e)),
    }
}

/// The ZIP 248 coinbase amounts of the block at `h`, with a zero parent NSM balance and
/// aggregate fees `fees`, as block production and validation derive them.
fn v7_issuance(net: &Network, h: Height, fees: i64) -> Result<V7CoinbaseIssuance, String> {
    let subsidy = subsidy_with(net, h, 0)?;
    match catch_unwind(AssertUnwindSafe(|| {
        V7CoinbaseIssuance::new(h, net, subsidy, money(fees))
    })) {
        Ok(Ok(i)) => Ok(i),
        Ok(Err(e)) => Err(format!("ERR:{e}")),
        Err(e) => Err(panic_value(e)),
    }
}

/// Cheap per-height values, in a fixed order of (quantity, key).
fn cheap(net: &Network, h: Height, is_testnet: bool) -> Vec<(&'static str, String, String)> {
    let mut out = Vec::with_capacity(20);
    out.push((
        "nu",
        String::new(),
        guard(|| format!("{}", NetworkUpgrade::current(net, h))),
    ));
    out.push((
        "branch_id",
        String::new(),
        guard(|| {
            ConsensusBranchId::current(net, h)
                .map(|b| format!("0x{:08x}", u32::from(b)))
                .unwrap_or_else(|| "none".to_string())
        }),
    ));
    out.push((
        "target_spacing",
        String::new(),
        guard(|| {
            NetworkUpgrade::target_spacing_for_height(net, h)
                .num_seconds()
                .to_string()
        }),
    ));
    out.push((
        "averaging_window",
        String::new(),
        guard(|| NetworkUpgrade::averaging_window_for_height(net, h).to_string()),
    ));
    out.push((
        "halving_index",
        String::new(),
        guard(|| halving(h, net).to_string()),
    ));

    // The block verifier calls `block_subsidy(height, network, nsm_value_balance)`; a zero
    // parent NSM balance makes the ZIP 234 bonus zero, so this is the halving subsidy.
    let subsidy = subsidy_with(net, h, 0);
    out.push((
        "block_subsidy",
        String::new(),
        match &subsidy {
            Ok(s) => amt(*s),
            Err(e) => e.clone(),
        },
    ));

    let fs = match &subsidy {
        Ok(s) => {
            let s = *s;
            match catch_unwind(AssertUnwindSafe(|| funding_stream_values(h, net, s))) {
                Ok(Ok(m)) => Ok(m),
                Ok(Err(e)) => Err(format!("ERR:{e}")),
                Err(e) => Err(panic_value(e)),
            }
        }
        Err(e) => Err(e.clone()),
    };
    for r in RECEIVERS {
        out.push((
            "funding_stream_value",
            rname(r),
            match &fs {
                Ok(m) => m
                    .get(&r)
                    .map(|a| amt(*a))
                    .unwrap_or_else(|| "0".to_string()),
                Err(e) => e.clone(),
            },
        ));
    }

    // The deposit into each lockbox that a v7 coinbase must state (`mLockboxDeposits`).
    let deposits = v7_issuance(net, h, 0);
    for id in LOCKBOXES {
        out.push((
            "lockbox_value",
            id.id().to_string(),
            match &deposits {
                Ok(i) => i
                    .lockbox_deposits
                    .iter()
                    .find(|d| d.lockbox_id == id)
                    .map(|d| amt(d.value))
                    .unwrap_or_else(|| "0".to_string()),
                Err(e) => e.clone(),
            },
        ));
    }

    out.push((
        "miner_subsidy",
        String::new(),
        match &subsidy {
            Ok(s) => {
                let s = *s;
                guard(|| match miner_subsidy(h, net, s) {
                    Ok(a) => amt(a),
                    Err(e) => format!("ERR:{e}"),
                })
            }
            Err(e) => e.clone(),
        },
    ));
    if is_testnet {
        out.push((
            "testnet_min_difficulty_gap_secs",
            String::new(),
            guard(|| {
                NetworkUpgrade::minimum_difficulty_spacing_for_height(net, h)
                    .map(|d| d.num_seconds().to_string())
                    .unwrap_or_else(|| "none".to_string())
            }),
        ));
    }
    out
}

/// Expensive per-height values: funding stream addresses, NSM reissuance, and the funding
/// streams over the reissuance bonus.
fn expensive(net: &Network, h: Height) -> Vec<Rec> {
    let mut out = Vec::new();
    for r in RECEIVERS {
        out.push(Rec {
            q: "funding_stream_address",
            key: rname(r),
            h: Some(h.0),
            v: guard(|| {
                funding_stream_address(h, net, r)
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| "none".to_string())
            }),
        });
    }
    for b in NSM_BALANCES {
        out.push(Rec {
            q: "nsm_reissuance",
            key: b.to_string(),
            h: Some(h.0),
            v: guard(|| {
                let with = match subsidy_with(net, h, b) {
                    Ok(a) => a,
                    Err(e) => return e,
                };
                let base = match halving_block_subsidy(h, net) {
                    Ok(a) => a,
                    Err(e) => return format!("ERR:{e}"),
                };
                (i64::from(with) - i64::from(base)).to_string()
            }),
        });

        // ZIP 234 pays each funding stream its share of the halving subsidy plus the
        // reissuance bonus (case-103).
        let streams = subsidy_with(net, h, b).and_then(|s| {
            match catch_unwind(AssertUnwindSafe(|| funding_stream_values(h, net, s))) {
                Ok(Ok(m)) => Ok(m),
                Ok(Err(e)) => Err(format!("ERR:{e}")),
                Err(e) => Err(panic_value(e)),
            }
        });
        for r in RECEIVERS {
            out.push(Rec {
                q: "funding_stream_value_nsm",
                key: format!("{}:{b}", rname(r)),
                h: Some(h.0),
                v: match &streams {
                    Ok(m) => m
                        .get(&r)
                        .map(|a| amt(*a))
                        .unwrap_or_else(|| "0".to_string()),
                    Err(e) => e.clone(),
                },
            });
        }
    }
    out
}

/// Runs `f` over `items` with a shared work queue on all cores.
fn par_map<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<(usize, R)>> = Mutex::new(Vec::new());
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8);
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= items.len() {
                    break;
                }
                let r = f(&items[i]);
                results.lock().unwrap().push((i, r));
            });
        }
    });
    let mut v = results.into_inner().unwrap();
    v.sort_by_key(|(i, _)| *i);
    v.into_iter().map(|(_, r)| r).collect()
}

/// Returns the heights in `[lo, hi]` where `funding_stream_address_period` changes,
/// found by binary search (the period is non-decreasing).
fn period_boundaries(net: &Network, lo: u32, hi: u32) -> Vec<u32> {
    let p = |h: u32| funding_stream_address_period(Height(h), net);
    let mut out = Vec::new();
    let mut cur = lo;
    let mut pc = p(cur);
    loop {
        if cur >= hi || p(hi) == pc {
            break;
        }
        let (mut a, mut b) = (cur + 1, hi);
        while a < b {
            let m = a + (b - a) / 2;
            if p(m) > pc {
                b = m;
            } else {
                a = m + 1;
            }
        }
        out.push(a);
        cur = a;
        pc = p(a);
    }
    out
}

/// Every upgrade through NU6.3 at height 1, `nu7` and `nu8` as given.
fn regtest_heights(nu7: u32, nu8: u32) -> ConfiguredActivationHeights {
    let one = Some(1);
    ConfiguredActivationHeights {
        before_overwinter: one,
        overwinter: one,
        sapling: one,
        blossom: one,
        heartwood: one,
        canopy: one,
        nu5: one,
        nu6: one,
        nu6_1: one,
        nu6_2: one,
        nu6_3: one,
        nu7: Some(nu7),
        nu8: Some(nu8),
    }
}

/// Builds public Testnet with NU8 at `a`, through the configured-network builder.
fn build_testnet(a: u32) -> Result<Network, String> {
    let def = Network::new_default_testnet();
    let mut h = ConfiguredActivationHeights::default();
    for (height, nu) in def.activation_list() {
        let v = Some(height.0);
        match nu {
            NetworkUpgrade::Genesis => {}
            NetworkUpgrade::BeforeOverwinter => h.before_overwinter = v,
            NetworkUpgrade::Overwinter => h.overwinter = v,
            NetworkUpgrade::Sapling => h.sapling = v,
            NetworkUpgrade::Blossom => h.blossom = v,
            NetworkUpgrade::Heartwood => h.heartwood = v,
            NetworkUpgrade::Canopy => h.canopy = v,
            NetworkUpgrade::Nu5 => h.nu5 = v,
            NetworkUpgrade::Nu6 => h.nu6 = v,
            NetworkUpgrade::Nu6_1 => h.nu6_1 = v,
            NetworkUpgrade::Nu6_2 => h.nu6_2 = v,
            NetworkUpgrade::Nu6_3 => h.nu6_3 = v,
            NetworkUpgrade::Nu7 => h.nu7 = v,
            NetworkUpgrade::Nu8 => h.nu8 = v,
        }
    }
    h.nu8 = Some(a);
    testnet::Parameters::build()
        .with_activation_heights(h)
        .map_err(|e| e.to_string())?
        .to_network()
        .map_err(|e| e.to_string())
}

/// Builds Regtest with every upgrade through NU7 at 1 and NU8 at 300.
fn build_regtest_r() -> Result<Network, String> {
    testnet::Parameters::new_regtest(RegtestParameters {
        activation_heights: regtest_heights(1, 300),
        ..Default::default()
    })
    .map(Network::new_configured_testnet)
    .map_err(|e| e.to_string())
}

/// Builds Regtest with every upgrade through NU6.3 at 1, NU7 at 2 and NU8 at 50, one
/// Deferred funding stream of numerator 12 over heights `1..100`, and NSM reissuance from
/// height 3: the funding streams overlap reissuance (case-103).
fn build_regtest_s() -> Result<Network, String> {
    testnet::Parameters::new_regtest(RegtestParameters {
        activation_heights: regtest_heights(2, 50),
        funding_streams: Some(vec![ConfiguredFundingStreams {
            height_range: Some(Height(1)..Height(100)),
            recipients: Some(vec![ConfiguredFundingStreamRecipient {
                receiver: FundingStreamReceiver::Deferred,
                numerator: 12,
                addresses: None,
            }]),
        }]),
        test_nsm_reissuance_height: Some(Height(3)),
        ..Default::default()
    })
    .map(Network::new_configured_testnet)
    .map_err(|e| e.to_string())
}

/// Formats compact difficulty bits as hex.
fn compact_hex(c: CompactDifficulty) -> String {
    format!("0x{:08x}", u32::from_le_bytes(c.to_le_bytes()))
}

/// One dump scenario: a network, its NU8 height, and its section A scan range.
struct Scenario {
    name: &'static str,
    a: u32,
    lo: u32,
    hi: u32,
    is_testnet: bool,
    do_difficulty: bool,
}

/// Emits every section's records for scenario `sc` on `net`.
fn run_scenario(sc: &Scenario, net: &Network, out: &mut Vec<Rec>, notes: &mut Vec<String>) {
    let Scenario {
        name: scen,
        a,
        lo,
        hi,
        is_testnet,
        do_difficulty,
    } = *sc;
    let t0 = Instant::now();

    // ---- A. cheap change-point scan, chunked across threads.
    let chunk = 50_000u32;
    let chunks: Vec<(u32, u32)> = (lo..=hi)
        // A u32 fits in usize on the 32- and 64-bit targets Zakura builds for.
        .step_by(chunk as usize)
        .map(|s| (s, (s + chunk - 1).min(hi)))
        .collect();
    let chunk_results = par_map(&chunks, |&(s, e)| {
        let mut recs = Vec::new();
        let mut changed = Vec::new();
        let mut prev = if s > lo {
            Some(cheap(net, Height(s - 1), is_testnet))
        } else {
            None
        };
        for h in s..=e {
            let cur = cheap(net, Height(h), is_testnet);
            let mut any = false;
            for (i, (q, k, v)) in cur.iter().enumerate() {
                let emit = match &prev {
                    None => true,
                    Some(p) => p[i].2 != *v,
                };
                if emit {
                    any = true;
                    recs.push(Rec {
                        q,
                        key: k.clone(),
                        h: Some(h),
                        v: v.clone(),
                    });
                }
            }
            if any && h != lo {
                changed.push(h);
            }
            prev = Some(cur);
        }
        (recs, changed)
    });
    let mut cheap_changes = BTreeSet::new();
    for (recs, changed) in chunk_results {
        out.extend(recs);
        cheap_changes.extend(changed);
    }
    notes.push(format!(
        "{scen}: cheap scan [{lo}, {hi}] took {:.1}s, {} change-point heights",
        t0.elapsed().as_secs_f64(),
        cheap_changes.len()
    ));

    // ---- Address-period boundaries (only where a funding stream is active).
    let t1 = Instant::now();
    let stream_boundaries = |from: u32, to: u32| -> Result<Vec<u32>, String> {
        let mut v = BTreeSet::new();
        for fs in net.all_funding_streams() {
            let s = fs.height_range().start.0.max(from);
            let e = fs.height_range().end.0.saturating_sub(1).min(to);
            if s < e {
                v.extend(guard_vec(|| period_boundaries(net, s, e))?);
            }
        }
        Ok(v.into_iter().collect())
    };
    // A failed scan is dumped as an error, which the comparison always counts as a difference.
    let fs_boundaries: Vec<u32> = stream_boundaries(lo, hi).unwrap_or_else(|err| {
        out.push(Rec {
            q: "address_period_scan",
            key: String::new(),
            h: None,
            v: err,
        });
        Vec::new()
    });

    // ---- Expensive heights.
    let mut exp_heights = BTreeSet::new();
    for &h in &cheap_changes {
        exp_heights.insert(h);
        exp_heights.insert(h - 1);
    }
    for h in (lo.div_ceil(1000) * 1000..=hi).step_by(1000) {
        exp_heights.insert(h);
    }
    for h in a.saturating_sub(WINDOW)..=a + WINDOW {
        exp_heights.insert(h);
    }
    for &b in &fs_boundaries {
        exp_heights.insert(b);
        exp_heights.insert(b - 1);
    }
    exp_heights.insert(lo);
    // The derived ZIP 234 reissuance start is not a cheap change point, so add it explicitly.
    // A panic here is dumped by `nsm_reissuance_start_height` below.
    if let Some(s) = guard_opt(|| nsm_reissuance_height(net).map(|h| h.0)) {
        exp_heights.extend([s.saturating_sub(1), s, s + 1]);
    }
    let exp_list: Vec<u32> = exp_heights
        .into_iter()
        .filter(|h| (lo..=hi).contains(h))
        .collect();
    for r in par_map(&exp_list, |&h| expensive(net, Height(h))) {
        out.extend(r);
    }
    notes.push(format!(
        "{scen}: expensive quantities at {} heights (cheap change points and h-1, h%1000==0, [A-10,A+10], nsm_reissuance_height-1..=+1, {} funding-stream address-period boundaries b and b-1), took {:.1}s",
        exp_list.len(),
        fs_boundaries.len(),
        t1.elapsed().as_secs_f64()
    ));

    // ---- B. Structural boundaries.
    out.push(Rec {
        q: "halving_heights",
        key: String::new(),
        h: None,
        v: guard(|| {
            (1..=6)
                .map(|i| {
                    height_for_halving(i, net)
                        .map(|h| h.0.to_string())
                        .unwrap_or_else(|| "none".to_string())
                })
                .collect::<Vec<_>>()
                .join(",")
        }),
    });
    for r in RECEIVERS {
        out.push(Rec {
            q: "funding_stream_ranges",
            key: rname(r),
            h: None,
            v: guard(|| {
                let v: Vec<String> = net
                    .all_funding_streams()
                    .iter()
                    .filter(|fs| fs.recipient(r).is_some())
                    .map(|fs| format!("{}..{}", fs.height_range().start.0, fs.height_range().end.0))
                    .collect();
                if v.is_empty() {
                    "none".to_string()
                } else {
                    v.join(",")
                }
            }),
        });
    }
    out.push(Rec {
        q: "nsm_reissuance_start_height",
        key: String::new(),
        h: None,
        v: guard(|| {
            nsm_reissuance_height(net)
                .map(|h| h.0.to_string())
                .unwrap_or_else(|| "none".to_string())
        }),
    });
    // The reissuance fraction's numerator, which Zakura derives from the halving interval
    // (case-100).
    out.push(Rec {
        q: "nsm_reissuance_numerator",
        key: String::new(),
        h: None,
        v: guard(|| match block_subsidy_fraction_numerator(net) {
            Ok(n) => n.to_string(),
            Err(e) => format!("ERR:{e}"),
        }),
    });
    for b in BONUS_BALANCES {
        out.push(Rec {
            q: "nsm_reissuance_bonus",
            key: b.to_string(),
            h: None,
            v: guard(|| match reissuance_bonus(money(b), net) {
                Ok(a) => amt(a),
                Err(e) => format!("ERR:{e}"),
            }),
        });
    }
    // Boundaries at/after A, over the whole u32 height space up to Height::MAX.
    let all_after_a = stream_boundaries(a, Height::MAX.0);
    for r in RECEIVERS {
        out.push(Rec {
            q: "address_period_boundaries",
            key: rname(r),
            h: None,
            v: guard(|| {
                if r.is_lockbox() {
                    return "none".to_string();
                }
                let all_after_a = match &all_after_a {
                    Ok(boundaries) => boundaries,
                    Err(err) => return err.clone(),
                };
                let v: Vec<String> = all_after_a
                    .iter()
                    .copied()
                    .filter(|&b| {
                        net.funding_streams(Height(b))
                            .is_some_and(|fs| fs.recipient(r).is_some())
                            && net
                                .funding_streams(Height(b - 1))
                                .is_some_and(|fs| fs.recipient(r).is_some())
                    })
                    .take(10)
                    .map(|b| b.to_string())
                    .collect();
                if v.is_empty() {
                    "none".to_string()
                } else {
                    v.join(",")
                }
            }),
        });
    }

    // ---- C. Fee split and the v7 coinbase delta.
    for h in [a - 1, a, a + 1] {
        for f in FEES {
            let share = guard(|| amt(miner_fee_share(Height(h), net, money(f))));
            let burn = match share.parse::<i64>() {
                Ok(s) => (f - s).to_string(),
                Err(_) => share.clone(),
            };
            out.push(Rec {
                q: "fee_burn",
                key: f.to_string(),
                h: Some(h),
                v: burn,
            });
            out.push(Rec {
                q: "miner_fee_share",
                key: f.to_string(),
                h: Some(h),
                v: share,
            });
            out.push(Rec {
                q: "v7_coinbase_delta",
                key: f.to_string(),
                h: Some(h),
                v: match v7_issuance(net, Height(h), f) {
                    Ok(i) => match i.coinbase_delta() {
                        Ok(d) => amt(d),
                        Err(e) => format!("ERR:{e}"),
                    },
                    Err(e) => e,
                },
            });
        }
    }

    // ---- D. Difficulty.
    if do_difficulty {
        const PRE: [i64; 12] = [37, 75, 90, 60, 150, 20, 25, 25, 10, 500, 75, 30];
        const POST: [i64; 12] = [12, 25, 30, 20, 50, 25, 8, 40, 25, 480, 25, 460];
        let (start, end) = if is_testnet {
            (a - 200, a + 300)
        } else {
            (1, 600)
        };
        let start_bits = if is_testnet {
            CompactDifficulty::from_le_bytes(0x1f07ffffu32.to_le_bytes())
        } else {
            net.target_difficulty_limit().to_compact()
        };
        difficulty_chain(
            net,
            sc,
            "",
            start,
            end,
            start_bits,
            // `h % 12` is below 12, so these casts are lossless.
            |h| {
                if h < a {
                    PRE[(h % 12) as usize]
                } else {
                    POST[(h % 12) as usize]
                }
            },
            out,
            notes,
        );

        // D2: near the target spacing and away from the PoW limit, with a slow and then a
        // fast stretch on each side of NU8 to reach the adjustment bounds.
        if is_testnet {
            const PRE2: [i64; 12] = [60, 90, 75, 70, 80, 75, 65, 85, 75, 72, 78, 75];
            const POST2: [i64; 12] = [20, 30, 25, 23, 27, 25, 22, 28, 25, 24, 26, 25];
            let d2_bits = CompactDifficulty::from_le_bytes(0x1d00ffffu32.to_le_bytes());
            difficulty_chain(
                net,
                sc,
                "_d2",
                start,
                end,
                d2_bits,
                // `h % 12` is below 12, so these casts are lossless.
                |h| {
                    if h < a {
                        if (a - 100..a - 60).contains(&h) {
                            225
                        } else if (a - 60..a - 30).contains(&h) {
                            25
                        } else {
                            PRE2[(h % 12) as usize]
                        }
                    } else if (a + 100..a + 150).contains(&h) {
                        75
                    } else if (a + 150..a + 200).contains(&h) {
                        8
                    } else {
                        POST2[(h % 12) as usize]
                    }
                },
                out,
                notes,
            );
        }
    }

    // ---- E. Tx version validity: Zakura has no public pure function.
    for h in [a - 1, a] {
        for v in ["v4", "v5", "v6", "v7"] {
            for k in [v.to_string(), format!("{v}-coinbase")] {
                out.push(Rec {
                    q: "tx_version_allowed",
                    key: k,
                    h: Some(h),
                    v: "MISSING:version-vs-upgrade checks are private Verifier::verify_v{4,5,6,7}_transaction_network_upgrade (zakura-consensus/src/transaction.rs:1245,1377,1474,1569) taking a Transaction; no public pure function".to_string(),
                });
            }
        }
    }
    notes.push(format!("{scen}: total {:.1}s", t0.elapsed().as_secs_f64()));
}

/// Builds section D's synthetic chain on `net` from `start` to `end`, whose first 29 blocks
/// have `start_bits` and whose later bits are Zakura's own expected thresholds, and emits
/// the expected bits (with `suffix` on the quantity names) from `a - 150`.
#[allow(clippy::too_many_arguments)]
fn difficulty_chain(
    net: &Network,
    sc: &Scenario,
    suffix: &'static str,
    start: u32,
    end: u32,
    start_bits: CompactDifficulty,
    interval: impl Fn(u32) -> i64,
    out: &mut Vec<Rec>,
    notes: &mut Vec<String>,
) {
    let (expected_q, mtp_q) = if suffix.is_empty() {
        ("expected_bits", "median_time_past")
    } else {
        ("expected_bits_d2", "median_time_past_d2")
    };
    const FIXED_SPAN: u32 = 28; // PoWAveragingWindow (17) + PoWMedianBlockSpan (11)
    let Scenario {
        name: scen,
        a,
        is_testnet,
        ..
    } = *sc;
    notes.push(format!(
        "{scen}: difficulty{suffix} chain heights {start}..={end}, starting bits {} (fixed for heights {start}..={}), t({start}) = 1760000000",
        compact_hex(start_bits),
        start + FIXED_SPAN
    ));
    let mut times: BTreeMap<u32, i64> = BTreeMap::new();
    let mut bits: BTreeMap<u32, CompactDifficulty> = BTreeMap::new();
    times.insert(start, 1_760_000_000);
    for h in start + 1..=end {
        times.insert(h, times[&(h - 1)] + interval(h));
    }
    let dt = |s: i64| -> DateTime<Utc> { Utc.timestamp_opt(s, 0).single().unwrap() };
    for h in start..=end {
        if h <= start + FIXED_SPAN {
            bits.insert(h, start_bits);
            continue;
        }
        // The span is at most `MAX_POW_ADJUSTMENT_BLOCK_SPAN` (113) blocks.
        let span = pow_adjustment_block_span_for_height(net, Height(h)) as u32;
        let ctx: Vec<(CompactDifficulty, DateTime<Utc>)> = (h.saturating_sub(span)..h)
            .rev()
            .filter(|p| *p >= start)
            .map(|p| (bits[&p], dt(times[&p])))
            .collect();
        let adj = AdjustedDifficulty::new_from_header_time(dt(times[&h]), Height(h - 1), net, ctx);
        let emit = h + 150 >= a;
        match adj {
            Ok(adj) => {
                let expected = adj.expected_difficulty_threshold();
                bits.insert(h, expected);
                if emit {
                    out.push(Rec {
                        q: expected_q,
                        key: String::new(),
                        h: Some(h),
                        v: compact_hex(expected),
                    });
                    out.push(Rec {
                        q: mtp_q,
                        key: String::new(),
                        h: Some(h),
                        v: adj.median_time_past().timestamp().to_string(),
                    });
                }
            }
            Err(e) => {
                bits.insert(h, start_bits);
                if emit {
                    out.push(Rec {
                        q: expected_q,
                        key: String::new(),
                        h: Some(h),
                        v: format!("ERR:{e}"),
                    });
                }
            }
        }
        if emit && is_testnet && suffix.is_empty() {
            out.push(Rec {
                q: "is_min_difficulty_block",
                key: String::new(),
                h: Some(h),
                v: NetworkUpgrade::is_testnet_min_difficulty_block(
                    net,
                    Height(h),
                    dt(times[&h]),
                    dt(times[&(h - 1)]),
                )
                .to_string(),
            });
        }
    }
}

/// Runs `f`, turning a panic into `None`.
fn guard_opt(f: impl FnOnce() -> Option<u32>) -> Option<u32> {
    catch_unwind(AssertUnwindSafe(f)).ok().flatten()
}

/// Runs `f`, turning a panic into an `ERR:panic:` error.
fn guard_vec(f: impl FnOnce() -> Vec<u32>) -> Result<Vec<u32>, String> {
    catch_unwind(AssertUnwindSafe(f)).map_err(panic_value)
}

/// The command line: `[--window] [--only SCENARIO] OUT`.
struct Args {
    window: bool,
    only: Option<String>,
    out: String,
}

fn parse_args() -> Result<Args, String> {
    let mut window = false;
    let mut only = None;
    let mut out = None;
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--window" => window = true,
            "--only" => only = Some(it.next().ok_or("--only needs a scenario name")?),
            _ if arg.starts_with('-') => return Err(format!("unknown flag {arg}")),
            _ if out.is_none() => out = Some(arg),
            _ => return Err(format!("unexpected argument {arg}")),
        }
    }
    Ok(Args {
        window,
        only,
        out: out.ok_or("missing the output path")?,
    })
}

fn main() {
    let args = match parse_args() {
        Ok(args) => args,
        Err(e) => {
            eprintln!("nu8x_dump: {e}\nusage: nu8x_dump [--window] [--only SCENARIO] OUT.jsonl");
            std::process::exit(2);
        }
    };
    std::panic::set_hook(Box::new(|_| {}));
    let t0 = Instant::now();
    let mut lines: Vec<String> = Vec::new();
    let mut notes: Vec<String> = Vec::new();

    // (name, NU8 height A, full scan end, testnet, difficulty, network)
    let testnet = |name, a: u32, do_difficulty, net| {
        (
            Scenario {
                name,
                a,
                lo: a - 2_000,
                hi: a + 12_000_000,
                is_testnet: true,
                do_difficulty,
            },
            net,
        )
    };
    let regtest = |name, a: u32, do_difficulty, net| {
        (
            Scenario {
                name,
                a,
                lo: 1,
                hi: 2_000_000,
                is_testnet: false,
                do_difficulty,
            },
            net,
        )
    };
    let scenarios = [
        testnet(
            "testnet-real",
            4_726_000,
            true,
            Ok(Network::new_default_testnet()),
        ),
        testnet("testnet-B1", 4_480_000, false, build_testnet(4_480_000)),
        testnet("testnet-B2", 4_465_026, false, build_testnet(4_465_026)),
        regtest("regtest-R", 300, true, build_regtest_r()),
        regtest("regtest-S", 50, false, build_regtest_s()),
    ];

    for (mut sc, net) in scenarios {
        let scen = sc.name;
        if args.only.as_deref().is_some_and(|o| o != scen) {
            continue;
        }
        if args.window {
            sc.lo = sc.a.saturating_sub(WINDOW).max(1);
            sc.hi = sc.a + WINDOW;
            sc.do_difficulty = false;
        }
        let net = match net {
            Ok(n) => n,
            Err(e) => {
                lines.push(format!(
                    "{{\"scenario\": \"{scen}\", \"quantity\": \"SCENARIO\", \"key\": \"\", \"height\": null, \"value\": \"ERR:{}\"}}",
                    esc(&e)
                ));
                continue;
            }
        };
        let mut recs = Vec::new();
        run_scenario(&sc, &net, &mut recs, &mut notes);
        for r in recs {
            let h =
                r.h.map(|h| h.to_string())
                    .unwrap_or_else(|| "null".to_string());
            lines.push(format!(
                "{{\"scenario\": \"{scen}\", \"quantity\": \"{}\", \"key\": \"{}\", \"height\": {h}, \"value\": \"{}\"}}",
                r.q,
                esc(&r.key),
                esc(&r.v)
            ));
        }
    }

    let mut f = std::fs::File::create(&args.out).expect("the output file can be created");
    for l in &lines {
        writeln!(f, "{l}").expect("the output file is writable");
    }
    let mut runlog =
        std::fs::File::create(format!("{}.runlog", args.out)).expect("the run log can be created");
    for n in &notes {
        writeln!(runlog, "{n}").expect("the run log is writable");
    }
    writeln!(
        runlog,
        "rows: {}, total {:.1}s",
        lines.len(),
        t0.elapsed().as_secs_f64()
    )
    .expect("the run log is writable");
}
