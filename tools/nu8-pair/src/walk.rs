//! `nu8-pair walk`: seeded operations on one pair, with every oracle after each step
//! (`fuzz-plan.md` A.5). A divergence writes an `nu8x-repro-v1` record and the step log,
//! and the walk exits non-zero.
//!
//! The seed fixes the configuration axis and every choice. Operations that the pair's
//! state or the build's packages do not allow are not drawn, so a seed replays the same
//! walk on the same build.

use anyhow::Result;

use crate::{
    config::{Axis, Profile},
    crafting::Plan,
    ctx::{Blocked, Ctx, COINBASE_MATURITY},
    packages::{Package, Packages},
    scripts,
};

/// SplitMix64: small, seedable, and stable across Rust versions.
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A value in `0..n`.
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        #[allow(clippy::cast_possible_truncation)]
        &items[self.below(items.len() as u64) as usize]
    }
}

/// One walk operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// Mine 1 to 5 blocks.
    Mine,
    /// Submit a v5 spend of an `OP_TRUE` coinbase coin to both nodes, unmined.
    Legacy,
    /// Fund a PQ address with pqnet-smoke and mine it.
    Fund,
    /// Run one pqnet-smoke case.
    Smoke,
    /// Run one funded `nu8x-gen` builder.
    Gen,
    /// Reorg 1 to 3 blocks deep with `invalidateblock`.
    Reorg,
    /// Restart zcashd-compat.
    Restart,
    /// Send with zcashd-compat's wallet; zakurad must take and mine it.
    Wallet,
    /// Mine to H + 1.
    CrossH,
    /// Send a crafted block to zakurad and, through the replay peer, to the mode B node.
    Craft,
    /// Send the mode B node a mutated message through the replay peer.
    PeerMutation,
    /// Send a crafted block with a header time near the 2-hour future limit.
    Skew,
}

/// Coinbase edits a walk's crafted block draws from, with zakurad's expected verdict.
const CRAFTED_COINBASES: &[(&str, &str)] = &[
    ("{}", "accept"),
    (r#"{"miner_delta": 1}"#, "reject"),
    (r#"{"duplicate": true}"#, "reject"),
    (r#"{"position": 1}"#, "reject"),
    (r#"{"expiry_delta": 1}"#, "reject"),
];

/// pqnet-smoke cases the walk draws from: accept and reject cases that need no lock
/// height.
const SMOKE_CASES: &[&str] = &[
    "single-valid",
    "single-corrupted-sig",
    "single-wrong-digest",
    "double-spend",
    "low-fee",
    "fee-mismatch",
    "pq-output-dust",
    "pq-output-min",
    "legacy-input-spends-pq",
    "mixed-legacy-and-pq",
    "multi-2of3-valid",
    "multi-2of3-one-sig",
    "op-true-spend",
    "witness-retry",
    "pq-reused-signature",
    "input-op-reserved",
    "budget-floor-under",
    "pushes-1001",
    "stack-depth-1000",
    "dup-521",
    "same-coin-legacy-and-pq",
];

/// `nu8x-gen` builders that the pair can fund, with their coin counts.
const GEN_BUILDERS: &[(&str, usize)] = &[
    ("legacy-kinds", 6),
    ("v5-at-nu8", 4),
    ("v6-at-nu8", 4),
    ("pq-package", 2),
    ("nsm-remove", 4),
];

/// The most coins a walk's pqnet-smoke case takes: the funding coin and up to two legacy
/// `OP_TRUE` inputs.
const SMOKE_COINS: usize = 3;
/// The most coins a walk's `nu8x-gen` builder takes.
const GEN_COINS: usize = 6;

/// What the pair allows now.
#[derive(Clone, Copy, Debug)]
pub struct State {
    pub tip: u32,
    /// Mature `OP_TRUE` coinbase coins that no step took ([`Ctx::coinbase_left`]).
    pub coins: usize,
    pub nu8_height: Option<u32>,
    /// zcashd-compat relays v7 (`mempool-1`).
    pub relays_v7: bool,
    /// zcashd-compat's wallet runs at H (`im-wallet-1`); below H the base wallet is enough.
    pub wallet_at_nu8: bool,
    /// `nu8x-craft` is available, so mode B runs (`fz-peer`).
    pub crafts: bool,
}

impl State {
    /// The operations allowed in this state.
    pub fn allowed(&self) -> Vec<Op> {
        let next_is_nu8 = self.nu8_height.is_some_and(|h| self.tip + 1 >= h);
        let mut ops = vec![Op::Mine, Op::Restart];
        if self.tip > 4 {
            ops.push(Op::Reorg);
        }
        if self.coins >= 1 {
            ops.push(Op::Legacy);
            if !next_is_nu8 || self.wallet_at_nu8 {
                ops.push(Op::Wallet);
            }
        }
        if next_is_nu8 && self.relays_v7 {
            for (op, coins) in [
                (Op::Fund, 1),
                (Op::Smoke, SMOKE_COINS),
                (Op::Gen, GEN_COINS),
            ] {
                if self.coins >= coins {
                    ops.push(op);
                }
            }
        }
        if self.nu8_height.is_some_and(|h| self.tip < h + 1) {
            ops.push(Op::CrossH);
        }
        if self.crafts {
            ops.extend([Op::Craft, Op::Skew]);
            if self.coins >= 1 {
                ops.push(Op::PeerMutation);
            }
        }
        ops
    }
}

/// The axis a walk runs on: drawn from the seed among the axes the build can run.
pub fn axis(rng: &mut Rng, packages: &Packages, forced: Option<Axis>) -> Axis {
    if let Some(axis) = forced {
        return axis;
    }
    if !packages.has(Package::Pools1) {
        return Axis::WithoutNu8;
    }
    *rng.pick(&Axis::WALK)
}

/// Runs `steps` operations. Returns the operations run; a divergence or another failure
/// is the error.
pub fn walk(ctx: &mut Ctx, rng: &mut Rng, steps: u32) -> Result<Vec<Op>> {
    ctx.step(format!(
        "walk: seed {}, {steps} steps, axis {}",
        ctx.seed,
        ctx.profile().axis.name()
    ));
    // Mature the first coinbase so every operation can be drawn.
    ctx.mine_to(COINBASE_MATURITY + 1)?;
    let mut ran = Vec::new();
    for step in 0..steps {
        let state = State {
            tip: ctx.tip()?,
            coins: ctx.coinbase_left()?,
            nu8_height: ctx.profile().has_nu8().then(|| ctx.h()),
            relays_v7: ctx.has(Package::Mempool1),
            wallet_at_nu8: ctx.has(Package::Wallet1),
            crafts: ctx.pair.bins.nu8x_craft.is_some(),
        };
        let op = *rng.pick(&state.allowed());
        ctx.step(format!("walk step {step}: {op:?} at tip {}", state.tip));
        match run_op(ctx, rng, op) {
            Err(error) if error.is::<Blocked>() => {
                ctx.step(format!("walk step {step}: blocked: {error}"))
            }
            other => other?,
        }
        ran.push(op);
    }
    ctx.check_all("walk end")?;
    Ok(ran)
}

fn run_op(ctx: &mut Ctx, rng: &mut Rng, op: Op) -> Result<()> {
    match op {
        Op::Mine => {
            #[allow(clippy::cast_possible_truncation)]
            let blocks = 1 + rng.below(5) as u32;
            ctx.mine(blocks)?;
        }
        Op::Legacy => {
            let coin = ctx.take_coinbase(1)?.remove(0);
            let tx = ctx.legacy_spend(&coin)?;
            ctx.submit_all(&[tx])?;
        }
        Op::Fund => {
            let seed = ctx.next_seed();
            let funding =
                crate::tools::smoke_address(&ctx.pair.bins.pqnet_smoke, "single-valid", seed)?;
            let address = funding.address.unwrap_or_default();
            ctx.fund(&address, funding.coins, funding.value)?;
        }
        Op::Smoke => {
            ctx.smoke(rng.pick(SMOKE_CASES), None)?;
        }
        Op::Gen => {
            let (builder, coins) = *rng.pick(GEN_BUILDERS);
            ctx.gen(builder, coins)?;
        }
        Op::Reorg => {
            #[allow(clippy::cast_possible_truncation)]
            let depth = 1 + rng.below(3) as u32;
            ctx.reorg(depth)?;
        }
        Op::Restart => ctx.restart()?,
        Op::Wallet => scripts::wallet_send(ctx)?,
        Op::CrossH => {
            let target = ctx.h() + 1;
            ctx.mine_to(target)?;
        }
        Op::Craft => {
            let (spec, want) = *rng.pick(CRAFTED_COINBASES);
            let mut plan = Plan::coinbase(serde_json::from_str(spec)?);
            if (rng.below(2) == 0 || spec.contains("position")) && ctx.coinbase_left()? > 0 {
                let coin = ctx.take_coinbase(1)?.remove(0);
                plan.txs = vec![ctx.legacy_spend(&coin)?];
            }
            let crafted = ctx.craft_block(&format!("walk {spec}"), &plan)?;
            let got = if crafted.zakura.accepted() {
                "accept"
            } else {
                "reject"
            };
            if got != want {
                ctx.step(format!(
                    "note: crafted coinbase {spec}: expected {want}, zakurad {got}"
                ));
            }
        }
        Op::PeerMutation => peer_mutation(ctx, rng)?,
        Op::Skew => {
            // A header time just inside or just past the future limit (the lower of
            // now + 2 hours and median-time-past + 90 minutes).
            let (inside, over, bound) = ctx.future_times()?;
            let (label, time) = if rng.below(2) == 0 {
                ("inside", inside)
            } else {
                ("past", over)
            };
            ctx.craft_block(
                &format!("walk time {label} the {bound} limit"),
                &Plan::default().at_time(time),
            )?;
        }
    }
    Ok(())
}

/// One mutated message through the replay peer; the mode B link must hold (`L`, D-11).
fn peer_mutation(ctx: &mut Ctx, rng: &mut Rng) -> Result<()> {
    let kind = rng.below(4);
    match kind {
        // A `tx` with 1 or 32 trailing bytes (case-19 (c), case-142).
        0 => {
            let coin = ctx.take_coinbase(1)?.remove(0);
            let tx = ctx.legacy_spend(&coin)?;
            let trailing = if rng.below(2) == 0 { 1 } else { 32 };
            ctx.peer_tx(&tx.label, &hex::decode(&tx.raw)?, &vec![0; trailing])?;
            ctx.submit_all(&[tx])?;
        }
        // An unknown command with a random payload.
        1 => {
            let payload: Vec<u8> = (0..rng.below(64)).map(|_| rng.next() as u8).collect();
            ctx.mode_b()?.peer.send("nu8junk", &payload)?;
        }
        // zakurad's tip block again, unsolicited.
        2 => {
            let hash = ctx
                .pair
                .zakura
                .call("getbestblockhash", serde_json::json!([]))?;
            let raw = ctx
                .pair
                .zakura
                .call("getblock", serde_json::json!([hash, 0]))?;
            let block = hex::decode(raw.as_str().unwrap_or_default())?;
            ctx.mode_b()?.peer.send("block", &block)?;
        }
        // A `ping` whose checksum is wrong.
        _ => {
            let magic = crate::peer::wire::REGTEST_MAGIC;
            let mut frame = crate::peer::wire::frame(magic, "ping", &rng.next().to_le_bytes());
            frame[20] ^= 0xff;
            ctx.mode_b()?.peer.send_framed(&frame)?;
        }
    }
    ctx.step(format!("walk: peer mutation {kind}"));
    std::thread::sleep(std::time::Duration::from_secs(1));
    ctx.check_mode_b_link("peer mutation")
}

/// The profile a walk starts with.
pub fn profile(axis: Axis, nu8_height: u32) -> Profile {
    Profile::standard(nu8_height).with_axis(axis)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rng_is_stable() {
        let mut rng = Rng::new(7);
        let first: Vec<u64> = (0..3).map(|_| rng.next()).collect();
        let mut again = Rng::new(7);
        assert_eq!(first, (0..3).map(|_| again.next()).collect::<Vec<_>>());
        // SplitMix64 reference value for seed 0.
        assert_eq!(Rng::new(0).next(), 0xe220_a839_7b1d_cdaf);
    }

    #[test]
    fn pre_nu8_walk_draws_no_v7_operations() {
        let state = State {
            tip: 120,
            coins: 10,
            nu8_height: None,
            relays_v7: false,
            wallet_at_nu8: false,
            crafts: false,
        };
        let ops = state.allowed();
        assert!(ops.contains(&Op::Legacy) && ops.contains(&Op::Wallet) && ops.contains(&Op::Reorg));
        assert!(!ops
            .iter()
            .any(|op| matches!(op, Op::Fund | Op::Smoke | Op::Gen | Op::CrossH)));
    }

    #[test]
    fn v7_operations_need_the_next_block_at_h_and_mempool_1() {
        let below = State {
            tip: 140,
            coins: 10,
            nu8_height: Some(150),
            relays_v7: true,
            wallet_at_nu8: true,
            crafts: false,
        };
        assert!(!below.allowed().contains(&Op::Smoke));
        assert!(below.allowed().contains(&Op::CrossH));
        let at = State { tip: 149, ..below };
        assert!(at.allowed().contains(&Op::Smoke));
        let no_relay = State {
            relays_v7: false,
            ..at
        };
        assert!(!no_relay.allowed().contains(&Op::Smoke));
        let past = State { tip: 151, ..below };
        assert!(!past.allowed().contains(&Op::CrossH));
    }

    #[test]
    fn wallet_sends_at_h_need_im_wallet_1() {
        let state = State {
            tip: 160,
            coins: 10,
            nu8_height: Some(150),
            relays_v7: true,
            wallet_at_nu8: false,
            crafts: false,
        };
        assert!(!state.allowed().contains(&Op::Wallet));
    }

    #[test]
    fn mode_b_operations_need_the_crafter() {
        let state = State {
            tip: 120,
            coins: 1,
            nu8_height: None,
            relays_v7: false,
            wallet_at_nu8: false,
            crafts: false,
        };
        let mode_b = |ops: Vec<Op>| {
            ops.into_iter()
                .filter(|op| matches!(op, Op::Craft | Op::PeerMutation | Op::Skew))
                .count()
        };
        assert_eq!(mode_b(state.allowed()), 0);
        assert_eq!(
            mode_b(
                State {
                    crafts: true,
                    ..state
                }
                .allowed()
            ),
            3
        );
        assert_eq!(
            mode_b(
                State {
                    crafts: true,
                    coins: 0,
                    ..state
                }
                .allowed()
            ),
            2
        );
        for (spec, _) in CRAFTED_COINBASES {
            serde_json::from_str::<serde_json::Value>(spec).expect("coinbase spec is JSON");
        }
    }

    #[test]
    fn operations_need_the_coins_they_take() {
        let state = State {
            tip: 149,
            coins: 2,
            nu8_height: Some(150),
            relays_v7: true,
            wallet_at_nu8: true,
            crafts: false,
        };
        let ops = state.allowed();
        assert!(ops.contains(&Op::Legacy) && ops.contains(&Op::Fund));
        assert!(!ops.contains(&Op::Smoke) && !ops.contains(&Op::Gen));
        assert!(GEN_BUILDERS.iter().all(|(_, coins)| *coins <= GEN_COINS));
    }

    #[test]
    fn immature_tip_draws_no_coin_operations() {
        let state = State {
            tip: 50,
            coins: 0,
            nu8_height: Some(150),
            relays_v7: true,
            wallet_at_nu8: true,
            crafts: false,
        };
        let ops = state.allowed();
        assert!(!ops
            .iter()
            .any(|op| matches!(op, Op::Legacy | Op::Wallet | Op::Smoke)));
    }

    #[test]
    fn a_build_without_pools_1_walks_without_nu8() {
        let none: Packages = "none".parse().expect("none");
        assert_eq!(axis(&mut Rng::new(1), &none, None), Axis::WithoutNu8);
        let all = Packages::all();
        let drawn: std::collections::BTreeSet<&str> = (0..32)
            .map(|seed| axis(&mut Rng::new(seed), &all, None).name())
            .collect();
        assert_eq!(drawn.len(), Axis::WALK.len());
    }
}
