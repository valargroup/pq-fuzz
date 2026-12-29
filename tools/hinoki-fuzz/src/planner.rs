//! Choosing what a wallet sends next.
//!
//! Two concerns meet here. The payment flows should vary: how many coins a
//! shield spends, how much an unshield pays. And the three flows out of the
//! closed pools spend notes that cannot be replaced after NU9, so they are
//! rationed to last the whole run instead of being used up in the first hour.
use crate::{
    flows::{Coin, Flow},
    run::Plan,
    wallet::Inventory,
};
use std::time::Duration;

/// Minimum fees, in zatoshis, from Common's NU9 fee rules.
pub const WITHDRAWAL_FEE: u64 = 56_000;
pub const KEY_SWITCH_FEE: u64 = 120_000;
pub const ORCHARD_KEY_SWITCH_FEE: u64 = 188_000;
/// What a payment must have beyond the amount it pays: the proof fee, the
/// transparent parts' share of it, and something to split into two notes.
pub const PAYMENT_MARGIN: u64 = 100_000;
/// Smallest coin an unshield creates. Smaller coins cost more to shield than they hold.
pub const MIN_PAY: u64 = 10_000;
/// Most coins one shield spends.
pub const MAX_COINS: usize = 3;
/// The horizon closed-pool notes are spread over when the run has no end.
pub const OPEN_ENDED_HORIZON: Duration = Duration::from_secs(24 * 3600);

/// A small deterministic generator, so a run can be repeated from its seed.
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    /// SplitMix64.
    pub fn draw(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A value in `low..=high`. Returns `low` when the range is empty.
    pub fn between(&mut self, low: u64, high: u64) -> u64 {
        if high <= low {
            return low;
        }
        low + self.draw() % (high - low + 1)
    }
}

/// Whether a closed-pool flow may send now so that its remaining transactions
/// are spread evenly over the time left. The first one is always due.
pub fn closed_pool_due(since_last: Option<Duration>, time_left: Duration, sends_left: u64) -> bool {
    if sends_left == 0 {
        return false;
    }
    let Some(since_last) = since_last else {
        return true;
    };
    let gap = time_left.as_secs() / sends_left;
    since_last.as_secs() >= gap
}

/// Transactions a closed pool can still fund: the wallet spends up to two
/// notes at a time.
pub fn sends_left(notes: usize) -> u64 {
    notes.div_ceil(2) as u64
}

/// The flows `inventory` and `coins` can fund right now, before rationing.
pub fn possible(inventory: &Inventory, coins: &[Coin]) -> Vec<Flow> {
    let coin_total: u64 = coins.iter().map(|coin| coin.zatoshis).sum();
    let mut flows = vec![];
    if inventory.sapling.largest_pair > WITHDRAWAL_FEE {
        flows.push(Flow::SaplingToPqTransparent);
    }
    if inventory.orchard.largest_pair > ORCHARD_KEY_SWITCH_FEE + 1 {
        flows.push(Flow::OrchardToPqIronwood);
    }
    if inventory.ironwood_old_key.largest_pair > KEY_SWITCH_FEE + 1 {
        flows.push(Flow::IronwoodToPqIronwood);
    }
    if coin_total > PAYMENT_MARGIN {
        flows.push(Flow::PqTransparentToPqIronwood);
    }
    if inventory.ironwood_pq.largest_pair >= PAYMENT_MARGIN + MIN_PAY {
        flows.push(Flow::PqIronwoodToPqTransparent);
    }
    flows
}

/// Pick one transaction to build, or `None` when nothing can be sent now.
/// `allowed` says whether a flow may be chosen now: the caller applies the
/// closed pools' ration and any back-off.
pub fn choose(
    inventory: &Inventory,
    coins: &[Coin],
    allowed: impl Fn(Flow) -> bool,
    max_pay: u64,
    rng: &mut Rng,
) -> Option<Plan> {
    let candidates: Vec<Flow> = possible(inventory, coins)
        .into_iter()
        .filter(|flow| allowed(*flow))
        .collect();
    if candidates.is_empty() {
        return None;
    }
    let flow = candidates[rng.between(0, candidates.len() as u64 - 1) as usize];
    let (spend, pay) = match flow {
        Flow::PqTransparentToPqIronwood => (shield_coins(coins, rng), 0),
        Flow::PqIronwoodToPqTransparent => {
            let most = max_pay.min(inventory.ironwood_pq.largest_pair - PAYMENT_MARGIN);
            (vec![], rng.between(MIN_PAY, most))
        }
        _ => (vec![], 0),
    };
    Some(Plan { flow, spend, pay })
}

/// One to [`MAX_COINS`] coins, largest first, extended until they cover the margin.
fn shield_coins(coins: &[Coin], rng: &mut Rng) -> Vec<Coin> {
    let mut sorted = coins.to_vec();
    sorted.sort_by_key(|coin| std::cmp::Reverse(coin.zatoshis));
    let wanted = rng.between(1, MAX_COINS.min(sorted.len()) as u64) as usize;
    let mut spend = vec![];
    let mut total = 0;
    for coin in sorted {
        if spend.len() >= wanted && total > PAYMENT_MARGIN {
            break;
        }
        total += coin.zatoshis;
        spend.push(coin);
    }
    spend
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::Notes;

    fn notes(count: usize, pair: u64) -> Notes {
        Notes {
            count,
            zatoshis: pair,
            largest_pair: pair,
        }
    }

    fn coin(zatoshis: u64) -> Coin {
        Coin {
            txid: format!("{zatoshis:064x}"),
            index: 0,
            zatoshis,
            key_index: 1,
        }
    }

    #[test]
    fn the_generator_repeats_from_its_seed_and_stays_in_range() {
        let (mut a, mut b) = (Rng::new(7), Rng::new(7));
        assert_eq!(a.draw(), b.draw());
        assert_ne!(Rng::new(7).draw(), Rng::new(8).draw());
        for _ in 0..1000 {
            assert!((10..=12).contains(&a.between(10, 12)));
        }
        assert_eq!(a.between(5, 5), 5);
        assert_eq!(a.between(9, 3), 9);
    }

    #[test]
    fn closed_pool_sends_are_spread_over_the_time_left() {
        let hour = Duration::from_secs(3600);
        assert!(closed_pool_due(None, hour, 4));
        assert!(!closed_pool_due(None, hour, 0));
        // Four sends left in an hour: one every 15 minutes.
        assert!(!closed_pool_due(Some(Duration::from_secs(899)), hour, 4));
        assert!(closed_pool_due(Some(Duration::from_secs(900)), hour, 4));
        // With no time left, whatever remains may go at once.
        assert!(closed_pool_due(Some(Duration::ZERO), Duration::ZERO, 4));
        assert_eq!(
            (sends_left(0), sends_left(1), sends_left(2), sends_left(5)),
            (0, 1, 1, 3)
        );
    }

    #[test]
    fn a_flow_is_possible_only_when_its_notes_or_coins_cover_the_fee() {
        let empty = Inventory::default();
        assert!(possible(&empty, &[]).is_empty());
        let funded = Inventory {
            height: 1,
            sapling: notes(2, WITHDRAWAL_FEE + 1),
            orchard: notes(2, ORCHARD_KEY_SWITCH_FEE + 1),
            ironwood_old_key: notes(1, KEY_SWITCH_FEE + 2),
            ironwood_pq: notes(2, PAYMENT_MARGIN + MIN_PAY),
        };
        assert_eq!(
            possible(&funded, &[coin(PAYMENT_MARGIN), coin(1)]),
            [
                Flow::SaplingToPqTransparent,
                Flow::IronwoodToPqIronwood,
                Flow::PqTransparentToPqIronwood,
                Flow::PqIronwoodToPqTransparent
            ],
            "the Orchard notes fall one zatoshi short of two outputs"
        );
        assert!(possible(&empty, &[coin(PAYMENT_MARGIN)]).is_empty());
    }

    #[test]
    fn rationed_flows_are_skipped_and_payments_get_valid_amounts_and_coins() {
        let inventory = Inventory {
            height: 1,
            sapling: notes(2, 1_000_000),
            ironwood_pq: notes(2, 500_000),
            ..Default::default()
        };
        let coins = [coin(40_000), coin(70_000), coin(30_000), coin(5_000)];
        let mut rng = Rng::new(1);
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..200 {
            let plan = choose(
                &inventory,
                &coins,
                |flow| !flow.spends_closed_pool(),
                250_000,
                &mut rng,
            )
            .unwrap();
            seen.insert(plan.flow);
            match plan.flow {
                Flow::PqTransparentToPqIronwood => {
                    let total: u64 = plan.spend.iter().map(|c| c.zatoshis).sum();
                    assert!(total > PAYMENT_MARGIN && plan.spend.len() <= 3);
                    assert_eq!(plan.spend[0].zatoshis, 70_000);
                }
                Flow::PqIronwoodToPqTransparent => {
                    assert!((MIN_PAY..=250_000).contains(&plan.pay));
                    assert!(plan.spend.is_empty());
                }
                other => panic!("{} is rationed out", other.name()),
            }
        }
        assert_eq!(seen.len(), 2);
        assert!((0..50).any(|_| {
            choose(&inventory, &coins, |_| true, 250_000, &mut rng)
                .unwrap()
                .flow
                == Flow::SaplingToPqTransparent
        }));
        assert!(choose(&Inventory::default(), &[], |_| true, 1, &mut rng).is_none());
    }

    #[test]
    fn an_unshield_never_pays_more_than_the_notes_can_cover() {
        let inventory = Inventory {
            height: 1,
            ironwood_pq: notes(2, PAYMENT_MARGIN + MIN_PAY + 5),
            ..Default::default()
        };
        let mut rng = Rng::new(3);
        for _ in 0..100 {
            let plan = choose(&inventory, &[], |_| true, u64::MAX, &mut rng).unwrap();
            assert!((MIN_PAY..=MIN_PAY + 5).contains(&plan.pay));
        }
    }
}
