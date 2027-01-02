//! Coinbase transactions for block sets.
//!
//! The subsidy is Zakura's `block_subsidy` at the set's height on a chain whose NSM balance
//! is zero, and Regtest has no funding streams, so there are no lockbox deposits. A pair's
//! chain may differ: `fz-peer`'s crafter rebuilds the coinbase for its chain, keeping
//! `coinbaseData` and the outputs' scripts. Zakura's transaction verifier checks the
//! coinbase's own rules; its block verifier checks the subsidy.

use std::convert::Infallible;

use zakura_chain::{
    amount::Amount,
    parameters::subsidy::{block_subsidy, miner_fee_share},
    serialization::ZcashDeserializeInto,
    transaction::{LockTime, Transaction},
    transparent::{Input, Output},
};
use zcash_primitives::transaction::builder::{BuildConfig, Builder, V7CoinbaseConfig};
use zcash_protocol::value::Zatoshis;
use zcash_transparent::address::TransparentAddress;

use super::{
    script::{hash160, op_true_p2sh, OP_TRUE_REDEEM},
    shielded::NoSaplingProofs,
    Ctx, Error, Result,
};

/// The block subsidy at the context's height.
fn subsidy(ctx: &Ctx) -> Result<i64> {
    block_subsidy(ctx.height(), &ctx.network, Some(Amount::zero()))
        .map(i64::from)
        .map_err(|e| Error::new(format!("computing the block subsidy: {e}")))
}

/// A v7 coinbase transaction that collects `fees` and carries `coinbase_data`, paying the
/// `OP_TRUE` P2SH script. Common's builder derives its deltas, as Zakura's miner does.
pub fn v7(ctx: &Ctx, fees: i64, coinbase_data: Vec<u8>) -> Result<Transaction> {
    let subsidy = subsidy(ctx)?;
    let fees_zats = Zatoshis::from_u64(fees as u64).map_err(|_| Error::new("bad fees"))?;
    let mut config = V7CoinbaseConfig::new(
        Zatoshis::from_u64(subsidy as u64).map_err(|_| Error::new("bad subsidy"))?,
        Vec::new(),
        fees_zats,
    );
    config.coinbase_data = coinbase_data;
    // ZIP 235 removes 60% of the fees, rounded down.
    let paid = subsidy + fees - fees * 6 / 10;
    let mut builder = Builder::new(
        ctx.network.clone(),
        ctx.height().0.into(),
        BuildConfig::V7Coinbase(config),
    );
    builder
        .add_transparent_output(
            &TransparentAddress::ScriptHash(hash160(&OP_TRUE_REDEEM)),
            Zatoshis::from_u64(paid as u64).map_err(|_| Error::new("bad payout"))?,
        )
        .map_err(|e| Error::new(format!("adding the payout: {e:?}")))?;
    let built = builder
        .build_coinbase(rand_10::rng(), &NoSaplingProofs, &NoSaplingProofs)
        .map_err(
            |e: zcash_primitives::transaction::builder::Error<Infallible>| {
                Error::new(format!("building the coinbase: {e:?}"))
            },
        )?;
    let mut bytes = Vec::new();
    built
        .transaction()
        .write(&mut bytes)
        .map_err(|e| Error::new(format!("writing: {e}")))?;
    bytes
        .zcash_deserialize_into()
        .map_err(|e| Error::new(format!("Zakura cannot decode the coinbase: {e}")))
}

/// A v5 coinbase transaction whose coinbase script carries `data` after the height. It pays
/// the subsidy and the miner's share of `fees`; a v5 transaction cannot carry the ZIP 235
/// contribution, so that share leaves it uncollected.
pub fn v5(ctx: &Ctx, fees: i64, data: Vec<u8>) -> Result<Transaction> {
    let fees = Amount::try_from(fees).map_err(|e| Error::new(format!("bad fees: {e}")))?;
    let share = i64::from(miner_fee_share(ctx.height(), &ctx.network, fees));
    Ok(Transaction::V5 {
        network_upgrade: zakura_chain::parameters::NetworkUpgrade::Nu8,
        lock_time: LockTime::unlocked(),
        expiry_height: ctx.height(),
        inputs: vec![Input::Coinbase {
            height: ctx.height(),
            data,
            sequence: u32::MAX,
        }],
        outputs: vec![Output::new(
            Amount::try_from(subsidy(ctx)? + share).map_err(|e| Error::new(e.to_string()))?,
            op_true_p2sh(),
        )],
        sapling_shielded_data: None,
        orchard_shielded_data: None,
    })
}
