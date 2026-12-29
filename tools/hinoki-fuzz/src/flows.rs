//! The five kinds of transaction, built the way a wallet builds them.
//!
//! Three move value out of a pool that closed at NU9 and can each be done only
//! while pre-NU9 notes remain:
//!
//! * a Sapling withdrawal pays one post-quantum transparent coin;
//! * an Orchard key switch and an Ironwood key switch pay notes at a
//!   post-quantum Ironwood address.
//!
//! Two are payments that can repeat for as long as fees last: shielding spends
//! post-quantum transparent coins into Ironwood notes, and unshielding spends
//! Ironwood notes into a post-quantum transparent coin plus shielded change.
//!
//! The wallet library chooses the notes, proves and signs. This module supplies
//! the receivers, the coins, the recovery trees and the coin signatures, and
//! reports what the finished transaction is expected to do.
use crate::{
    chain::Devnet,
    net::{self, Client, Seen},
    wallet::Wallet,
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use secrecy::{ExposeSecret, SecretVec};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, time::Instant};
use tonic::transport::Channel;
use transparent::pq::{ParameterSet, output::SIGNING_CONTEXT, single_key};
use zakura_pir_client::recovery_witness::ztreamer::{Error as RecoveryError, RootTrust, Ztreamer};
use zakura_pq_keys::{PqKeyIndex, PqKeyPolicy, PqSignRequest, PqSigner, SeedPqSigner};
use zakura_recovery_tree::Pool;
use zcash_client_backend::{
    data_api::{Account, WalletRead, wallet::ConfirmationsPolicy},
    pq_shielded::{
        self, Funding, IronwoodPayment, IronwoodReceiver, Proposal, Request, SpendingKeys,
    },
    pq_transparent::{PqExportedReceiver, export_pq_receivers},
};
use zcash_client_sqlite::AccountUuid;
use zcash_primitives::transaction::{
    Transaction,
    pq::{pczt as section, single_key_script_sig, single_key_script_sig_len},
    v7::{Envelope, pq_shielded::Operation},
};
use zcash_protocol::{TxId, consensus::Parameters};

/// How settled a note has to be before the wallet spends it: mined, at any depth.
pub const CONFIRMED: ConfirmationsPolicy = ConfirmationsPolicy::MIN;

/// The recovery service's name for the devnet's network.
pub(crate) const NETWORK: &str = "Testnet";
/// Format and signature scheme of a single-key Bonsai coin.
const FORMAT: u8 = 0;
const SCHEME: u8 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Flow {
    SaplingToPqTransparent,
    OrchardToPqIronwood,
    IronwoodToPqIronwood,
    PqTransparentToPqIronwood,
    PqIronwoodToPqTransparent,
}

impl Flow {
    pub const ALL: [Self; 5] = [
        Self::SaplingToPqTransparent,
        Self::OrchardToPqIronwood,
        Self::IronwoodToPqIronwood,
        Self::PqTransparentToPqIronwood,
        Self::PqIronwoodToPqTransparent,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::SaplingToPqTransparent => "sapling_to_pq_transparent",
            Self::OrchardToPqIronwood => "orchard_to_pq_ironwood",
            Self::IronwoodToPqIronwood => "ironwood_to_pq_ironwood",
            Self::PqTransparentToPqIronwood => "pq_transparent_to_pq_ironwood",
            Self::PqIronwoodToPqTransparent => "pq_ironwood_to_pq_transparent",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|flow| flow.name() == name)
    }

    /// Whether the flow spends notes that cannot be replaced after NU9.
    pub fn spends_closed_pool(self) -> bool {
        matches!(
            self,
            Self::SaplingToPqTransparent | Self::OrchardToPqIronwood | Self::IronwoodToPqIronwood
        )
    }
}

/// A post-quantum transparent coin one of our wallets can spend.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coin {
    /// Transaction that created it, in display order.
    pub txid: String,
    pub index: u32,
    pub zatoshis: u64,
    /// Which of the wallet's one-coin keys owns it.
    pub key_index: u32,
}

/// A signed transaction and what it must do once mined.
#[derive(Clone, Debug)]
pub struct Built {
    pub flow: Flow,
    pub txid: TxId,
    pub bytes: Vec<u8>,
    pub fee: u64,
    /// Notes the wallet selected.
    pub notes_spent: usize,
    pub note_value: u64,
    /// Coins this transaction spends.
    pub coins_spent: Vec<Coin>,
    /// Coins it creates for the wallet.
    pub coins_made: Vec<Coin>,
    /// Values of the notes the receiver's payment account must find, sorted.
    pub notes_made: Vec<u64>,
    /// Scan, proposal, tree refresh, proving and signing.
    pub build_ms: u64,
}

/// Decode a full NU9 transaction. Trailing bytes are an error.
pub fn decode(bytes: &[u8]) -> Result<Transaction> {
    let mut wire = bytes;
    let envelope = Envelope::read(&mut wire).context("Not a version 7 transaction")?;
    ensure!(wire.is_empty(), "Trailing transaction bytes");
    Transaction::from_v7_envelope_with_pq_shielded(envelope)
        .map_err(|_| anyhow!("Not a valid NU9 transaction"))
}

/// Which of the five kinds a decoded transaction is, if any.
pub fn classify(tx: &Transaction) -> Option<Flow> {
    Some(match tx.pq_shielded()? {
        Operation::SaplingWithdrawal { .. } => Flow::SaplingToPqTransparent,
        Operation::KeySwitch {
            orchard: Some(_), ..
        } => Flow::OrchardToPqIronwood,
        Operation::KeySwitch { orchard: None, .. } => Flow::IronwoodToPqIronwood,
        Operation::Payment { pq: Some(pq), .. } if !pq.inputs().is_empty() => {
            Flow::PqTransparentToPqIronwood
        }
        Operation::Payment { pq: Some(pq), .. } if !pq.outputs().is_empty() => {
            Flow::PqIronwoodToPqTransparent
        }
        Operation::Payment { .. } => return None,
    })
}

fn txid_hex(txid: &TxId) -> String {
    txid.to_string()
}

/// What a transaction spends: every shielded nullifier it reveals and every
/// post-quantum transparent coin it takes. Two transactions that share an
/// entry cannot both be mined.
pub fn spends(tx: &Transaction) -> BTreeSet<Vec<u8>> {
    let mut spent = BTreeSet::new();
    match tx.pq_shielded() {
        Some(Operation::SaplingWithdrawal { withdrawal, .. }) => {
            spent.extend(withdrawal.statement().nullifiers.map(|nf| nf.to_vec()));
        }
        Some(Operation::KeySwitch { ironwood, orchard }) => {
            spent.extend(ironwood.nullifiers().map(|nf| nf.to_bytes().to_vec()));
            spent.extend(
                orchard
                    .iter()
                    .flat_map(|orchard| orchard.spends())
                    .flat_map(|spend| spend.nullifiers)
                    .map(|nf| nf.to_bytes().to_vec()),
            );
        }
        Some(Operation::Payment { ironwood, pq, .. }) => {
            spent.extend(ironwood.nullifiers().map(|nf| nf.to_bytes().to_vec()));
            for input in pq.iter().flat_map(|pq| pq.inputs()) {
                let coin = input.prevout();
                spent.insert([coin.hash().as_slice(), &coin.n().to_le_bytes()].concat());
            }
        }
        None => {}
    }
    spent
}

pub fn txid_bytes(display: &str) -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(display, &mut bytes).context("Invalid transaction ID")?;
    bytes.reverse();
    Ok(bytes)
}

fn signer<'a>(seed: &'a SecretVec<u8>, params: &Devnet) -> Result<SeedPqSigner<'a>> {
    SeedPqSigner::new(seed, params, params.nu9().into())
        .map_err(|_| anyhow!("Cannot derive the coin signer"))
}

/// The wallet's `index`th one-coin key. Each key receives one coin and signs
/// once, so indices are never reused.
pub fn coin_key(wallet: &Wallet, index: u32) -> Result<PqExportedReceiver> {
    let first = PqKeyIndex::new(index).context("Coin key index out of range")?;
    let next = PqKeyIndex::new(index + 1).context("Coin key index out of range")?;
    export_pq_receivers(
        &mut signer(wallet.seed(), &wallet.params)?,
        &wallet.params,
        zip32::AccountId::ZERO,
        PqKeyPolicy::first_slice(),
        first..next,
        wallet.params.nu9().into(),
    )
    .map_err(|_| anyhow!("Cannot derive coin key {index}"))?
    .pop()
    .context("Missing coin key")
}

/// The post-quantum Ironwood address `index` of the account `keys` spend from.
pub fn receiver(keys: &SpendingKeys, index: u32) -> Result<IronwoodReceiver> {
    IronwoodReceiver::from_keys(keys, index).context("No post-quantum Ironwood address")
}

/// Where a wallet can be funded. Addresses are public; nothing here is secret.
#[derive(Clone, Debug, Serialize)]
pub struct Addresses {
    /// The pre-NU9 account's address with every receiver it has.
    pub legacy_unified: String,
    /// The same account, Sapling only: pay here before NU9 to make Sapling notes.
    pub legacy_sapling: Option<String>,
    /// The same account, Orchard receiver only: pay here before NU9 to make
    /// Orchard notes, or Ironwood notes, which use the same receiver.
    pub legacy_orchard: Option<String>,
    /// The post-quantum Ironwood address, for payments after NU9.
    pub pq_ironwood: String,
}

pub fn addresses(wallet: &Wallet) -> Result<Addresses> {
    use zcash_client_backend::{
        address::{Address, UnifiedAddress},
        keys::UnifiedAddressRequest,
    };
    // Derived from the account's viewing key, so it is the same every time.
    let (legacy, _) = wallet
        .db
        .get_account(wallet.account)?
        .context("The pre-NU9 account is missing")?
        .ufvk()
        .context("The pre-NU9 account has no viewing key")?
        .default_address(UnifiedAddressRequest::AllAvailableKeys)
        .map_err(|error| anyhow!("The pre-NU9 account has no address: {error:?}"))?;
    let orchard_only = |receiver: orchard::Address| {
        UnifiedAddress::from_receivers(Some(receiver), None, None, None, None)
            .map(|address| Address::Unified(Box::new(address)).encode(&wallet.params))
            .context("Cannot encode an Orchard-only address")
    };
    Ok(Addresses {
        legacy_sapling: legacy
            .sapling()
            .map(|receiver| Address::Sapling(Box::new(*receiver)).encode(&wallet.params)),
        legacy_orchard: legacy.orchard().copied().map(orchard_only).transpose()?,
        pq_ironwood: orchard_only(receiver(&wallet.keys()?, 0)?.address())?,
        legacy_unified: Address::Unified(Box::new(legacy)).encode(&wallet.params),
    })
}

/// How often, and how far apart, a refresh is tried again while the wallet
/// server's recovery data has not reached the block the wallet just scanned.
/// That happens when blocks arrive in a burst.
pub(crate) const BEHIND_RETRIES: u32 = 8;
pub(crate) const BEHIND_PAUSE: std::time::Duration = std::time::Duration::from_secs(5);

/// Whether a refresh failed only because the wallet server's recovery data
/// is behind its blocks.
pub(crate) fn behind<T, E>(result: &Result<T, RecoveryError<E>>) -> bool {
    matches!(result, Err(RecoveryError::Behind))
}

/// Refresh a recovery tree with `$call`, waiting and trying again while the
/// wallet server's recovery data is behind the wallet.
macro_rules! refreshed {
    ($call:expr) => {{
        let mut tries = 0;
        loop {
            let result = $call;
            if $crate::flows::behind(&result) && tries < $crate::flows::BEHIND_RETRIES {
                tries += 1;
                tokio::time::sleep($crate::flows::BEHIND_PAUSE).await;
            } else {
                break result;
            }
        }
    }};
}
pub(crate) use refreshed;

pub(crate) fn recovery(channel: Channel) -> Ztreamer<'static> {
    // The channel is TLS to the devnet's own wallet server, which is also the
    // only source of the chain this tool tests.
    Ztreamer::new(channel, NETWORK, RootTrust::TrustedEndpoint)
}

/// Read back the transaction the wallet just stored.
fn stored(wallet: &Wallet, txid: TxId) -> Result<(Transaction, Vec<u8>)> {
    let tx = wallet
        .db
        .get_transaction(txid)?
        .context("The wallet did not store the transaction")?;
    ensure!(tx.txid() == txid, "Stored transaction ID mismatch");
    let mut bytes = vec![];
    tx.write(&mut bytes)?;
    Ok((tx, bytes))
}

fn sorted(mut values: Vec<u64>) -> Vec<u64> {
    values.sort_unstable();
    values
}

/// Fetch the tree that a Sapling withdrawal or an Orchard key switch is proven
/// against, so that building one right after is quick. A wallet's first fetch
/// takes minutes, longer than a transaction stays valid while blocks come every
/// few seconds. Sync the wallet again afterwards.
pub async fn fetch_closed_pool(flow: Flow, wallet: &mut Wallet, channel: Channel) -> Result<()> {
    let pool = match flow {
        Flow::SaplingToPqTransparent => Pool::Sapling,
        Flow::OrchardToPqIronwood => Pool::Orchard,
        // A key switch for old Ironwood notes takes Orchard notes along.
        Flow::IronwoodToPqIronwood if wallet.inventory()?.orchard.count > 0 => Pool::Orchard,
        _ => return Ok(()),
    };
    let params = wallet.params;
    let service = recovery(channel);
    refreshed!(
        service
            .update_compact_frozen(&params, &mut wallet.db, pool, params.last_open_height())
            .await
    )
    .map_err(|e| anyhow!("Cannot fetch the closed pool's recovery tree: {e:?}"))?;
    Ok(())
}

/// Move value out of a closed pool: a Sapling withdrawal to the wallet's coin
/// key `coin_index`, or an Orchard or Ironwood key switch, which pays the
/// wallet's own post-quantum address.
pub async fn leave_closed_pool(
    flow: Flow,
    wallet: &mut Wallet,
    channel: Channel,
    coin_index: u32,
) -> Result<Built> {
    let started = Instant::now();
    let (pool, request, key) = match flow {
        Flow::SaplingToPqTransparent => {
            let key = coin_key(wallet, coin_index)?;
            (
                Pool::Sapling,
                Request::SaplingWithdrawal(key.receiver),
                Some(key),
            )
        }
        // One request moves the notes at both old addresses, Ironwood's
        // first, as many as fit. Which of the two the transaction spends is
        // the wallet's choice, read from the proposal below.
        Flow::OrchardToPqIronwood => (Pool::Orchard, Request::KeySwitch, None),
        Flow::IronwoodToPqIronwood => (Pool::Ironwood, Request::KeySwitch, None),
        _ => bail!("{} does not leave a closed pool", flow.name()),
    };
    let params = wallet.params;
    let proposal = pq_shielded::propose(&wallet.db, &params, wallet.account, request, CONFIRMED)
        .map_err(|e| anyhow!("Cannot propose {}: {e}", flow.name()))?;
    let service = recovery(channel);
    let ironwood = if pool == Pool::Sapling {
        None
    } else {
        Some(
            refreshed!(
                service
                    .update_compact(&params, &mut wallet.db, Pool::Ironwood)
                    .await
            )
            .map_err(|e| anyhow!("Cannot refresh the Ironwood recovery tree: {e:?}"))?
            .context("The Ironwood pool is empty")?,
        )
    };
    // The closed pool whose notes the proposal spends, if any: Sapling for a
    // withdrawal, Orchard for a key switch that takes Orchard notes.
    let closed = match proposal.terms().released() {
        Some((closed, _)) => Some(closed),
        None if pool == Pool::Sapling => Some(Pool::Sapling),
        None => None,
    };
    let frozen = match closed {
        None => None,
        Some(closed) => refreshed!(
            service
                .update_compact_frozen(&params, &mut wallet.db, closed, params.last_open_height())
                .await
        )
        .map_err(|e| anyhow!("Cannot refresh the closed pool's recovery tree: {e:?}"))?,
    };
    let keys = wallet.keys()?;
    let txid = pq_shielded::create(
        &mut wallet.db,
        &params,
        &keys,
        &proposal,
        ironwood.as_ref(),
        frozen.as_ref(),
    )
    .map_err(|e| anyhow!("Cannot create {}: {e}", flow.name()))?;
    let (tx, bytes) = stored(wallet, txid)?;
    let terms = proposal.terms();
    let (coins_made, notes_made) = match (key, tx.pq_shielded()) {
        (Some(key), Some(Operation::SaplingWithdrawal { output, .. })) => {
            ensure!(
                output.commitment() == key.receiver.commitment(),
                "The withdrawal pays another coin key"
            );
            let coin = Coin {
                txid: txid_hex(&txid),
                index: 0,
                zatoshis: u64::from(output.value()),
                key_index: coin_index,
            };
            ensure!(
                vec![coin.zatoshis] == terms.outputs(),
                "The withdrawal pays another amount than proposed"
            );
            (vec![coin], vec![])
        }
        (None, Some(Operation::KeySwitch { .. })) => (vec![], sorted(terms.outputs().to_vec())),
        _ => bail!("The wallet built another operation than {}", flow.name()),
    };
    Ok(Built {
        flow,
        txid,
        bytes,
        fee: terms.fee(),
        notes_spent: terms.inputs().len(),
        note_value: terms.value(),
        coins_spent: vec![],
        coins_made,
        notes_made,
        build_ms: started.elapsed().as_millis() as u64,
    })
}

/// A coin as a payment input, with the script-signature length the fee quote needs.
fn coin_input(wallet: &Wallet, coin: &Coin) -> Result<(section::Input, usize, PqExportedReceiver)> {
    let key = coin_key(wallet, coin.key_index)?;
    let body = single_key::body(ParameterSet::Bonsai, &key.public_key)
        .map_err(|_| anyhow!("Invalid coin public key"))?;
    let length = single_key_script_sig_len(ParameterSet::Bonsai, body.0.len());
    let input = section::Input::parse(
        txid_bytes(&coin.txid)?,
        coin.index,
        None,
        None,
        None,
        None,
        coin.zatoshis,
        FORMAT,
        SCHEME,
        *key.receiver.commitment(),
        Some(body.0),
        Default::default(),
        Default::default(),
        Default::default(),
    )
    .map_err(|e| anyhow!("Invalid coin input: {e:?}"))?;
    Ok((input, length, key))
}

fn coin_output(key: &PqExportedReceiver, zatoshis: u64) -> Result<section::Output> {
    section::Output::parse(
        zatoshis,
        FORMAT,
        SCHEME,
        *key.receiver.commitment(),
        None,
        Default::default(),
        None,
        Default::default(),
    )
    .map_err(|e| anyhow!("Invalid coin output: {e:?}"))
}

/// Fetch the mined transactions that created `coins`. The wallet checks the
/// coins against them before proposing.
async fn funding(client: &mut Client, coins: &[Coin]) -> Result<Vec<Transaction>> {
    let mut found: Vec<Transaction> = vec![];
    for coin in coins {
        if found.iter().any(|tx| txid_hex(&tx.txid()) == coin.txid) {
            continue;
        }
        let bytes = match net::lookup(client, txid_bytes(&coin.txid)?).await? {
            Seen::Mined(_, bytes) => bytes,
            other => bail!("Coin {}:{} is not mined ({other:?})", coin.txid, coin.index),
        };
        found.push(decode(&bytes)?);
    }
    Ok(found)
}

/// A payment between post-quantum transparent coins and Ironwood notes.
///
/// With `spend` coins and no notes this shields; with no coins it unshields
/// `pay` zatoshis from one or two of the payment account's notes to the
/// wallet's coin key `coin_index`. What is left after the fee is split into two
/// notes at `to`.
pub async fn pay(
    flow: Flow,
    wallet: &mut Wallet,
    channel: Channel,
    to: IronwoodReceiver,
    spend: &[Coin],
    pay: u64,
    coin_index: u32,
) -> Result<Built> {
    let started = Instant::now();
    let params = wallet.params;
    let funding_mode = match flow {
        Flow::PqTransparentToPqIronwood => {
            ensure!(!spend.is_empty(), "Shielding needs a coin");
            Funding::CoinsOnly
        }
        Flow::PqIronwoodToPqTransparent => {
            ensure!(
                spend.is_empty() && pay > 0,
                "Unshielding pays one coin from notes"
            );
            Funding::WithNotes
        }
        _ => bail!("{} is not a payment", flow.name()),
    };
    let mut inputs = vec![];
    let mut lengths = vec![];
    let mut keys_in = vec![];
    for coin in spend {
        let (input, length, key) = coin_input(wallet, coin)?;
        inputs.push(input);
        lengths.push(length);
        keys_in.push(key);
    }
    let pay_key = (pay > 0)
        .then(|| coin_key(wallet, coin_index))
        .transpose()?;
    let outputs = pay_key
        .iter()
        .map(|key| coin_output(key, pay))
        .collect::<Result<Vec<_>>>()?;
    let legacy = transparent::pczt::Bundle::parse(vec![], vec![])
        .map_err(|_| anyhow!("Invalid empty legacy bundle"))?;
    let coins = IronwoodPayment::new(
        params.network_type(),
        to.address(),
        funding_mode,
        legacy,
        section::Bundle::parse(inputs, outputs).map_err(|e| anyhow!("Invalid coins: {e:?}"))?,
        lengths,
    )
    .map_err(|e| anyhow!("Invalid payment: {e:?}"))?;
    let funding_txs = funding(&mut Client::new(channel.clone()), spend).await?;
    let proposal: Proposal<AccountUuid> = pq_shielded::propose_mixed(
        &wallet.db,
        &params,
        wallet.account,
        to,
        coins,
        &funding_txs,
        CONFIRMED,
    )
    .map_err(|e| anyhow!("Cannot propose {}: {e}", flow.name()))?;
    let service = recovery(channel);
    let tree = refreshed!(
        service
            .update_compact(&params, &mut wallet.db, Pool::Ironwood)
            .await
    )
    .map_err(|e| anyhow!("Cannot refresh the Ironwood recovery tree: {e:?}"))?
    .context("The Ironwood pool is empty")?;
    let keys = wallet.keys()?;
    let txid = if spend.is_empty() {
        pq_shielded::create(&mut wallet.db, &params, &keys, &proposal, Some(&tree), None)
    } else {
        // One signature per coin, each by the key that owns it.
        // The signer borrows the seed while the wallet database is written to.
        let seed = SecretVec::new(wallet.seed().expose_secret().clone());
        let mut coin_signer = signer(&seed, &params)?;
        let mut records = vec![];
        for key in &keys_in {
            let record = coin_signer
                .keygen_public(
                    zip32::AccountId::ZERO,
                    PqKeyPolicy::first_slice(),
                    key.index..PqKeyIndex::new(u32::from(key.index) + 1).context("Key index")?,
                )
                .map_err(|_| anyhow!("Cannot derive a coin signing key"))?
                .pop()
                .context("Missing coin signing key")?;
            let body = single_key::body(ParameterSet::Bonsai, &record.public_key)
                .map_err(|_| anyhow!("Invalid coin signing key"))?;
            records.push((record, body));
        }
        pq_shielded::create_with_signer(
            &mut wallet.db,
            &params,
            &keys,
            &proposal,
            Some(&tree),
            None,
            |_, effects| {
                use pq_shielded::Error::Invalid;
                let hashes = effects
                    .signature_hashes()
                    .map_err(|_| Invalid("Cannot hash the payment"))?;
                let mut scripts = vec![];
                for (i, (record, body)) in records.iter().enumerate() {
                    let digest = hashes
                        .pq_signature_hash(i)
                        .map_err(|_| Invalid("Missing coin input"))?;
                    let signature = coin_signer
                        .sign(&[PqSignRequest {
                            origin: record.origin,
                            message: digest.as_ref().to_vec(),
                            ctx: SIGNING_CONTEXT.to_vec(),
                        }])
                        .map_err(|_| Invalid("Cannot sign a coin"))?
                        .pop()
                        .ok_or(Invalid("Missing coin signature"))?;
                    scripts.push(single_key_script_sig(&signature.0, &body.0));
                }
                Ok(scripts)
            },
        )
    }
    .map_err(|e| anyhow!("Cannot create {}: {e}", flow.name()))?;
    let (tx, bytes) = stored(wallet, txid)?;
    let Some(Operation::Payment {
        pq: Some(pq),
        legacy: None,
        ..
    }) = tx.pq_shielded()
    else {
        bail!("The wallet built another operation than {}", flow.name())
    };
    ensure!(
        pq.inputs().len() == spend.len() && pq.outputs().len() == usize::from(pay > 0),
        "The payment's coins differ from the request"
    );
    let coins_made = match (pq.outputs(), &pay_key) {
        ([output], Some(key)) => {
            ensure!(
                output.commitment() == key.receiver.commitment()
                    && u64::from(output.value()) == pay,
                "The payment pays another coin than requested"
            );
            vec![Coin {
                txid: txid_hex(&txid),
                index: 0,
                zatoshis: pay,
                key_index: coin_index,
            }]
        }
        _ => vec![],
    };
    let terms = proposal.terms();
    Ok(Built {
        flow,
        txid,
        bytes,
        fee: terms.fee(),
        notes_spent: terms.inputs().len(),
        note_value: terms.value(),
        coins_spent: spend.to_vec(),
        coins_made,
        notes_made: sorted(terms.outputs().to_vec()),
        build_ms: started.elapsed().as_millis() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_names_round_trip_and_only_the_three_exits_spend_closed_pools() {
        for flow in Flow::ALL {
            assert_eq!(Flow::parse(flow.name()), Some(flow));
        }
        assert_eq!(Flow::parse("orchard"), None);
        let closed: Vec<_> = Flow::ALL
            .into_iter()
            .filter(|flow| flow.spends_closed_pool())
            .collect();
        assert_eq!(
            closed,
            [
                Flow::SaplingToPqTransparent,
                Flow::OrchardToPqIronwood,
                Flow::IronwoodToPqIronwood
            ]
        );
    }

    #[test]
    fn transaction_ids_convert_between_display_and_wire_order() {
        let display = format!("{}01", "00".repeat(31));
        let wire = txid_bytes(&display).unwrap();
        assert_eq!(wire[0], 1);
        assert_eq!(txid_hex(&TxId::from_bytes(wire)), display);
        assert!(txid_bytes("abcd").is_err());
    }

    #[test]
    fn bytes_that_are_not_an_nu9_transaction_do_not_decode() {
        assert!(decode(&[]).is_err());
        assert!(decode(&[0; 64]).is_err());
    }
}
