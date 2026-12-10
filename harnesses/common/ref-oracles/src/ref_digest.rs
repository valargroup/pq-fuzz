//! Independent clean-room ZIP 248 v7 transaction digest and PQ signature digest calculator.
//!
//! Written directly from ZIP 248 and the PQ transparent protocol ZIP (`e3a35a32`), with
//! ZERO imports from any product crate under test per `plans/tooling-ci.md` tool-10.

use blake2b_simd::Params;

/// A legacy transparent spent output: `(value_zatoshis, script_pubkey_bytes)`.
#[derive(Clone, Debug)]
pub struct RefLegacyCoin<'a> {
    pub value: u64,
    pub script_pubkey: &'a [u8],
}

/// A PQ transparent spent output: 42-byte wire encoding (`value || format || scheme || commitment`).
#[derive(Clone, Copy, Debug)]
pub struct RefPqCoin {
    pub value: u64,
    pub format: u8,
    pub scheme: u8,
    pub commitment: [u8; 32],
}

impl RefPqCoin {
    pub fn to_wire_bytes(&self) -> [u8; 42] {
        let mut out = [0u8; 42];
        out[0..8].copy_from_slice(&self.value.to_le_bytes());
        out[8] = self.format;
        out[9] = self.scheme;
        out[10..42].copy_from_slice(&self.commitment);
        out
    }
}

/// A parsed transparent/PQ-only v7 transaction's independent digest outputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefV7WireDigests {
    pub txid: [u8; 32],
    pub auth_digest: [u8; 32],
    pub pq_inputs: Vec<([u8; 32], u32, u32)>, // (prevout_hash, prevout_n, sequence)
    pub legacy_in_count: usize,
}

fn blake(personal: &[u8; 16], data: &[u8]) -> [u8; 32] {
    let h = Params::new().hash_length(32).personal(personal).hash(data);
    h.as_bytes().try_into().unwrap()
}

fn blake_branch(prefix: &[u8; 12], branch: &[u8; 4], data: &[u8]) -> [u8; 32] {
    let mut pers = [0u8; 16];
    pers[..12].copy_from_slice(prefix);
    pers[12..16].copy_from_slice(branch);
    blake(&pers, data)
}

fn write_compact_size(out: &mut Vec<u8>, n: u64) {
    match n {
        0..=252 => out.push(n as u8),
        253..=0xffff => {
            out.push(253);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(254);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
        _ => {
            out.push(255);
            out.extend_from_slice(&n.to_le_bytes());
        }
    }
}

/// Independent ZIP 248 variant 0 PQ signature digest (`ZcashSigHash_v7_`) given a 32-byte txid.
///
/// Follows the protocol ZIP (`e3a35a32`) "Signature digest of a PQ input":
/// - `0x00` (sighash variant 0)
/// - `txid` (32 bytes)
/// - `BLAKE2b-256("ZTxTrAmountsHash", legacy_spent_amounts)` (S.3)
/// - `BLAKE2b-256("ZTxTrScriptsHash", legacy_spent_scripts)` (S.4)
/// - `BLAKE2b-256("ZTxPqSpentOutHsh", pq_spent_outputs)` (S.4b, ZIP 248 at zips 12f2f0ef)
/// - `0x00, 0x00` (`BundleId::TRANSPARENT` = CompactSize(0) || CompactSize(0)) (S.5-S.6)
/// - `"ZTxPqSigContext_"` (P.1)
/// - `prevout_hash || prevout_n` (P.2)
/// - `spent_pq_output` (42 bytes: P.3..P.6)
/// - `sequence` (u32 LE: P.7)
/// - `pq_input_index` (u16 LE: P.8)
pub fn ref_pq_digest(
    txid: &[u8; 32],
    legacy_spent: &[RefLegacyCoin<'_>],
    pq_spent: &[RefPqCoin],
    prevout_hash: &[u8; 32],
    prevout_n: u32,
    sequence: u32,
    pq_input_index: usize,
) -> Option<[u8; 32]> {
    let idx_u16 = u16::try_from(pq_input_index).ok()?;
    let spent_coin = pq_spent.get(pq_input_index)?;

    let mut amounts = Vec::with_capacity(legacy_spent.len() * 8);
    let mut scripts = Vec::new();
    for o in legacy_spent {
        amounts.extend_from_slice(&o.value.to_le_bytes());
        write_compact_size(&mut scripts, o.script_pubkey.len() as u64);
        scripts.extend_from_slice(o.script_pubkey);
    }

    let mut pq_spent_bytes = Vec::with_capacity(pq_spent.len() * 42);
    for o in pq_spent {
        pq_spent_bytes.extend_from_slice(&o.to_wire_bytes());
    }

    let mut m = Vec::with_capacity(1 + 32 + 32 + 32 + 2 + 132);
    m.push(0x00); // sighash variant 0
    m.extend_from_slice(txid);
    m.extend_from_slice(&blake(b"ZTxTrAmountsHash", &amounts));
    m.extend_from_slice(&blake(b"ZTxTrScriptsHash", &scripts));
    m.extend_from_slice(&blake(b"ZTxPqSpentOutHsh", &pq_spent_bytes)); // S.4b
    m.extend_from_slice(&[0x00, 0x00]); // bundleType 0, bundleVariant 0
    m.extend_from_slice(b"ZTxPqSigContext_"); // P.1
    m.extend_from_slice(prevout_hash); // P.2
    m.extend_from_slice(&prevout_n.to_le_bytes());
    m.extend_from_slice(&spent_coin.to_wire_bytes()); // P.3..P.6
    m.extend_from_slice(&sequence.to_le_bytes()); // P.7
    m.extend_from_slice(&idx_u16.to_le_bytes()); // P.8

    Some(blake(b"ZcashSigHash_v7_", &m))
}

// ---------------------------------------------------------------------------------------
// Independent ZIP 248 v7 wire parser for transparent/PQ/coinbase-only transactions

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        if end > self.bytes.len() {
            return None;
        }
        let s = &self.bytes[self.pos..end];
        self.pos = end;
        Some(s)
    }

    fn cs(&mut self) -> Option<u64> {
        let first = self.take(1)?[0];
        match first {
            0..=252 => Some(u64::from(first)),
            253 => {
                let b = self.take(2)?;
                let v = u16::from_le_bytes([b[0], b[1]]);
                if v < 253 {
                    return None;
                }
                Some(u64::from(v))
            }
            254 => {
                let b = self.take(4)?;
                let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                if v < 0x1_0000 {
                    return None;
                }
                Some(u64::from(v))
            }
            255 => {
                let b = self.take(8)?;
                let v = u64::from_le_bytes(b.try_into().ok()?);
                if v < 0x1_0000_0000 {
                    return None;
                }
                Some(v)
            }
        }
    }

    fn is_done(&self) -> bool {
        self.pos == self.bytes.len()
    }
}

/// Independently parses raw ZIP 248 v7 wire bytes (containing only transparent `(0,0)` and/or
/// coinbase `(1,0)` bundles) and computes `txid` and `auth_digest` directly from ZIP 248 text.
///
/// Returns `None` if the bytes contain shielded bundles `(2,0)/(3,0)/(4,0)` or fail to parse.
pub fn ref_v7_wire_digests(raw: &[u8]) -> Option<RefV7WireDigests> {
    let mut r = Cursor::new(raw);
    let header = r.take(16)?;
    let branch: [u8; 4] = header[8..12].try_into().ok()?;

    // Value pool deltas
    let vpd_count = r.cs()? as usize;
    let mut vpd_bytes = Vec::new();
    for _ in 0..vpd_count {
        let bt = r.cs()?;
        let bv = r.cs()?;
        let delta = r.take(8)?;
        write_compact_size(&mut vpd_bytes, bt);
        write_compact_size(&mut vpd_bytes, bv);
        vpd_bytes.extend_from_slice(delta);
    }

    // Effecting bundles
    let eff_count = r.cs()? as usize;
    let mut eff_tagged = Vec::new();
    let mut legacy_in_count = 0usize;
    let mut pq_inputs: Vec<([u8; 32], u32, u32)> = Vec::new();
    for _ in 0..eff_count {
        let bt = r.cs()?;
        let bv = r.cs()?;
        let len = usize::try_from(r.cs()?).ok()?;
        let data = r.take(len)?;
        let digest = match (bt, bv) {
            (0, 0) => {
                let (n_in, pqs, d) = hash_transparent_effects(data)?;
                legacy_in_count = n_in;
                pq_inputs = pqs;
                d
            }
            (1, 0) => blake(b"ZTxIdCoinbasHash", data),
            _ => return None, // Shielded bundle: caller uses txid directly
        };
        write_compact_size(&mut eff_tagged, bt);
        write_compact_size(&mut eff_tagged, bv);
        eff_tagged.extend_from_slice(&digest);
    }

    // Authorizing bundles
    let auth_count = r.cs()? as usize;
    let mut auth_tagged = Vec::new();
    for _ in 0..auth_count {
        let bt = r.cs()?;
        let bv = r.cs()?;
        let len = usize::try_from(r.cs()?).ok()?;
        let data = r.take(len)?;
        let digest = match (bt, bv) {
            (0, 0) => hash_transparent_auth(data, legacy_in_count, pq_inputs.len())?,
            _ => return None,
        };
        write_compact_size(&mut auth_tagged, bt);
        write_compact_size(&mut auth_tagged, bv);
        auth_tagged.extend_from_slice(&digest);
    }

    if !r.is_done() {
        return None;
    }

    let header_digest = blake(b"ZTxIdHeadersH_v7", header);
    let vpd_digest = blake(b"ZTxIdVPDeltaHash", &vpd_bytes);
    let effects_digest = blake(b"ZTxIdEffBnd_Hash", &eff_tagged);

    let mut txid_pre = [0u8; 96];
    txid_pre[0..32].copy_from_slice(&header_digest);
    txid_pre[32..64].copy_from_slice(&vpd_digest);
    txid_pre[64..96].copy_from_slice(&effects_digest);
    let txid = blake_branch(b"ZcashTxHash_", &branch, &txid_pre);

    let auth_bnd = blake(b"ZTxAuthBnd__Hash", &auth_tagged);
    let auth_digest = blake_branch(b"ZTxAuthHash_", &branch, &auth_bnd);

    Some(RefV7WireDigests {
        txid,
        auth_digest,
        pq_inputs,
        legacy_in_count,
    })
}

fn hash_transparent_effects(data: &[u8]) -> Option<(usize, Vec<([u8; 32], u32, u32)>, [u8; 32])> {
    let mut r = Cursor::new(data);
    let n_in = usize::try_from(r.cs()?).ok()?;
    let mut prevouts = Vec::with_capacity(n_in * 36);
    let mut sequences = Vec::with_capacity(n_in * 4);
    for _ in 0..n_in {
        prevouts.extend_from_slice(r.take(36)?);
        sequences.extend_from_slice(r.take(4)?);
    }

    let n_out = usize::try_from(r.cs()?).ok()?;
    let mut outputs = Vec::new();
    for _ in 0..n_out {
        outputs.extend_from_slice(r.take(8)?);
        let spk_len = usize::try_from(r.cs()?).ok()?;
        let spk = r.take(spk_len)?;
        write_compact_size(&mut outputs, spk_len as u64);
        outputs.extend_from_slice(spk);
    }

    let pq_start = r.pos;
    let n_pq_in = usize::try_from(r.cs()?).ok()?;
    let mut pq_inputs = Vec::with_capacity(n_pq_in);
    for _ in 0..n_pq_in {
        let hash: [u8; 32] = r.take(32)?.try_into().ok()?;
        let n = u32::from_le_bytes(r.take(4)?.try_into().ok()?);
        let seq = u32::from_le_bytes(r.take(4)?.try_into().ok()?);
        pq_inputs.push((hash, n, seq));
    }
    let n_pq_out = usize::try_from(r.cs()?).ok()?;
    for _ in 0..n_pq_out {
        let _ = r.take(42)?;
    }
    let pq_effects = &data[pq_start..r.pos];

    let lock_time = if n_in + n_pq_in > 0 {
        r.take(4)?
    } else {
        &[][..]
    };

    if !r.is_done() {
        return None;
    }

    let pq_effects_digest = blake(b"ZTxIdPqTrnspHash", pq_effects);
    let mut t30 = Vec::with_capacity(32 * 4 + lock_time.len());
    t30.extend_from_slice(&blake(b"ZTxIdPrevoutHash", &prevouts));
    t30.extend_from_slice(&blake(b"ZTxIdSequencHash", &sequences));
    t30.extend_from_slice(&blake(b"ZTxIdOutputsHash", &outputs));
    t30.extend_from_slice(&pq_effects_digest);
    t30.extend_from_slice(lock_time);

    Some((n_in, pq_inputs, blake(b"ZTxIdTranspaH_v7", &t30)))
}

fn hash_transparent_auth(data: &[u8], n_in: usize, n_pq_in: usize) -> Option<[u8; 32]> {
    let mut r = Cursor::new(data);
    let mut legacy_auth = Vec::new();
    let mut pq_auth = Vec::new();
    for i in 0..(n_in + n_pq_in) {
        let start = r.pos;
        let info_len = usize::try_from(r.cs()?).ok()?;
        let _ = r.take(info_len)?;
        let script_len = usize::try_from(r.cs()?).ok()?;
        let _ = r.take(script_len)?;
        let rec = &data[start..r.pos];
        if i < n_in {
            legacy_auth.extend_from_slice(rec);
        } else {
            pq_auth.extend_from_slice(rec);
        }
    }
    if !r.is_done() {
        return None;
    }
    let pq_auth_digest = blake(b"ZTxAuthPqTrnHash", &pq_auth);
    let mut pre = Vec::with_capacity(legacy_auth.len() + 32);
    pre.extend_from_slice(&legacy_auth);
    pre.extend_from_slice(&pq_auth_digest);
    Some(blake(b"ZTxAuthTransHash", &pre))
}
