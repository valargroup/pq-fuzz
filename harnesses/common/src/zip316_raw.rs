//! Independent ZIP 316 raw encoder (F4Jumble + Bech32m) for constructing structured
//! Unified Address / UFVK / UIVK inputs that reach deep decoder checks.

use bech32::{Bech32m, Checksum, Fe32, Fe32IterExt, Hrp};

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Bech32mLong {}

impl Checksum for Bech32mLong {
    type MidstateRepr = <Bech32m as Checksum>::MidstateRepr;
    const CODE_LENGTH: usize = 4_194_368 * 2;
    const CHECKSUM_LENGTH: usize = Bech32m::CHECKSUM_LENGTH;
    const GENERATOR_SH: [u32; 5] = Bech32m::GENERATOR_SH;
    const TARGET_RESIDUE: u32 = Bech32m::TARGET_RESIDUE;
}

#[derive(Clone, Debug)]
pub struct RawItem {
    pub typecode: u64,
    pub data: Vec<u8>,
    pub nonminimal_typecode: bool,
    pub nonminimal_length: bool,
}

impl RawItem {
    pub fn new(typecode: u64, data: impl Into<Vec<u8>>) -> Self {
        Self {
            typecode,
            data: data.into(),
            nonminimal_typecode: false,
            nonminimal_length: false,
        }
    }
}

pub fn compact_size(n: u64, nonminimal: bool) -> Vec<u8> {
    if nonminimal {
        return if n <= 0xffff {
            let mut v = vec![0xfd];
            v.extend_from_slice(&(n as u16).to_le_bytes());
            v
        } else {
            let mut v = vec![0xfe];
            v.extend_from_slice(&(n as u32).to_le_bytes());
            v
        };
    }
    match n {
        0..=252 => vec![n as u8],
        253..=0xffff => {
            let mut v = vec![0xfd];
            v.extend_from_slice(&(n as u16).to_le_bytes());
            v
        }
        0x1_0000..=0xffff_ffff => {
            let mut v = vec![0xfe];
            v.extend_from_slice(&(n as u32).to_le_bytes());
            v
        }
        _ => {
            let mut v = vec![0xff];
            v.extend_from_slice(&n.to_le_bytes());
            v
        }
    }
}

pub fn raw_items(items: &[RawItem]) -> Vec<u8> {
    let mut raw = Vec::new();
    for item in items {
        raw.extend(compact_size(item.typecode, item.nonminimal_typecode));
        raw.extend(compact_size(item.data.len() as u64, item.nonminimal_length));
        raw.extend_from_slice(&item.data);
    }
    raw
}

/// Jumbles `raw || padding(padding_hrp)` and Bech32m-encodes under `hrp`.
/// Returns `None` if `raw.len() + 16` is outside F4Jumble's valid length range `48..=4194368`.
pub fn try_encode_raw_with_padding(hrp: &str, padding_hrp: &[u8], mut raw: Vec<u8>) -> Option<String> {
    if padding_hrp.len() > 16 {
        return None;
    }
    let mut padding = [0u8; 16];
    padding[..padding_hrp.len()].copy_from_slice(padding_hrp);
    raw.extend_from_slice(&padding);
    let jumbled = f4jumble::f4jumble(&raw).ok()?;
    let parsed_hrp = Hrp::parse(hrp).ok()?;
    bech32::encode::<Bech32mLong>(parsed_hrp, &jumbled).ok()
}

pub fn try_encode_items(hrp: &str, items: &[RawItem]) -> Option<String> {
    try_encode_raw_with_padding(hrp, hrp.as_bytes(), raw_items(items))
}

/// Mutates trailing Bech32m padding bits of a valid Bech32m string while recomputing a
/// valid Bech32m checksum (tests BIP 350 strict zero-padding checks).
pub fn set_nonzero_bech32m_padding(valid_bech32m: &str) -> Option<String> {
    let checked =
        bech32::primitives::decode::CheckedHrpstring::new::<Bech32mLong>(valid_bech32m).ok()?;
    let hrp = checked.hrp();
    let mut fe32s: Vec<Fe32> = checked
        .fe32_iter::<&mut dyn Iterator<Item = _>>()
        .collect();
    let pad_bits = (fe32s.len() * 5) % 8;
    if pad_bits == 0 || fe32s.is_empty() {
        return None;
    }
    let last_val = fe32s.last()?.to_u8();
    let flipped = last_val ^ 0x01;
    *fe32s.last_mut()? = Fe32::try_from(flipped).ok()?;
    let s: String = fe32s
        .into_iter()
        .with_checksum::<Bech32mLong>(&hrp)
        .chars()
        .collect();
    Some(s)
}

pub const TU: [&str; 3] = ["tu", "tutest", "turegtest"];
pub const ZU: [&str; 3] = ["zu", "zutest", "zuregtest"];
pub const U0: [&str; 3] = ["u", "utest", "uregtest"];
pub const UVI: [&str; 3] = ["uvi", "uvitest", "uviregtest"];
pub const UVF: [&str; 3] = ["uvf", "uvftest", "uvfregtest"];
pub const UIVK0: [&str; 3] = ["uivk", "uivktest", "uivkregtest"];
pub const UVIEW0: [&str; 3] = ["uview", "uviewtest", "uviewregtest"];
