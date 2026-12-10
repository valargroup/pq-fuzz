//! Bindings for zcashd-compat's `src/fuzzing/nu8diff/nu8diff.h`, ABI version 1
//! (valargroup/zcashd#60, `f4f76368c`).
//!
//! The library is not thread-safe, so [`lock`] serializes every call.

#![allow(non_camel_case_types, missing_docs)]

use std::{
    os::raw::c_char,
    sync::{Mutex, MutexGuard},
};

pub const NU8DIFF_ABI_VERSION: u32 = 1;
pub const NU8DIFF_REASON_SIZE: usize = 256;

pub const STAGE_OK: i32 = 0;
pub const STAGE_PARSE: i32 = 1;
pub const STAGE_CONTEXT_FREE: i32 = 2;
pub const STAGE_CONTEXTUAL: i32 = 3;
pub const STAGE_INPUTS: i32 = 4;
pub const STAGE_SCRIPTS: i32 = 5;
pub const STAGE_LOCK_TIME: i32 = 6;
pub const STAGE_POLICY: i32 = 7;
pub const STAGE_BRIDGE: i32 = 8;
pub const STAGE_BAD_ARGUMENT: i32 = 9;
pub const STAGE_UNAVAILABLE: i32 = 10;
pub const STAGE_EXCEPTION: i32 = 11;
pub const STAGE_FATAL: i32 = 12;

pub const NETWORK_MAINNET: u32 = 0;
pub const NETWORK_TESTNET: u32 = 1;
pub const NETWORK_REGTEST: u32 = 2;

pub const UPGRADE_OVERWINTER: usize = 2;
pub const UPGRADE_NU8: usize = 13;
pub const UPGRADE_COUNT: usize = 14;
pub const HEIGHT_DEFAULT: i32 = i32::MIN;

pub const COIN_LEGACY: u8 = 0;
pub const COIN_PQ: u8 = 1;

pub const MODE_BLOCK: u32 = 0;
pub const MODE_MEMPOOL: u32 = 1;

pub const WALLET_BUILT: i32 = 0;

pub const BRIDGE_COUNT: u32 = 25;

/// The name of a stage, as the header spells it.
pub fn stage_name(stage: i32) -> &'static str {
    match stage {
        STAGE_OK => "OK",
        STAGE_PARSE => "PARSE",
        STAGE_CONTEXT_FREE => "CONTEXT_FREE",
        STAGE_CONTEXTUAL => "CONTEXTUAL",
        STAGE_INPUTS => "INPUTS",
        STAGE_SCRIPTS => "SCRIPTS",
        STAGE_LOCK_TIME => "LOCK_TIME",
        STAGE_POLICY => "POLICY",
        STAGE_BRIDGE => "BRIDGE",
        STAGE_BAD_ARGUMENT => "BAD_ARGUMENT",
        STAGE_UNAVAILABLE => "UNAVAILABLE",
        STAGE_EXCEPTION => "EXCEPTION",
        STAGE_FATAL => "FATAL",
        _ => "UNKNOWN",
    }
}

#[repr(C)]
pub struct nu8diff_verdict {
    pub stage: i32,
    pub dos: i32,
    pub reject_code: u32,
    pub reason: [c_char; NU8DIFF_REASON_SIZE],
    pub txid: [u8; 32],
    pub auth_digest: [u8; 32],
    pub wtxid: [u8; 64],
    pub version: i32,
    pub version_group_id: u32,
    pub size: u32,
    pub is_coinbase: u32,
    pub legacy_inputs: u32,
    pub legacy_outputs: u32,
    pub pq_inputs: u32,
    pub pq_outputs: u32,
    pub fee: i64,
    pub legacy_sigops: u32,
    pub p2sh_sigops: u32,
    pub pq_sigops: u32,
    pub dust_outputs: u32,
    pub logical_actions: u32,
    pub unpaid_actions: u32,
    pub conventional_fee: i64,
    pub bytes: *const u8,
    pub bytes_len: usize,
}

#[repr(C)]
pub struct nu8diff_coins_result {
    pub stage: i32,
    pub undo_depth: u32,
    pub reason: [c_char; NU8DIFF_REASON_SIZE],
    pub coins: *const u8,
    pub coins_len: usize,
}

#[repr(C)]
pub struct nu8diff_wallet_result {
    pub stage: i32,
    pub status: i32,
    pub network: u32,
    pub next_height: u32,
    pub sapling_anchor: [u8; 32],
    pub ironwood_anchor: [u8; 32],
    pub reason: [c_char; NU8DIFF_REASON_SIZE],
    pub tx: *const u8,
    pub tx_len: usize,
    pub coins: *const u8,
    pub coins_len: usize,
}

/// Returns an all-zero result, which every export overwrites.
pub fn zeroed<T>() -> T {
    // SAFETY: every result struct is plain old data, valid when zeroed (null pointers, zero
    // lengths).
    unsafe { std::mem::zeroed() }
}

/// The NUL-terminated reason of a result.
pub fn reason(reason: &[c_char; NU8DIFF_REASON_SIZE]) -> String {
    let bytes: Vec<u8> = reason
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Copies `len` bytes at `ptr`, which a result returned.
///
/// # Safety
///
/// `ptr` is null or points at `len` readable bytes: a buffer a result of the library
/// returned, which stays valid until the next call of the same export. The caller holds
/// [`lock`].
pub unsafe fn copy(ptr: *const u8, len: usize) -> Vec<u8> {
    if ptr.is_null() || len == 0 {
        return Vec::new();
    }
    // SAFETY: the caller's contract.
    unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec()
}

/// The lock every call holds, because the library is not thread-safe.
pub fn lock() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[link(name = "zcashd_nu8diff")]
extern "C" {
    pub fn nu8diff_abi_version() -> u32;
    pub fn nu8diff_init(network: u32, heights: *const i32) -> i32;
    pub fn nu8diff_parse_tx(tx: *const u8, tx_len: usize, out: *mut nu8diff_verdict) -> i32;
    pub fn nu8diff_check_tx(
        tx: *const u8,
        tx_len: usize,
        height: i32,
        is_mined: i32,
        out: *mut nu8diff_verdict,
    ) -> i32;
    pub fn nu8diff_check_inputs(
        tx: *const u8,
        tx_len: usize,
        height: i32,
        mtp: i64,
        coins: *const u8,
        coins_len: usize,
        mode: u32,
        out: *mut nu8diff_verdict,
    ) -> i32;
    pub fn nu8diff_sigops(
        tx: *const u8,
        tx_len: usize,
        coins: *const u8,
        coins_len: usize,
        out: *mut nu8diff_verdict,
    ) -> i32;
    pub fn nu8diff_coins_reset(
        coins: *const u8,
        coins_len: usize,
        out: *mut nu8diff_coins_result,
    ) -> i32;
    pub fn nu8diff_coins_apply(
        tx: *const u8,
        tx_len: usize,
        height: i32,
        out: *mut nu8diff_coins_result,
    ) -> i32;
    pub fn nu8diff_coins_undo(out: *mut nu8diff_coins_result) -> i32;
    pub fn nu8diff_check_coinbase(
        tx: *const u8,
        tx_len: usize,
        height: i32,
        fees: i64,
        nsm_balance: i64,
        lockbox: i64,
        out: *mut nu8diff_verdict,
    ) -> i32;
    pub fn nu8diff_policy(
        tx: *const u8,
        tx_len: usize,
        height: i32,
        fee: i64,
        out: *mut nu8diff_verdict,
    ) -> i32;
    pub fn nu8diff_wallet_build(
        input: *const u8,
        len: usize,
        out: *mut nu8diff_wallet_result,
    ) -> i32;
    pub fn nu8diff_bridge_call(
        entry: u32,
        input: *const u8,
        len: usize,
        out: *mut nu8diff_verdict,
    ) -> i32;
}
