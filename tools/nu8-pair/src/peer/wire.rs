//! Legacy (Bitcoin-style) P2P framing for the replay peer.
//!
//! The peer frames raw payloads itself: 4 bytes of network magic, a 12-byte
//! NUL-padded command, the payload length (u32 LE) and the first four bytes of the
//! payload's double SHA-256. It never decodes a transaction or a block body, so it needs no
//! v7 codec (`fuzz-plan.md` A.4, mode B). Payload layouts follow zcashd-compat's
//! `src/main.cpp` `ProcessMessage` and `src/protocol.h` at `84bd3b49f`.

use std::io::{self, Read, Write};

use anyhow::{bail, ensure, Result};
use sha2::{Digest, Sha256};

/// zcashd's Regtest message start (`src/chainparams.cpp` `CRegTestParams`).
pub const REGTEST_MAGIC: [u8; 4] = [0xaa, 0xe8, 0x3f, 0x5f];
/// zcashd's Testnet message start (`CTestNetParams`).
pub const TESTNET_MAGIC: [u8; 4] = [0xfa, 0x1a, 0xf9, 0xbf];

/// The protocol version Zakura advertises on every network
/// (`zakura-network/src/constants.rs`), and NU8's `nProtocolVersion`.
pub const NU8_PROTOCOL: i32 = 170_200;
/// The pre-NU8 zcashd-compat protocol version (`src/version.h` at `84bd3b49f`).
pub const PRE_NU8_PROTOCOL: i32 = 170_190;
/// `NODE_NETWORK`.
pub const NODE_NETWORK: u64 = 1;

/// `inv` types (`src/protocol.h`).
pub const MSG_TX: u32 = 1;
/// A block.
pub const MSG_BLOCK: u32 = 2;
/// A transaction by txid and auth digest (ZIP 239).
pub const MSG_WTX: u32 = 5;

/// zcashd's `MAX_HEADERS_RESULTS`.
pub const MAX_HEADERS: usize = 160;
/// The most payload bytes the peer reads in one message (zcashd's `MAX_PROTOCOL_MESSAGE_LENGTH`
/// is 2 MiB; blocks are at most 2,000,000 bytes).
pub const MAX_PAYLOAD: usize = 4 * 1024 * 1024;

/// Double SHA-256.
pub fn sha256d(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(Sha256::digest(bytes)).into()
}

/// The four checksum bytes of a payload.
pub fn checksum(payload: &[u8]) -> [u8; 4] {
    sha256d(payload)[..4].try_into().expect("four bytes")
}

/// One framed message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// The command, without padding.
    pub command: String,
    /// The payload.
    pub payload: Vec<u8>,
}

/// Frames `payload` as `command`. The length and checksum cover every byte of `payload`,
/// so a payload with trailing bytes is a well-framed message (case-142).
pub fn frame(magic: [u8; 4], command: &str, payload: &[u8]) -> Vec<u8> {
    assert!(command.len() <= 12, "a command has at most 12 bytes");
    let mut out = Vec::with_capacity(24 + payload.len());
    out.extend_from_slice(&magic);
    let mut name = [0u8; 12];
    name[..command.len()].copy_from_slice(command.as_bytes());
    out.extend_from_slice(&name);
    out.extend_from_slice(
        &u32::try_from(payload.len())
            .expect("small payload")
            .to_le_bytes(),
    );
    out.extend_from_slice(&checksum(payload));
    out.extend_from_slice(payload);
    out
}

/// Reads one message, checking the magic, the length and the checksum.
pub fn read(stream: &mut impl Read, magic: [u8; 4]) -> Result<Message> {
    let mut header = [0u8; 24];
    stream.read_exact(&mut header)?;
    ensure!(header[..4] == magic, "bad magic {:02x?}", &header[..4]);
    let command_bytes = &header[4..16];
    let end = command_bytes.iter().position(|b| *b == 0).unwrap_or(12);
    ensure!(
        command_bytes[end..].iter().all(|b| *b == 0),
        "command is not NUL-padded"
    );
    let command = String::from_utf8(command_bytes[..end].to_vec())?;
    let len = u32::from_le_bytes(header[16..20].try_into().expect("four bytes")) as usize;
    ensure!(len <= MAX_PAYLOAD, "{command} payload of {len} bytes");
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload)?;
    ensure!(
        header[20..24] == checksum(&payload),
        "{command}: bad checksum"
    );
    Ok(Message { command, payload })
}

/// Writes one message.
pub fn write(
    stream: &mut impl Write,
    magic: [u8; 4],
    command: &str,
    payload: &[u8],
) -> io::Result<()> {
    stream.write_all(&frame(magic, command, payload))?;
    stream.flush()
}

/// Appends a CompactSize.
pub fn compact_size(n: u64, out: &mut Vec<u8>) {
    match n {
        0..=0xfc => out.push(n as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xfe);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
        _ => {
            out.push(0xff);
            out.extend_from_slice(&n.to_le_bytes());
        }
    }
}

/// A cursor over a payload.
pub struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        ensure!(self.at + n <= self.bytes.len(), "payload too short");
        let out = &self.bytes[self.at..self.at + n];
        self.at += n;
        Ok(out)
    }

    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into()?))
    }

    pub fn i32(&mut self) -> Result<i32> {
        Ok(i32::from_le_bytes(self.take(4)?.try_into()?))
    }

    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into()?))
    }

    pub fn hash(&mut self) -> Result<[u8; 32]> {
        Ok(self.take(32)?.try_into()?)
    }

    pub fn compact_size(&mut self) -> Result<u64> {
        Ok(match self.take(1)?[0] {
            0xfd => u64::from(u16::from_le_bytes(self.take(2)?.try_into()?)),
            0xfe => u64::from(u32::from_le_bytes(self.take(4)?.try_into()?)),
            0xff => u64::from_le_bytes(self.take(8)?.try_into()?),
            n => u64::from(n),
        })
    }

    /// Whether every byte was read.
    pub fn done(&self) -> bool {
        self.at == self.bytes.len()
    }
}

/// What the peer says in its `version`.
#[derive(Clone, Copy, Debug)]
pub struct VersionInfo {
    /// `nVersion`.
    pub protocol: i32,
    /// `nServices`.
    pub services: u64,
    /// `nStartingHeight`.
    pub start_height: i32,
    /// `nNonce`.
    pub nonce: u64,
    /// `nTime`.
    pub time: i64,
}

fn net_addr(services: u64, port: u16, out: &mut Vec<u8>) {
    out.extend_from_slice(&services.to_le_bytes());
    // ::ffff:127.0.0.1
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]);
    out.extend_from_slice(&port.to_be_bytes());
}

/// A `version` payload, as Zakura writes it.
pub fn version(info: &VersionInfo, user_agent: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&info.protocol.to_le_bytes());
    out.extend_from_slice(&info.services.to_le_bytes());
    out.extend_from_slice(&info.time.to_le_bytes());
    net_addr(NODE_NETWORK, 0, &mut out);
    net_addr(info.services, 0, &mut out);
    out.extend_from_slice(&info.nonce.to_le_bytes());
    compact_size(user_agent.len() as u64, &mut out);
    out.extend_from_slice(user_agent.as_bytes());
    out.extend_from_slice(&info.start_height.to_le_bytes());
    out.push(1);
    out
}

/// The protocol version and services of a `version` payload.
pub fn parse_version(payload: &[u8]) -> Result<(i32, u64)> {
    let mut cursor = Cursor::new(payload);
    Ok((cursor.i32()?, cursor.u64()?))
}

/// One `inv`, `getdata` or `notfound` entry. `MSG_WTX` entries carry the auth digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inv {
    pub kind: u32,
    pub hash: [u8; 32],
    pub auth: Option<[u8; 32]>,
}

/// An `inv`, `getdata` or `notfound` payload.
pub fn inv(items: &[Inv]) -> Vec<u8> {
    let mut out = Vec::new();
    compact_size(items.len() as u64, &mut out);
    for item in items {
        out.extend_from_slice(&item.kind.to_le_bytes());
        out.extend_from_slice(&item.hash);
        if item.kind == MSG_WTX {
            out.extend_from_slice(&item.auth.unwrap_or([0; 32]));
        }
    }
    out
}

/// Parses an `inv`, `getdata` or `notfound` payload.
pub fn parse_inv(payload: &[u8]) -> Result<Vec<Inv>> {
    let mut cursor = Cursor::new(payload);
    let count = cursor.compact_size()?;
    let mut out = Vec::new();
    for _ in 0..count {
        let kind = cursor.u32()?;
        let hash = cursor.hash()?;
        let auth = if kind == MSG_WTX {
            Some(cursor.hash()?)
        } else {
            None
        };
        out.push(Inv { kind, hash, auth });
    }
    ensure!(cursor.done(), "trailing bytes in an inv");
    Ok(out)
}

/// A `getheaders` request: the locator and the stop hash.
pub fn parse_getheaders(payload: &[u8]) -> Result<(Vec<[u8; 32]>, [u8; 32])> {
    let mut cursor = Cursor::new(payload);
    let _version = cursor.u32()?;
    let count = cursor.compact_size()?;
    ensure!(count <= 101, "locator of {count} hashes");
    let mut locator = Vec::new();
    for _ in 0..count {
        locator.push(cursor.hash()?);
    }
    Ok((locator, cursor.hash()?))
}

/// The serialized header at the start of a serialized block: 140 fixed bytes and the
/// Equihash solution with its CompactSize length.
pub fn header_of(block: &[u8]) -> Result<&[u8]> {
    let mut cursor = Cursor::new(block);
    cursor.take(140)?;
    let solution = cursor.compact_size()?;
    let len = 140 + (cursor.at - 140) + usize::try_from(solution)?;
    ensure!(len <= block.len(), "block shorter than its header");
    Ok(&block[..len])
}

/// A block's hash in internal byte order.
pub fn block_hash(block: &[u8]) -> Result<[u8; 32]> {
    Ok(sha256d(header_of(block)?))
}

/// A `headers` payload: each header followed by a zero transaction count.
pub fn headers(blocks: &[&[u8]]) -> Result<Vec<u8>> {
    if blocks.len() > MAX_HEADERS {
        bail!("{} headers in one message", blocks.len());
    }
    let mut out = Vec::new();
    compact_size(blocks.len() as u64, &mut out);
    for block in blocks {
        out.extend_from_slice(header_of(block)?);
        out.push(0);
    }
    Ok(out)
}

/// RPC (display) hex of an internal-order hash.
pub fn display(hash: &[u8; 32]) -> String {
    let mut reversed = *hash;
    reversed.reverse();
    hex::encode(reversed)
}

/// An internal-order hash from RPC (display) hex.
pub fn internal(display_hex: &str) -> Result<[u8; 32]> {
    let mut bytes: [u8; 32] = hex::decode(display_hex)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("a hash has 32 bytes"))?;
    bytes.reverse();
    Ok(bytes)
}

/// A `reject` payload: the rejected command, the code, the reason and, for a block or a
/// transaction, its hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reject {
    pub message: String,
    pub code: u8,
    pub reason: String,
    pub hash: Option<[u8; 32]>,
}

/// Parses a `reject` payload.
pub fn parse_reject(payload: &[u8]) -> Result<Reject> {
    let mut cursor = Cursor::new(payload);
    let len = usize::try_from(cursor.compact_size()?)?;
    let message = String::from_utf8_lossy(cursor.take(len)?).into_owned();
    let code = cursor.take(1)?[0];
    let len = usize::try_from(cursor.compact_size()?)?;
    let reason = String::from_utf8_lossy(cursor.take(len)?).into_owned();
    let hash = cursor.hash().ok();
    Ok(Reject {
        message,
        code,
        reason,
        hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verack_frames_with_the_empty_payload_checksum() {
        let framed = frame(REGTEST_MAGIC, "verack", &[]);
        assert_eq!(
            hex::encode(&framed),
            "aae83f5f76657261636b000000000000000000005df6e0e2"
        );
        let message = read(&mut &framed[..], REGTEST_MAGIC).unwrap();
        assert_eq!(message.command, "verack");
        assert!(message.payload.is_empty());
    }

    #[test]
    fn trailing_bytes_are_covered_by_length_and_checksum() {
        let payload = [1u8, 2, 3, 0];
        let framed = frame(REGTEST_MAGIC, "tx", &payload);
        assert_eq!(u32::from_le_bytes(framed[16..20].try_into().unwrap()), 4);
        assert_eq!(
            read(&mut &framed[..], REGTEST_MAGIC).unwrap().payload,
            payload
        );
    }

    #[test]
    fn bad_checksum_and_magic_are_refused() {
        let mut framed = frame(REGTEST_MAGIC, "ping", &[0; 8]);
        assert!(read(&mut &framed[..], TESTNET_MAGIC).is_err());
        framed[20] ^= 1;
        assert!(read(&mut &framed[..], REGTEST_MAGIC).is_err());
    }

    #[test]
    fn version_payload_layout() {
        let info = VersionInfo {
            protocol: NU8_PROTOCOL,
            services: NODE_NETWORK | (1 << 26),
            start_height: 7,
            nonce: 9,
            time: 1_700_000_000,
        };
        let payload = version(&info, "/nu8-pair/");
        // 4 + 8 + 8 + 26 + 26 + 8 + 1 + 10 + 4 + 1
        assert_eq!(payload.len(), 96);
        assert_eq!(parse_version(&payload).unwrap(), (170_200, 1 | (1 << 26)));
        assert_eq!(
            &payload[payload.len() - 5..payload.len() - 1],
            &7i32.to_le_bytes()
        );
        assert_eq!(payload[payload.len() - 1], 1);
    }

    #[test]
    fn wtx_inventory_carries_the_auth_digest() {
        let items = vec![
            Inv {
                kind: MSG_WTX,
                hash: [1; 32],
                auth: Some([2; 32]),
            },
            Inv {
                kind: MSG_TX,
                hash: [3; 32],
                auth: None,
            },
        ];
        let payload = inv(&items);
        assert_eq!(payload.len(), 1 + 68 + 36);
        assert_eq!(parse_inv(&payload).unwrap(), items);
    }

    #[test]
    fn compact_sizes_round_trip() {
        for n in [
            0u64,
            0xfc,
            0xfd,
            0xffff,
            0x1_0000,
            0xffff_ffff,
            0x1_0000_0000,
        ] {
            let mut out = Vec::new();
            compact_size(n, &mut out);
            assert_eq!(Cursor::new(&out).compact_size().unwrap(), n);
        }
    }

    #[test]
    fn regtest_headers_end_after_the_short_solution() {
        // A Regtest header: 140 bytes, CompactSize 36, 36 solution bytes; then a body.
        let mut block = vec![0u8; 140];
        block.push(36);
        block.extend_from_slice(&[0; 36]);
        block.extend_from_slice(&[1, 0xff]);
        assert_eq!(header_of(&block).unwrap().len(), 177);
        let payload = headers(&[&block]).unwrap();
        assert_eq!(payload.len(), 1 + 177 + 1);
        assert_eq!(block_hash(&block).unwrap(), sha256d(&block[..177]));
    }

    #[test]
    fn reject_payloads_parse() {
        let mut payload = Vec::new();
        compact_size(5, &mut payload);
        payload.extend_from_slice(b"block");
        payload.push(0x10);
        compact_size(11, &mut payload);
        payload.extend_from_slice(b"bad-txns-xx");
        payload.extend_from_slice(&[4; 32]);
        let reject = parse_reject(&payload).unwrap();
        assert_eq!(reject.message, "block");
        assert_eq!(reject.reason, "bad-txns-xx");
        assert_eq!(reject.hash, Some([4; 32]));
    }

    #[test]
    fn display_hex_reverses() {
        let mut hash = [0u8; 32];
        hash[0] = 1;
        let text = display(&hash);
        assert!(text.ends_with("01"));
        assert_eq!(internal(&text).unwrap(), hash);
    }
}
