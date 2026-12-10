//! The replay peer: a scripted legacy-P2P peer that a mode B zcashd-compat `-connect`s to
//! (`fuzz-plan.md` A.4 tier 3, mode B).
//!
//! It completes the version handshake as Zakura does (protocol 170200, `NODE_NETWORK`),
//! serves a chain it holds as raw blocks (Zakura's best chain, mirrored over RPC, or an
//! exported chain), answers `getheaders`, `getdata` and `ping`, and records every other
//! message. The runner announces blocks by `headers` and `inv`, and sends crafted blocks,
//! raw transactions and mutated messages through it.

pub mod wire;

use std::{
    collections::HashMap,
    io::Write,
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{Arc, Mutex, MutexGuard},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{anyhow, bail, Context, Result};

use self::wire::{Inv, Message, MSG_BLOCK, MSG_TX, MSG_WTX};

/// How the peer introduces itself.
#[derive(Clone, Copy, Debug)]
pub struct Hello {
    /// Network magic.
    pub magic: [u8; 4],
    /// `nVersion`.
    pub protocol: i32,
    /// `nServices`.
    pub services: u64,
}

impl Hello {
    /// Zakura's introduction on Regtest.
    pub fn zakura_regtest() -> Self {
        Self {
            magic: wire::REGTEST_MAGIC,
            protocol: wire::NU8_PROTOCOL,
            services: wire::NODE_NETWORK,
        }
    }
}

/// A transaction the peer serves on `getdata`.
#[derive(Clone, Debug)]
struct ServedTx {
    raw: Vec<u8>,
    auth: Option<[u8; 32]>,
}

/// What the connection thread shares with the runner.
#[derive(Default)]
struct Shared {
    /// The chain the peer serves, genesis first: (hash, block).
    chain: Vec<([u8; 32], Vec<u8>)>,
    /// The height of each block of `chain`, by hash.
    index: HashMap<[u8; 32], usize>,
    /// Blocks off the chain (crafted), by hash.
    extra: HashMap<[u8; 32], Vec<u8>>,
    /// Transactions by txid.
    txs: HashMap<[u8; 32], ServedTx>,
    /// Every message the remote node sent, in order.
    received: Vec<Message>,
    /// The remote node's `version`: protocol and services.
    remote: Option<(i32, u64)>,
    /// Whether the remote node sent `verack`.
    verack: bool,
    /// Whether the connection ended, and why.
    closed: Option<String>,
    /// How many connections the peer accepted.
    connections: u32,
}

/// A running replay peer.
pub struct ReplayPeer {
    hello: Hello,
    addr: SocketAddr,
    shared: Arc<Mutex<Shared>>,
    writer: Arc<Mutex<Option<TcpStream>>>,
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

impl ReplayPeer {
    /// Listens on a free local port. The connection thread serves one connection at a
    /// time; a new connection replaces the old one (a restarted node reconnects).
    pub fn start(hello: Hello) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").context("binding the replay peer")?;
        let addr = listener.local_addr()?;
        let shared = Arc::new(Mutex::new(Shared::default()));
        let writer = Arc::new(Mutex::new(None));
        let (thread_shared, thread_writer) = (shared.clone(), writer.clone());
        thread::Builder::new()
            .name("replay-peer".into())
            .spawn(move || {
                for stream in listener.incoming() {
                    let Ok(stream) = stream else { continue };
                    let Ok(write_half) = stream.try_clone() else {
                        continue;
                    };
                    *thread_writer.lock().expect("writer lock") = Some(write_half);
                    {
                        let mut shared = thread_shared.lock().expect("peer lock");
                        shared.connections += 1;
                        shared.remote = None;
                        shared.verack = false;
                        shared.closed = None;
                    }
                    let closer = stream.try_clone().ok();
                    let reason = serve(stream, hello, &thread_shared, &thread_writer);
                    // Close both halves, so a node whose message the peer could not handle
                    // sees the drop and reconnects instead of keeping a half-open link.
                    if let Some(closer) = closer {
                        let _ = closer.shutdown(Shutdown::Both);
                    }
                    *thread_writer.lock().expect("writer lock") = None;
                    let mut shared = thread_shared.lock().expect("peer lock");
                    shared.remote = None;
                    shared.verack = false;
                    shared.closed = Some(reason);
                }
            })?;
        Ok(Self {
            hello,
            addr,
            shared,
            writer,
        })
    }

    /// The address the node `-connect`s to.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn shared(&self) -> MutexGuard<'_, Shared> {
        self.shared.lock().expect("peer lock")
    }

    /// Sends one message with `payload`, as framed by [`wire::frame`].
    pub fn send(&self, command: &str, payload: &[u8]) -> Result<()> {
        self.send_framed(&wire::frame(self.hello.magic, command, payload))
    }

    /// Sends raw bytes: a framed message, or a deliberately misframed one.
    pub fn send_framed(&self, bytes: &[u8]) -> Result<()> {
        let mut writer = self.writer.lock().expect("writer lock");
        let stream = writer
            .as_mut()
            .ok_or_else(|| anyhow!("no node is connected to the replay peer"))?;
        stream.write_all(bytes)?;
        stream.flush()?;
        Ok(())
    }

    /// Waits until the node opened a connection after the first `after`, and finished its
    /// handshake.
    pub fn wait_reconnect(&self, after: u32, timeout: Duration) -> Result<()> {
        self.wait("a new connection", timeout, |shared| {
            (shared.connections > after
                && shared.closed.is_none()
                && shared.verack
                && shared.remote.is_some())
            .then_some(())
        })
    }

    /// Waits until the node finished the handshake.
    pub fn wait_handshake(&self, timeout: Duration) -> Result<(i32, u64)> {
        self.wait("the handshake", timeout, |shared| {
            shared.remote.filter(|_| shared.verack)
        })
    }

    /// Polls `check` on the shared state until it returns `Some`.
    fn wait<T>(
        &self,
        what: &str,
        timeout: Duration,
        mut check: impl FnMut(&MutexGuard<'_, Shared>) -> Option<T>,
    ) -> Result<T> {
        let deadline = Instant::now() + timeout;
        loop {
            {
                let shared = self.shared();
                if let Some(out) = check(&shared) {
                    return Ok(out);
                }
            }
            if Instant::now() > deadline {
                bail!("replay peer: timed out after {timeout:?} waiting for {what}");
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    /// The number of connections the peer accepted, and why the last one ended.
    pub fn connection_state(&self) -> (u32, Option<String>) {
        let shared = self.shared();
        (shared.connections, shared.closed.clone())
    }

    /// The commands of every message received so far, in order.
    pub fn received(&self) -> Vec<Message> {
        self.shared().received.clone()
    }

    /// The `reject` messages received so far.
    pub fn rejects(&self) -> Vec<wire::Reject> {
        self.received()
            .iter()
            .filter(|m| m.command == "reject")
            .filter_map(|m| wire::parse_reject(&m.payload).ok())
            .collect()
    }

    /// The tip of the served chain: height and hash.
    pub fn tip(&self) -> Option<(u32, [u8; 32])> {
        let shared = self.shared();
        let height = u32::try_from(shared.chain.len()).ok()?.checked_sub(1)?;
        Some((height, shared.chain.last()?.0))
    }

    /// The hash of the served block at `height`.
    pub fn hash_at(&self, height: u32) -> Option<[u8; 32]> {
        self.shared()
            .chain
            .get(height as usize)
            .map(|(hash, _)| *hash)
    }

    /// Replaces the served chain from `height` on with `blocks`.
    pub fn set_chain_from(&self, height: u32, blocks: Vec<Vec<u8>>) -> Result<()> {
        let mut entries = Vec::new();
        for block in blocks {
            entries.push((wire::block_hash(&block)?, block));
        }
        let mut shared = self.shared();
        let from = (height as usize).min(shared.chain.len());
        for (hash, _) in shared.chain.split_off(from) {
            shared.index.remove(&hash);
        }
        for (offset, (hash, _)) in entries.iter().enumerate() {
            shared.index.insert(*hash, from + offset);
        }
        shared.chain.extend(entries);
        Ok(())
    }

    /// Serves `block` on `getdata` without putting it on the served chain.
    pub fn offer_block(&self, block: &[u8]) -> Result<[u8; 32]> {
        let hash = wire::block_hash(block)?;
        self.shared().extra.insert(hash, block.to_vec());
        Ok(hash)
    }

    /// Serves `raw` on `getdata` by its txid (and, given one, its auth digest).
    pub fn offer_tx(&self, txid: [u8; 32], auth: Option<[u8; 32]>, raw: &[u8]) {
        self.shared().txs.insert(
            txid,
            ServedTx {
                raw: raw.to_vec(),
                auth,
            },
        );
    }

    /// Announces blocks by `headers`.
    pub fn announce_headers(&self, blocks: &[&[u8]]) -> Result<()> {
        for chunk in blocks.chunks(wire::MAX_HEADERS) {
            self.send("headers", &wire::headers(chunk)?)?;
        }
        Ok(())
    }

    /// Announces a block by `inv`.
    pub fn announce_inv(&self, hash: [u8; 32]) -> Result<()> {
        self.send(
            "inv",
            &wire::inv(&[Inv {
                kind: MSG_BLOCK,
                hash,
                auth: None,
            }]),
        )
    }

    /// Whether the node asked for `hash` by `getdata`.
    pub fn was_requested(&self, kind: u32, hash: &[u8; 32]) -> bool {
        self.shared()
            .received
            .iter()
            .filter(|m| m.command == "getdata")
            .filter_map(|m| wire::parse_inv(&m.payload).ok())
            .flatten()
            .any(|item| item.kind == kind && item.hash == *hash)
    }
}

/// Serves one connection until it ends; returns why it ended.
fn serve(
    mut stream: TcpStream,
    hello: Hello,
    shared: &Arc<Mutex<Shared>>,
    writer: &Arc<Mutex<Option<TcpStream>>>,
) -> String {
    let send = |command: &str, payload: &[u8]| -> Result<()> {
        let mut writer = writer.lock().expect("writer lock");
        let stream = writer.as_mut().ok_or_else(|| anyhow!("no writer"))?;
        wire::write(stream, hello.magic, command, payload)?;
        Ok(())
    };
    loop {
        let message = match wire::read(&mut stream, hello.magic) {
            Ok(message) => message,
            Err(error) => return format!("{error:#}"),
        };
        if let Err(error) = handle(&message, hello, shared, &send) {
            return format!("handling {}: {error:#}", message.command);
        }
        shared.lock().expect("peer lock").received.push(message);
    }
}

fn handle(
    message: &Message,
    hello: Hello,
    shared: &Arc<Mutex<Shared>>,
    send: &dyn Fn(&str, &[u8]) -> Result<()>,
) -> Result<()> {
    match message.command.as_str() {
        "version" => {
            let remote = wire::parse_version(&message.payload)?;
            let height = {
                let mut shared = shared.lock().expect("peer lock");
                shared.remote = Some(remote);
                i32::try_from(shared.chain.len().saturating_sub(1)).unwrap_or(i32::MAX)
            };
            let info = wire::VersionInfo {
                protocol: hello.protocol,
                services: hello.services,
                start_height: height,
                nonce: 0x6e75_3870_6565_7221,
                time: now(),
            };
            send("version", &wire::version(&info, "/nu8-pair-replay-peer/"))?;
            send("verack", &[])?;
        }
        "verack" => shared.lock().expect("peer lock").verack = true,
        "ping" => send("pong", &message.payload)?,
        "getheaders" => {
            let (locator, stop) = wire::parse_getheaders(&message.payload)?;
            let blocks: Vec<Vec<u8>> = {
                let shared = shared.lock().expect("peer lock");
                let fork = locator
                    .iter()
                    .find_map(|hash| shared.index.get(hash).copied())
                    .unwrap_or(0);
                // Up to and including the stop hash, as zcashd's `getheaders` handler.
                let mut out = Vec::new();
                for (hash, block) in shared.chain.iter().skip(fork + 1).take(wire::MAX_HEADERS) {
                    out.push(block.clone());
                    if *hash == stop {
                        break;
                    }
                }
                out
            };
            let refs: Vec<&[u8]> = blocks.iter().map(Vec::as_slice).collect();
            send("headers", &wire::headers(&refs)?)?;
        }
        "getdata" => {
            let items = wire::parse_inv(&message.payload)?;
            let mut missing = Vec::new();
            for item in items {
                let found = {
                    let shared = shared.lock().expect("peer lock");
                    match item.kind {
                        MSG_BLOCK => shared
                            .index
                            .get(&item.hash)
                            .map(|height| shared.chain[*height].1.clone())
                            .or_else(|| shared.extra.get(&item.hash).cloned())
                            .map(|block| ("block", block)),
                        MSG_TX | MSG_WTX => shared
                            .txs
                            .get(&item.hash)
                            .filter(|tx| item.kind == MSG_TX || item.auth == tx.auth)
                            .map(|tx| ("tx", tx.raw.clone())),
                        _ => None,
                    }
                };
                match found {
                    Some((command, payload)) => send(command, &payload)?,
                    None => missing.push(item),
                }
            }
            if !missing.is_empty() {
                send("notfound", &wire::inv(&missing))?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::TcpStream;

    use super::*;

    /// A Regtest-shaped block: a 177-byte header with `prev` and `nonce`, and one byte of
    /// body.
    fn block(prev: [u8; 32], nonce: u8) -> Vec<u8> {
        let mut out = vec![4, 0, 0, 0];
        out.extend_from_slice(&prev);
        out.extend_from_slice(&[0; 32 + 32 + 4 + 4]);
        out.extend_from_slice(&[nonce; 32]);
        out.push(36);
        out.extend_from_slice(&[0; 36]);
        out.push(0);
        out
    }

    fn expect(stream: &mut TcpStream, command: &str) -> Message {
        let message = wire::read(stream, wire::REGTEST_MAGIC).unwrap();
        assert_eq!(message.command, command);
        message
    }

    #[test]
    fn the_peer_handshakes_and_serves_its_chain() {
        let peer = ReplayPeer::start(Hello::zakura_regtest()).unwrap();
        let genesis = block([0; 32], 0);
        let first = block(wire::block_hash(&genesis).unwrap(), 1);
        peer.set_chain_from(0, vec![genesis.clone(), first.clone()])
            .unwrap();
        let mut node = TcpStream::connect(peer.addr()).unwrap();
        node.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let info = wire::VersionInfo {
            protocol: wire::PRE_NU8_PROTOCOL,
            services: wire::NODE_NETWORK,
            start_height: 0,
            nonce: 7,
            time: now(),
        };
        wire::write(
            &mut node,
            wire::REGTEST_MAGIC,
            "version",
            &wire::version(&info, "/t/"),
        )
        .unwrap();
        let theirs = wire::parse_version(&expect(&mut node, "version").payload).unwrap();
        assert_eq!(theirs, (wire::NU8_PROTOCOL, wire::NODE_NETWORK));
        expect(&mut node, "verack");
        wire::write(&mut node, wire::REGTEST_MAGIC, "verack", &[]).unwrap();
        assert_eq!(
            peer.wait_handshake(Duration::from_secs(5)).unwrap(),
            (wire::PRE_NU8_PROTOCOL, wire::NODE_NETWORK)
        );

        wire::write(&mut node, wire::REGTEST_MAGIC, "ping", &[9; 8]).unwrap();
        assert_eq!(expect(&mut node, "pong").payload, vec![9; 8]);

        // A locator at genesis gets the one header after it.
        let mut getheaders = wire::NU8_PROTOCOL.to_le_bytes().to_vec();
        getheaders.push(1);
        getheaders.extend_from_slice(&wire::block_hash(&genesis).unwrap());
        getheaders.extend_from_slice(&[0; 32]);
        wire::write(&mut node, wire::REGTEST_MAGIC, "getheaders", &getheaders).unwrap();
        assert_eq!(
            expect(&mut node, "headers").payload,
            wire::headers(&[&first]).unwrap()
        );

        // getdata: a served block, then an unknown one.
        let unknown = [5; 32];
        let wanted = [
            Inv {
                kind: MSG_BLOCK,
                hash: wire::block_hash(&first).unwrap(),
                auth: None,
            },
            Inv {
                kind: MSG_BLOCK,
                hash: unknown,
                auth: None,
            },
        ];
        wire::write(
            &mut node,
            wire::REGTEST_MAGIC,
            "getdata",
            &wire::inv(&wanted),
        )
        .unwrap();
        assert_eq!(expect(&mut node, "block").payload, first);
        let missing = wire::parse_inv(&expect(&mut node, "notfound").payload).unwrap();
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].hash, unknown);
        assert!(peer.was_requested(MSG_BLOCK, &unknown));

        // A v7 transaction asked for by MSG_WTX needs the matching auth digest.
        let txid = [7; 32];
        peer.offer_tx(txid, Some([8; 32]), &[1, 2, 3]);
        let by_wtx = |auth| Inv {
            kind: MSG_WTX,
            hash: txid,
            auth: Some(auth),
        };
        wire::write(
            &mut node,
            wire::REGTEST_MAGIC,
            "getdata",
            &wire::inv(&[by_wtx([8; 32])]),
        )
        .unwrap();
        assert_eq!(expect(&mut node, "tx").payload, vec![1, 2, 3]);
        wire::write(
            &mut node,
            wire::REGTEST_MAGIC,
            "getdata",
            &wire::inv(&[by_wtx([9; 32])]),
        )
        .unwrap();
        expect(&mut node, "notfound");

        drop(node);
        peer.wait("the close", Duration::from_secs(5), |shared| {
            shared.closed.clone()
        })
        .unwrap();
        assert_eq!(peer.connection_state().0, 1);
    }
}
