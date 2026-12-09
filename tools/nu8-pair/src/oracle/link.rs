//! Link oracle `L`: the sidecar link stays up with zero misbehavior on both sides
//! (D-11 option 1).
//!
//! zcashd-compat has exactly one peer, zakurad's P2P address; its ban score is zero; and
//! its peer ID has not changed since the last check, unless the runner restarted
//! zcashd-compat in between. zakurad lists an inbound peer from 127.0.0.1. zakurad's RPC
//! exposes no misbehavior score, so the zakurad half checks only that the peer is still
//! connected.
//!
//! Stock Zakura drops a pre-NU8 build (protocol 170190) at H until flup zakura-1. When
//! zcashd-compat advertises a protocol below [`NU8_PROTOCOL_VERSION`] at or above H, the
//! oracle records the drop as expected instead of as a finding.

use serde_json::{json, Value};

use super::Report;

/// The protocol version of an NU8 build (`declare-1`, case-137).
pub const NU8_PROTOCOL_VERSION: i64 = 170_200;

/// What the oracle needs besides the two `getpeerinfo` results.
#[derive(Clone, Debug)]
pub struct LinkContext {
    /// zakurad's P2P port, which zcashd-compat `-connect`s to.
    pub zakura_p2p_port: u16,
    /// zcashd-compat's peer ID at the previous check, if zcashd-compat has not restarted
    /// since.
    pub previous_peer_id: Option<i64>,
    /// zcashd-compat's `getnetworkinfo` `protocolversion`.
    pub zcashd_protocol: i64,
    /// Whether the tip is at or above H.
    pub at_or_after_nu8: bool,
}

/// The outcome of one link check.
#[derive(Clone, Debug, Default)]
pub struct LinkReport {
    /// The findings.
    pub report: Report,
    /// zcashd-compat's peer ID now, for the next check.
    pub peer_id: Option<i64>,
    /// Set when the link is down for the expected reason (pre-NU8 build at H).
    pub expected_drop: bool,
}

fn port_of(addr: &str) -> Option<u16> {
    addr.rsplit(':').next()?.parse().ok()
}

/// Compares the link's two ends.
pub fn compare(zakura_peers: &Value, zcashd_peers: &Value, context: &LinkContext) -> LinkReport {
    let mut out = LinkReport::default();
    let zcashd = zcashd_peers.as_array().cloned().unwrap_or_default();
    let sidecar_seen = zakura_peers.as_array().is_some_and(|peers| {
        peers.iter().any(|peer| {
            peer["inbound"] == true
                && peer["addr"]
                    .as_str()
                    .is_some_and(|addr| addr.starts_with("127.0.0.1:"))
        })
    });
    if context.at_or_after_nu8 && context.zcashd_protocol < NU8_PROTOCOL_VERSION {
        out.expected_drop = zcashd.is_empty() || !sidecar_seen;
        if out.expected_drop {
            return out;
        }
    }

    let report = &mut out.report;
    report.compare(
        "L",
        "zcashd.getpeerinfo.len",
        &json!(1),
        &json!(zcashd.len()),
    );
    report.compare(
        "L",
        "zakura.getpeerinfo.sidecar",
        &json!(true),
        &json!(sidecar_seen),
    );
    if let Some(peer) = zcashd.first() {
        let port = peer["addr"].as_str().and_then(port_of);
        report.compare(
            "L",
            "zcashd.getpeerinfo.addr.port",
            &json!(context.zakura_p2p_port),
            &json!(port),
        );
        if let Some(score) = peer.get("banscore") {
            report.compare("L", "zcashd.getpeerinfo.banscore", &json!(0), score);
        }
        out.peer_id = peer["id"].as_i64();
        if let Some(previous) = context.previous_peer_id {
            report.compare(
                "L",
                "zcashd.getpeerinfo.id (reconnected)",
                &json!(previous),
                &json!(out.peer_id),
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zakura_peers(connected: bool) -> Value {
        let mut peers = vec![json!({"addr": "10.0.0.1:18344", "inbound": false})];
        if connected {
            peers.push(json!({"addr": "127.0.0.1:51234", "inbound": true, "pingtime": 0.001}));
        }
        json!(peers)
    }

    fn zcashd_peer(id: i64, port: u16, banscore: i64) -> Value {
        json!([{"id": id, "addr": format!("127.0.0.1:{port}"), "banscore": banscore,
                "inbound": false, "version": 170_200, "subver": "/Zakura:1.9.0/"}])
    }

    fn context(previous: Option<i64>, protocol: i64, after: bool) -> LinkContext {
        LinkContext {
            zakura_p2p_port: 18344,
            previous_peer_id: previous,
            zcashd_protocol: protocol,
            at_or_after_nu8: after,
        }
    }

    #[test]
    fn a_healthy_link_agrees() {
        let out = compare(
            &zakura_peers(true),
            &zcashd_peer(3, 18344, 0),
            &context(Some(3), 170_200, true),
        );
        assert!(out.report.agrees(), "{}", out.report);
        assert_eq!(out.peer_id, Some(3));
    }

    #[test]
    fn misbehavior_reconnects_and_drops_are_found() {
        let out = compare(
            &zakura_peers(true),
            &zcashd_peer(4, 18344, 10),
            &context(Some(3), 170_200, true),
        );
        let fields: Vec<&str> = out.report.diffs.iter().map(|d| d.field.as_str()).collect();
        assert_eq!(
            fields,
            [
                "zcashd.getpeerinfo.banscore",
                "zcashd.getpeerinfo.id (reconnected)"
            ]
        );

        let dropped = compare(
            &zakura_peers(false),
            &json!([]),
            &context(None, 170_200, true),
        );
        assert_eq!(dropped.report.diffs.len(), 2);
        assert!(!dropped.expected_drop);
    }

    #[test]
    fn a_pre_nu8_build_dropped_at_h_is_expected() {
        let dropped = compare(
            &zakura_peers(false),
            &json!([]),
            &context(None, 170_190, true),
        );
        assert!(dropped.expected_drop);
        assert!(dropped.report.agrees());
        // Before H the same build must stay connected.
        let early = compare(
            &zakura_peers(false),
            &json!([]),
            &context(None, 170_190, false),
        );
        assert!(!early.expected_drop);
        assert!(!early.report.agrees());
    }
}
