//! A blocking JSON-RPC client for zakurad and zcashd-compat.

use std::{fmt, time::Duration};

use anyhow::{anyhow, Result};
use serde_json::{json, Value};

/// An error object a node returned, as opposed to a transport failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcError {
    /// The JSON-RPC error code.
    pub code: i64,
    /// The node's message.
    pub message: String,
}

impl fmt::Display for RpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RPC error {}: {}", self.code, self.message)
    }
}

impl std::error::Error for RpcError {}

/// One node's RPC endpoint.
#[derive(Clone)]
pub struct Client {
    /// `zakura` or `zcashd`, for messages.
    pub name: &'static str,
    url: String,
    auth: Option<String>,
    agent: ureq::Agent,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at {}", self.name, self.url)
    }
}

impl Client {
    /// A client for `http://addr`, with HTTP basic authentication when `user` is given.
    pub fn new(name: &'static str, addr: &str, user: Option<(&str, &str)>) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(5))
            .timeout(Duration::from_secs(600))
            .build();
        Self {
            name,
            url: format!("http://{addr}/"),
            auth: user.map(|(user, pass)| format!("Basic {}", base64(&format!("{user}:{pass}")))),
            agent,
        }
    }

    /// Calls `method`. The outer error is a transport failure; the inner one is the node's
    /// error object.
    pub fn try_call(&self, method: &str, params: Value) -> Result<Result<Value, RpcError>> {
        let body = json!({"jsonrpc": "1.0", "id": "nu8-pair", "method": method, "params": params});
        let mut request = self.agent.post(&self.url);
        if let Some(auth) = &self.auth {
            request = request.set("Authorization", auth);
        }
        let response = match request.send_json(body) {
            Ok(response) => response,
            // zcashd answers an RPC error with HTTP 500 and the error object in the body.
            Err(ureq::Error::Status(_, response)) => response,
            Err(error) => return Err(anyhow!("{} {method}: {error}", self.name)),
        };
        let reply: Value = response
            .into_json()
            .map_err(|error| anyhow!("{} {method}: unreadable reply: {error}", self.name))?;
        Ok(parse_reply(&reply))
    }

    /// Calls `method` and fails on either kind of error.
    pub fn call(&self, method: &str, params: Value) -> Result<Value> {
        self.try_call(method, params)?
            .map_err(|error| anyhow!("{} {method}: {error}", self.name))
    }
}

/// Splits a JSON-RPC reply into its result or its error object.
pub fn parse_reply(reply: &Value) -> Result<Value, RpcError> {
    match reply.get("error") {
        Some(error) if !error.is_null() => Err(RpcError {
            code: error["code"].as_i64().unwrap_or(0),
            message: error["message"]
                .as_str()
                .map_or_else(|| error.to_string(), str::to_string),
        }),
        _ => Ok(reply.get("result").cloned().unwrap_or(Value::Null)),
    }
}

/// Standard base64 with padding, for the basic authentication header.
fn base64(text: &str) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = text.as_bytes();
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[(n >> (18 - 6 * i)) as usize & 63]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_rfc4648() {
        assert_eq!(base64(""), "");
        assert_eq!(base64("f"), "Zg==");
        assert_eq!(base64("fo"), "Zm8=");
        assert_eq!(base64("foo"), "Zm9v");
        assert_eq!(base64("user:pass"), "dXNlcjpwYXNz");
    }

    #[test]
    fn reply_splits_result_and_error() {
        // zcashd's reply to a rejected transaction.
        let zcashd = json!({"result": null, "error": {"code": -26, "message": "16: bad-txns-in-belowout"}, "id": "nu8-pair"});
        assert_eq!(
            parse_reply(&zcashd),
            Err(RpcError {
                code: -26,
                message: "16: bad-txns-in-belowout".into()
            })
        );
        // zakurad's reply to an accepted one.
        let zakura = json!({"jsonrpc": "2.0", "result": "ab", "id": "nu8-pair"});
        assert_eq!(parse_reply(&zakura), Ok(json!("ab")));
    }
}
