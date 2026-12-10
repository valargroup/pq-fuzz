//! HTTP manifest fetching, JSON-RPC client, and fork identity/checkpoint verification.

use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use bytes::Bytes;
use eyre::{ensure, eyre, Result, WrapErr};
use http_body_util::{BodyExt, Full};
use hyper::{
    client::conn::http1,
    header::{AUTHORIZATION, CONTENT_TYPE, HOST},
    Method, Request,
};
use hyper_util::rt::TokioIo;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;
use tokio::{io::AsyncWriteExt, net::TcpStream, process::Command};
use zakura_chain::parameters::NetworkUpgrade;
use zeroize::Zeroize;

use super::NetworkMode;

/// Default RPC request timeout.
pub const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(30);

/// Typed RPC / HTTP errors so callers can distinguish timeouts from deterministic rejections.
#[derive(Debug, Error)]
pub enum RpcError {
    /// The RPC request timed out before receiving a complete response.
    #[error("RPC request `{method}` timed out after {timeout:?}")]
    Timeout {
        /// JSON-RPC method name.
        method: String,
        /// Configured timeout.
        timeout: Duration,
    },
    /// Low-level connection or I/O error.
    #[error("RPC transport error on `{method}`: {message}")]
    Transport {
        /// JSON-RPC method name.
        method: String,
        /// Sanitized transport error description.
        message: String,
    },
    /// Non-2xx HTTP status from the RPC endpoint.
    #[error("RPC HTTP status {status} on `{method}`: {body}")]
    HttpStatus {
        /// JSON-RPC method name.
        method: String,
        /// HTTP status code.
        status: u16,
        /// Response body snippet.
        body: String,
    },
    /// Structured JSON-RPC error object returned by the node.
    #[error("JSON-RPC error {code} on `{method}`: {message}")]
    JsonRpc {
        /// JSON-RPC method name.
        method: String,
        /// JSON-RPC error code.
        code: i64,
        /// JSON-RPC error message.
        message: String,
    },
    /// Malformed or unexpected JSON response.
    #[error("invalid JSON-RPC response on `{method}`: {message}")]
    InvalidResponse {
        /// JSON-RPC method name.
        method: String,
        /// Parse/validation error message.
        message: String,
    },
}

impl RpcError {
    /// Returns `true` when the outcome on the node is ambiguous (timeout or mid-flight transport drop).
    pub fn is_ambiguous(&self) -> bool {
        matches!(self, Self::Timeout { .. } | Self::Transport { .. })
    }
}

/// Optional RPC authentication source (never serialized to state or printed).
#[derive(Clone, Default)]
pub struct RpcAuth {
    /// Path to a `__cookie__:<password>` file.
    pub cookie_path: Option<PathBuf>,
    /// Explicit basic-auth username.
    pub user: Option<String>,
    /// Explicit basic-auth password.
    pub password: Option<String>,
}

impl std::fmt::Debug for RpcAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RpcAuth")
            .field("has_cookie", &self.cookie_path.is_some())
            .field("has_user", &self.user.is_some())
            .field("has_password", &self.password.is_some())
            .finish()
    }
}

impl RpcAuth {
    /// Resolves basic-auth `(user, password)` without printing or leaking credentials.
    pub fn resolve(&self) -> Result<Option<(String, String)>> {
        if let Some(path) = &self.cookie_path {
            let mut cookie = fs::read_to_string(path)
                .map_err(|e| eyre!("reading RPC cookie file {}: {e}", path.display()))?;
            let res = match cookie.trim_end().split_once(':') {
                Some((user, pass)) => Ok(Some((user.to_string(), pass.to_string()))),
                None => Err(eyre!(
                    "RPC cookie file {} does not contain a user:password pair",
                    path.display()
                )),
            };
            cookie.zeroize();
            return res;
        }
        match (&self.user, &self.password) {
            (Some(u), Some(p)) => Ok(Some((u.clone(), p.clone()))),
            (None, None) => Ok(None),
            _ => Err(eyre!("both --rpc-user and --rpc-password must be supplied together")),
        }
    }
}

/// Removes any embedded `user:pass@` credentials from an HTTP(S) URL for safe storage/printing.
pub fn sanitize_url(url: &str) -> String {
    if let Some((scheme, rest)) = url.split_once("://") {
        let authority_end = rest.find('/').unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(authority_end);
        if let Some((_, host_port)) = authority.rsplit_once('@') {
            return format!("{scheme}://{host_port}{tail}");
        }
    }
    url.to_string()
}

/// Ensures a URL carries no embedded credentials (used for public manifest URLs).
pub fn ensure_url_has_no_credentials(url: &str) -> Result<()> {
    if let Some((_, rest)) = url.split_once("://") {
        let authority_end = rest.find('/').unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        ensure!(
            !authority.contains('@'),
            "URL must not contain embedded credentials"
        );
    }
    Ok(())
}

/// Parsed HTTP URL components for direct HTTP/1.1 requests.
struct ParsedHttpUrl {
    host: String,
    port: u16,
    path_and_query: String,
    is_https: bool,
}

fn parse_http_url(url: &str) -> Result<ParsedHttpUrl> {
    let (is_https, rest) = if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else {
        return Err(eyre!(
            "unsupported URL scheme in {}: expected http:// or https://",
            sanitize_url(url)
        ));
    };

    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    ensure!(!host_port.is_empty(), "empty host in URL");

    let default_port = if is_https { 443 } else { 80 };
    let (host, port) = if let Some(bracket_end) = host_port.strip_prefix('[') {
        let (h, tail) = bracket_end
            .split_once(']')
            .ok_or_else(|| eyre!("unclosed IPv6 literal in URL"))?;
        let p = if let Some(p_str) = tail.strip_prefix(':') {
            p_str.parse::<u16>().wrap_err("invalid port in URL")?
        } else {
            default_port
        };
        (format!("[{h}]"), p)
    } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
        let p = p_str.parse::<u16>().wrap_err("invalid port in URL")?;
        (h.to_string(), p)
    } else {
        (host_port.to_string(), default_port)
    };

    Ok(ParsedHttpUrl {
        host,
        port,
        path_and_query,
        is_https,
    })
}

/// JSON-RPC client for a Zakura node.
#[derive(Clone)]
pub struct RpcClient {
    url: String,
    sanitized_url: String,
    basic_auth_header: Option<String>,
    raw_credentials: Option<(String, String)>,
    timeout: Duration,
}

impl std::fmt::Debug for RpcClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RpcClient")
            .field("url", &self.sanitized_url)
            .field("has_auth", &self.basic_auth_header.is_some())
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// Extracts embedded `user:pass` from an HTTP(S) URL, if present.
fn extract_url_credentials(url: &str) -> Option<(String, String)> {
    let (_, rest) = url.split_once("://")?;
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let (userinfo, _) = authority.rsplit_once('@')?;
    let (user, pass) = userinfo.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}

impl RpcClient {
    /// Creates a new RPC client for `url` with optional basic auth and timeout.
    pub fn new(
        url: &str,
        credentials: Option<(String, String)>,
        timeout: Duration,
    ) -> Result<Self> {
        let _ = parse_http_url(url)?;
        let sanitized_url = sanitize_url(url);
        let effective_creds = credentials.or_else(|| extract_url_credentials(url));
        let basic_auth_header = effective_creds
            .as_ref()
            .map(|(u, p)| format!("Basic {}", STANDARD.encode(format!("{u}:{p}"))));
        Ok(Self {
            url: sanitized_url.clone(),
            sanitized_url,
            basic_auth_header,
            raw_credentials: effective_creds,
            timeout,
        })
    }

    /// Returns the sanitized RPC URL (credentials removed).
    pub fn sanitized_url(&self) -> &str {
        &self.sanitized_url
    }

    /// Calls a JSON-RPC 2.0 method and returns its `result` field.
    pub async fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        let body_str = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        }))
        .map_err(|e| RpcError::InvalidResponse {
            method: method.to_string(),
            message: format!("encoding request: {e}"),
        })?;

        let parsed = parse_http_url(&self.url).map_err(|e| RpcError::Transport {
            method: method.to_string(),
            message: e.to_string(),
        })?;

        let (status, resp_bytes) = if parsed.is_https {
            self.call_https(method, &body_str).await?
        } else {
            self.call_http1(method, &parsed, body_str).await?
        };

        let resp_text = String::from_utf8_lossy(&resp_bytes);
        if let Ok(parsed_json) = serde_json::from_str::<Value>(&resp_text) {
            if let Some(err_obj) = parsed_json.get("error").filter(|v| !v.is_null()) {
                let code = err_obj.get("code").and_then(Value::as_i64).unwrap_or(-1);
                let message = err_obj
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown JSON-RPC error")
                    .to_string();
                return Err(RpcError::JsonRpc {
                    method: method.to_string(),
                    code,
                    message,
                });
            }
            if (200..300).contains(&status) {
                if let Some(result) = parsed_json.get("result") {
                    return Ok(result.clone());
                }
                return Err(RpcError::InvalidResponse {
                    method: method.to_string(),
                    message: "missing `result` field in JSON-RPC response".to_string(),
                });
            }
        }

        if !(200..300).contains(&status) {
            return Err(RpcError::HttpStatus {
                method: method.to_string(),
                status,
                body: resp_text.chars().take(256).collect(),
            });
        }

        Err(RpcError::InvalidResponse {
            method: method.to_string(),
            message: format!(
                "non-JSON response: {}",
                resp_text.chars().take(256).collect::<String>()
            ),
        })
    }

    async fn call_http1(
        &self,
        method: &str,
        parsed: &ParsedHttpUrl,
        body_str: String,
    ) -> Result<(u16, Bytes), RpcError> {
        let host_for_addr = parsed.host.trim_matches(['[', ']']);
        let addr_str = format!("{host_for_addr}:{}", parsed.port);
        let host_header = format!("{}:{}", parsed.host, parsed.port);
        let mut req_builder = Request::builder()
            .method(Method::POST)
            .uri(&parsed.path_and_query)
            .header(HOST, host_header)
            .header(CONTENT_TYPE, "application/json");
        if let Some(auth) = &self.basic_auth_header {
            req_builder = req_builder.header(AUTHORIZATION, auth);
        }
        let req = req_builder
            .body(Full::new(Bytes::from(body_str)))
            .map_err(|e| RpcError::Transport {
                method: method.to_string(),
                message: format!("building HTTP request: {e}"),
            })?;

        let fut = async {
            let addr = tokio::net::lookup_host(&addr_str)
                .await
                .map_err(|e| RpcError::Transport {
                    method: method.to_string(),
                    message: format!("resolving {addr_str}: {e}"),
                })?
                .next()
                .ok_or_else(|| RpcError::Transport {
                    method: method.to_string(),
                    message: format!("no socket address for {addr_str}"),
                })?;
            let stream = TcpStream::connect(addr)
                .await
                .map_err(|e| RpcError::Transport {
                    method: method.to_string(),
                    message: format!("connect failed: {e}"),
                })?;
            let io = TokioIo::new(stream);
            let (mut sender, conn) =
                http1::handshake(io)
                    .await
                    .map_err(|e| RpcError::Transport {
                        method: method.to_string(),
                        message: format!("HTTP handshake failed: {e}"),
                    })?;
            let conn_task = tokio::spawn(async move {
                let _ = conn.await;
            });
            let response = sender
                .send_request(req)
                .await
                .map_err(|e| RpcError::Transport {
                    method: method.to_string(),
                    message: format!("HTTP send failed: {e}"),
                })?;
            let status = response.status().as_u16();
            let bytes = response
                .into_body()
                .collect()
                .await
                .map_err(|e| RpcError::Transport {
                    method: method.to_string(),
                    message: format!("reading HTTP response body failed: {e}"),
                })?
                .to_bytes();
            conn_task.abort();
            Ok((status, bytes))
        };

        tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| RpcError::Timeout {
                method: method.to_string(),
                timeout: self.timeout,
            })?
    }

    async fn call_https(&self, method: &str, body_str: &str) -> Result<(u16, Bytes), RpcError> {
        // Pass JSON body via stdin (`--data-binary @-`) to avoid Linux's 128 KiB MAX_ARG_STRLEN
        // `E2BIG` limit on large PQ transactions (e.g. multi-20of20-two-inputs is ~626 KiB hex!).
        // Keep optional basic-auth credentials in an ephemeral mode-0600 config file (removed on drop)
        // so credentials never enter argv.
        struct TempAuthFile(PathBuf);
        impl Drop for TempAuthFile {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
            }
        }

        let mut cmd = Command::new("curl");
        cmd.kill_on_drop(true);
        let max_time = self.timeout.as_secs().max(1).to_string();
        cmd.args([
            "-sS",
            "--max-time",
            &max_time,
            "-H",
            "Content-Type: application/json",
            "-w",
            "\n%{http_code}",
            "--data-binary",
            "@-",
        ]);

        let _auth_guard = if let Some((u, p)) = &self.raw_credentials {
            let mut rnd = [0u8; 12];
            let _ = OsRng.try_fill_bytes(&mut rnd);
            let cfg_path = std::env::temp_dir()
                .join(format!("bonsai-fuzz-curl-{}.cfg", hex::encode(rnd)));
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            opts.mode(0o600);
            let mut f = opts.open(&cfg_path).map_err(|e| RpcError::Transport {
                method: method.to_string(),
                message: format!("creating temp curl auth file: {e}"),
            })?;
            let mut line = format!(
                "user = {}\n",
                serde_json::to_string(&format!("{u}:{p}")).unwrap_or_default()
            );
            let write_res = f.write_all(line.as_bytes());
            line.zeroize();
            drop(f);
            if let Err(e) = write_res {
                let _ = fs::remove_file(&cfg_path);
                return Err(RpcError::Transport {
                    method: method.to_string(),
                    message: format!("writing temp curl auth file: {e}"),
                });
            }
            cmd.arg("--config").arg(&cfg_path);
            Some(TempAuthFile(cfg_path))
        } else {
            None
        };

        cmd.arg("--").arg(&self.sanitized_url);
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| RpcError::Transport {
                method: method.to_string(),
                message: format!("spawning curl for HTTPS RPC: {e}"),
            })?;

        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(body_str.as_bytes()).await;
            let _ = stdin.shutdown().await;
            drop(stdin);
        }

        let output =
            tokio::time::timeout(self.timeout + Duration::from_secs(2), child.wait_with_output())
                .await
                .map_err(|_| RpcError::Timeout {
                    method: method.to_string(),
                    timeout: self.timeout,
                })?
                .map_err(|e| RpcError::Transport {
                    method: method.to_string(),
                    message: format!("waiting on curl: {e}"),
                })?;

        if !output.status.success() {
            if output.status.code() == Some(28) {
                return Err(RpcError::Timeout {
                    method: method.to_string(),
                    timeout: self.timeout,
                });
            }
            return Err(RpcError::Transport {
                method: method.to_string(),
                message: format!(
                    "HTTPS RPC to {} failed (curl exit {:?})",
                    self.sanitized_url,
                    output.status.code()
                ),
            });
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let (body_part, code_part) = stdout.rsplit_once('\n').unwrap_or((&stdout, "200"));
        let status = code_part.trim().parse::<u16>().unwrap_or(200);
        Ok((status, Bytes::from(body_part.to_string())))
    }
}

/// Network section of the fork manifest served at `/v1/network`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestNetwork {
    /// Expected to be `"testnet-fork"` on the ephemeral Testnet fork (or `"regtest"` in private Regtest).
    pub kind: String,
    /// Configured network name (e.g. `nu8-fork-1`).
    pub name: String,
    /// Monotonic fork generation integer.
    pub generation: u64,
    /// Hex-encoded 4-byte network magic.
    pub magic: String,
    /// Chain identifier reported by `getblockchaininfo`.
    #[serde(default)]
    pub chain: Option<String>,
    /// NU8 activation height on this fork generation.
    #[serde(rename = "nu8Height")]
    pub nu8_height: u32,
    /// Optional block interval in seconds.
    #[serde(rename = "blockIntervalSeconds", default)]
    pub block_interval_seconds: Option<u64>,
    /// Whether the fork mines with proof of work.
    #[serde(rename = "proofOfWork", default)]
    pub proof_of_work: Option<bool>,
}

/// Seed-point metadata from `/v1/network`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestSeed {
    /// Public Testnet seed height from which this fork branched.
    pub height: u32,
    /// Block hash at `height`.
    pub hash: String,
    /// Optional block timestamp.
    #[serde(default)]
    pub time: Option<u64>,
}

/// Parsed `/v1/network` fork manifest written by `deploy/nu8-fork/nu8fork.py`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForkManifest {
    /// Manifest schema version (expected `1`).
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    /// Network identity and activation parameters.
    pub network: ManifestNetwork,
    /// Seed point on public Testnet history.
    pub seed: ManifestSeed,
    /// ISO-8601 reset timestamp, if present.
    #[serde(rename = "resetAt", default)]
    pub reset_at: Option<String>,
    /// Node build identifier reported when the manifest was written.
    #[serde(rename = "nodeBuild", default)]
    pub node_build: Option<String>,
    /// Public endpoint map (RPC, faucet, ztreamer, etc.).
    #[serde(default)]
    pub endpoints: Value,
}

/// Operator-supplied trusted post-fork checkpoint (`height:block_hash`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    /// Trusted block height (strictly above `seed.height` on a Testnet fork).
    pub height: u32,
    /// Lowercase 64-hex block hash at `height`.
    pub hash: String,
}

impl Checkpoint {
    /// Parses a `HEIGHT:BLOCK_HASH` checkpoint string.
    pub fn parse(s: &str) -> Result<Self> {
        let (h_str, hash_str) = s
            .split_once(':')
            .ok_or_else(|| eyre!("invalid checkpoint {s:?}; expected HEIGHT:BLOCK_HASH"))?;
        let height: u32 = h_str
            .parse()
            .wrap_err_with(|| format!("invalid checkpoint height {h_str:?}"))?;
        let hash = normalize_block_hash(hash_str)
            .wrap_err_with(|| format!("invalid checkpoint hash {hash_str:?}"))?;
        Ok(Self { height, hash })
    }
}

/// Validates and normalizes a 64-hex block hash to lowercase.
pub fn normalize_block_hash(s: &str) -> Result<String> {
    let trimmed = s.trim();
    ensure!(
        trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()),
        "expected 64 hex characters for block hash"
    );
    Ok(trimmed.to_ascii_lowercase())
}

/// Fetches and parses a [`ForkManifest`] from `http://`, `https://`, `file://`, or a local path.
pub async fn fetch_manifest(manifest_url: &str, timeout: Duration) -> Result<ForkManifest> {
    ensure_url_has_no_credentials(manifest_url)?;

    let body = if let Some(file_path) = manifest_url.strip_prefix("file://") {
        fs::read_to_string(file_path)
            .wrap_err_with(|| format!("reading manifest file {file_path}"))?
    } else if manifest_url.starts_with("http://") {
        let parsed = parse_http_url(manifest_url)?;
        http_get_text(&parsed, timeout).await?
    } else if manifest_url.starts_with("https://") {
        https_get_text(manifest_url, timeout).await?
    } else if Path::new(manifest_url).is_file() {
        fs::read_to_string(manifest_url)
            .wrap_err_with(|| format!("reading manifest path {manifest_url}"))?
    } else {
        return Err(eyre!(
            "unsupported manifest URL {manifest_url:?}; expected http://, https://, file://, or local file"
        ));
    };

    let mut manifest: ForkManifest =
        serde_json::from_str(&body).wrap_err("parsing fork manifest JSON")?;
    ensure!(
        manifest.schema_version == 1,
        "unsupported manifest schemaVersion {} (expected 1)",
        manifest.schema_version
    );
    manifest.seed.hash = normalize_block_hash(&manifest.seed.hash)
        .wrap_err("invalid seed.hash in fork manifest")?;
    ensure!(
        !manifest.network.magic.is_empty(),
        "manifest network.magic must not be empty"
    );
    Ok(manifest)
}

async fn http_get_text(parsed: &ParsedHttpUrl, timeout: Duration) -> Result<String> {
    let host_for_addr = parsed.host.trim_matches(['[', ']']);
    let addr_str = format!("{host_for_addr}:{}", parsed.port);

    let req = Request::builder()
        .method(Method::GET)
        .uri(&parsed.path_and_query)
        .header(HOST, format!("{}:{}", parsed.host, parsed.port))
        .body(Full::new(Bytes::new()))
        .wrap_err("building manifest HTTP GET request")?;

    let fut = async {
        let addr = tokio::net::lookup_host(&addr_str)
            .await
            .wrap_err_with(|| format!("resolving manifest host {addr_str}"))?
            .next()
            .ok_or_else(|| eyre!("manifest host {addr_str} resolved to no address"))?;
        let stream = TcpStream::connect(addr)
            .await
            .wrap_err_with(|| format!("connecting to manifest host {addr_str}"))?;
        let io = TokioIo::new(stream);
        let (mut sender, conn) = http1::handshake(io)
            .await
            .wrap_err("manifest HTTP handshake")?;
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender
            .send_request(req)
            .await
            .wrap_err("sending manifest HTTP GET")?;
        let status = resp.status().as_u16();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .wrap_err("reading manifest HTTP response")?
            .to_bytes();
        conn_task.abort();
        ensure!(
            (200..300).contains(&status),
            "manifest HTTP GET returned status {status}"
        );
        String::from_utf8(bytes.to_vec()).wrap_err("manifest response is not valid UTF-8")
    };

    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| eyre!("manifest HTTP GET timed out after {timeout:?}"))?
}

async fn https_get_text(url: &str, timeout: Duration) -> Result<String> {
    let max_time = timeout.as_secs().max(1).to_string();
    let output = Command::new("curl")
        .args(["-fsSL", "--max-time", &max_time, "--", url])
        .output()
        .await
        .wrap_err("fetching HTTPS manifest via curl")?;
    ensure!(
        output.status.success(),
        "HTTPS manifest fetch failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    String::from_utf8(output.stdout).wrap_err("HTTPS manifest is not valid UTF-8")
}

/// Verified fork and node status returned by [`verify_fork_identity`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedForkInfo {
    /// Target network mode (`testnet` or `regtest`).
    pub network_mode: NetworkMode,
    /// Current active tip height on the node.
    pub tip_height: u32,
    /// Current active tip block hash on the node.
    pub tip_hash: String,
    /// NU8 consensus branch ID verified at `tip_height + 1`.
    pub nu8_branch_id: String,
    /// Node build string from `getinfo` or manifest.
    pub node_build: String,
}

/// Verifies the manifest, seed point, trusted post-fork checkpoint, and NU8 activation
/// against the live RPC node.
pub async fn verify_fork_identity(
    manifest: &ForkManifest,
    checkpoint: &Checkpoint,
    rpc: &RpcClient,
    allow_regtest: bool,
) -> Result<VerifiedForkInfo> {
    let network_mode = match manifest.network.kind.as_str() {
        "testnet-fork" => {
            ensure!(
                checkpoint.height > manifest.seed.height,
                "checkpoint height {} must be strictly above manifest seed height {}",
                checkpoint.height,
                manifest.seed.height
            );
            NetworkMode::Testnet
        }
        "regtest" if allow_regtest => {
            ensure!(
                checkpoint.height >= manifest.seed.height,
                "checkpoint height {} must be at or above manifest seed height {}",
                checkpoint.height,
                manifest.seed.height
            );
            NetworkMode::Regtest
        }
        other => {
            return Err(eyre!(
                "manifest network.kind is {other:?}, expected \"testnet-fork\""
            ));
        }
    };

    // 1. Verify manifest seed height/hash is on the active chain.
    let seed_hash_rpc: String = serde_json::from_value(
        rpc.call("getblockhash", json!([manifest.seed.height]))
            .await
            .wrap_err("checking manifest seed height on active chain")?,
    )
    .wrap_err("parsing getblockhash for seed height")?;
    let seed_hash_rpc = normalize_block_hash(&seed_hash_rpc)?;
    ensure!(
        seed_hash_rpc == manifest.seed.hash,
        "seed hash mismatch at height {}: node has {seed_hash_rpc}, manifest has {}",
        manifest.seed.height,
        manifest.seed.hash
    );

    // 2. Verify trusted checkpoint hash at checkpoint height.
    let ckpt_hash_rpc: String = serde_json::from_value(
        rpc.call("getblockhash", json!([checkpoint.height]))
            .await
            .wrap_err("checking trusted checkpoint height on active chain")?,
    )
    .wrap_err("parsing getblockhash for checkpoint height")?;
    let ckpt_hash_rpc = normalize_block_hash(&ckpt_hash_rpc)?;
    ensure!(
        ckpt_hash_rpc == checkpoint.hash,
        "checkpoint hash mismatch at height {}: node has {ckpt_hash_rpc}, expected {}",
        checkpoint.height,
        checkpoint.hash
    );

    // 3. Verify NU8 activation at the intended spending height (`tip + 1`) and non-Mainnet chain.
    let info = rpc
        .call("getblockchaininfo", json!([]))
        .await
        .wrap_err("querying getblockchaininfo")?;
    if let Some(node_chain) = info.get("chain").and_then(Value::as_str) {
        ensure!(
            node_chain != "main",
            "refusing to run against Mainnet node (chain = \"main\")"
        );
        if let Some(manifest_chain) = &manifest.network.chain {
            ensure!(
                manifest_chain == node_chain,
                "node chain {node_chain:?} does not match manifest chain {manifest_chain:?}"
            );
        }
    }
    let tip_height: u32 = info
        .get("blocks")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| eyre!("missing integer `blocks` in getblockchaininfo"))?;
    ensure!(
        tip_height >= checkpoint.height,
        "node tip height {tip_height} is below trusted checkpoint height {}",
        checkpoint.height
    );
    let tip_hash = match info.get("bestblockhash").and_then(Value::as_str) {
        Some(h) => normalize_block_hash(h)?,
        None => {
            let h: String = serde_json::from_value(
                rpc.call("getblockhash", json!([tip_height]))
                    .await
                    .wrap_err("fetching best block hash")?,
            )?;
            normalize_block_hash(&h)?
        }
    };

    let next_height = tip_height.saturating_add(1);
    ensure!(
        next_height >= manifest.network.nu8_height,
        "NU8 is not yet active at next block {next_height} (activates at {})",
        manifest.network.nu8_height
    );

    let nu8_expected = NetworkUpgrade::Nu8
        .branch_id()
        .ok_or_else(|| eyre!("NU8 has no consensus branch ID"))?
        .to_string();
    let next_branch = info
        .get("consensus")
        .and_then(|c| c.get("nextblock"))
        .and_then(Value::as_str)
        .ok_or_else(|| eyre!("missing `consensus.nextblock` in getblockchaininfo"))?;
    ensure!(
        next_branch.eq_ignore_ascii_case(&nu8_expected),
        "next block {next_height} consensus branch is {next_branch}, expected NU8 {nu8_expected}"
    );

    // 4. Read node build string.
    let node_build = match rpc.call("getinfo", json!([])).await {
        Ok(v) => v
            .get("build")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .or_else(|| manifest.node_build.clone())
            .unwrap_or_else(|| "unknown".to_string()),
        Err(_) => manifest
            .node_build
            .clone()
            .unwrap_or_else(|| "unknown".to_string()),
    };

    Ok(VerifiedForkInfo {
        network_mode,
        tip_height,
        tip_hash,
        nu8_branch_id: nu8_expected,
        node_build,
    })
}

/// Re-fetches the manifest from `manifest_url` and checks that generation, magic, name,
/// seed, checkpoint, and NU8 activation all still match the initialized run state.
pub async fn recheck_fork_identity(
    manifest_url: &str,
    expected_manifest: &ForkManifest,
    expected_checkpoint: &Checkpoint,
    rpc: &RpcClient,
    allow_regtest: bool,
    timeout: Duration,
) -> Result<VerifiedForkInfo> {
    let live_manifest = fetch_manifest(manifest_url, timeout)
        .await
        .wrap_err("re-fetching fork manifest during identity check")?;
    ensure!(
        live_manifest.network.generation == expected_manifest.network.generation,
        "fork generation mismatch: journal is pinned to generation {}, live manifest reports generation {} (stop submissions and initialize a new state directory)",
        expected_manifest.network.generation,
        live_manifest.network.generation
    );
    ensure!(
        live_manifest.network.magic == expected_manifest.network.magic
            && live_manifest.network.name == expected_manifest.network.name
            && live_manifest.network.kind == expected_manifest.network.kind,
        "fork network identity mismatch: journal has {}/{}/{}, live manifest has {}/{}/{}",
        expected_manifest.network.kind,
        expected_manifest.network.name,
        expected_manifest.network.magic,
        live_manifest.network.kind,
        live_manifest.network.name,
        live_manifest.network.magic
    );
    ensure!(
        live_manifest.seed.height == expected_manifest.seed.height
            && live_manifest.seed.hash == expected_manifest.seed.hash,
        "fork seed mismatch: journal has {}:{}, live manifest has {}:{}",
        expected_manifest.seed.height,
        expected_manifest.seed.hash,
        live_manifest.seed.height,
        live_manifest.seed.hash
    );

    verify_fork_identity(&live_manifest, expected_checkpoint, rpc, allow_regtest).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_url_strips_credentials() {
        assert_eq!(
            sanitize_url("http://user:secretpass@127.0.0.1:18232/rpc"),
            "http://127.0.0.1:18232/rpc"
        );
        assert_eq!(
            sanitize_url("https://fork.example.org/v1/network"),
            "https://fork.example.org/v1/network"
        );
        assert!(ensure_url_has_no_credentials("http://u:p@host/v1/network").is_err());
        assert!(ensure_url_has_no_credentials("http://host/v1/network").is_ok());
    }

    #[test]
    fn checkpoint_parsing_validates_format() {
        let hash = "aA".repeat(32);
        let ckpt = Checkpoint::parse(&format!("4726100:{hash}")).expect("valid checkpoint");
        assert_eq!(ckpt.height, 4_726_100);
        assert_eq!(ckpt.hash, "aa".repeat(32));
        assert!(Checkpoint::parse("notanumber:00").is_err());
        assert!(Checkpoint::parse("100:deadbeef").is_err());
    }
}
