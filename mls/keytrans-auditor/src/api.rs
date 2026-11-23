// SPDX-License-Identifier: MIT
//! The log's three audit doors, and the other auditors' published heads.
//!
//! [`LogApi`] is what the run loop needs from the network; [`HttpApi`] is
//! that over blocking HTTPS. The tests put an in-process log behind the same
//! trait.

use std::time::Duration;

use peachy_keytrans::suite::PUBLIC_KEY_LEN;

/// The door's path prefix.
pub const PREFIX: &str = "/kt/audit/v1";

/// The most bytes a `/config` answer may take.
const CONFIG_MAX_BYTES: u64 = 64 * 1024;
/// The most bytes a feed may take. A feed of more than one entry is at most
/// 4 MiB; a single entry is always served whole, so the cap is looser.
const FEED_MAX_BYTES: u64 = 64 * 1024 * 1024;
/// The most bytes a peer's `head.bin` may take: an `AuditHead` (at most 512)
/// and a root.
const PEER_MAX_BYTES: u64 = 4 * 1024;

/// What went wrong talking to the log or a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiError {
    /// The network, a timeout, a 5xx: try again later.
    Transient(String),
    /// `429`: try again after this many seconds.
    RateLimited(u64),
    /// The door refused the request: `401`, `403`, `404`, `400` and the
    /// like. Waiting does not change it.
    Refused {
        /// The HTTP status.
        status: u16,
        /// The `error` code of the body, if it had one.
        code: Option<String>,
    },
}

impl core::fmt::Display for ApiError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ApiError::Transient(m) => write!(f, "{m}"),
            ApiError::RateLimited(s) => write!(f, "rate limited for {s} s"),
            ApiError::Refused { status, code } => match code {
                Some(c) => write!(f, "refused: {status} {c}"),
                None => write!(f, "refused: {status}"),
            },
        }
    }
}

/// The log's answer to a submitted head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Submitted {
    /// `204`: kept, or byte-identical to the head kept.
    Kept,
    /// `400`, `403` or `409` with this `error` code (`stale`,
    /// `bad_signature`, `outside_log`, `wrong_timestamp`, `not_your_key`,
    /// `malformed`).
    Refused(String),
}

/// The doors, as the run loop calls them.
pub trait LogApi {
    /// `GET /config`: the JSON body.
    fn config(&mut self) -> Result<String, ApiError>;
    /// `GET /entries`: an `AuditFeed`'s bytes. `key` names the key whose log
    /// signatures the feed carries, when the token has two.
    fn entries(
        &mut self,
        from: u64,
        limit: usize,
        wait_s: u64,
        key: Option<&[u8; PUBLIC_KEY_LEN]>,
    ) -> Result<Vec<u8>, ApiError>;
    /// `POST /heads` with an `AuditHead`'s bytes.
    fn submit(&mut self, head: &[u8]) -> Result<Submitted, ApiError>;
    /// Another auditor's published `head.bin`, from `url`, without the token.
    fn fetch_peer(&mut self, url: &str) -> Result<Vec<u8>, ApiError>;
}

/// [`LogApi`] over blocking HTTPS (rustls, Mozilla's roots).
pub struct HttpApi {
    agent: ureq::Agent,
    base: String,
    authorization: String,
}

/// The `error` code of a JSON refusal body.
fn error_code(body: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()?
        .get("error")?
        .as_str()
        .map(str::to_string)
}

fn transient(err: ureq::Error) -> ApiError {
    ApiError::Transient(err.to_string())
}

impl HttpApi {
    /// A client for the API at `base` (no trailing slash) with `token`.
    pub fn new(base: &str, token: &str) -> HttpApi {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            // A long poll is held up to 30 s.
            .timeout_global(Some(Duration::from_secs(75)))
            // A redirect is answered as it is, never followed: the token
            // goes to the configured host only.
            .max_redirects(0)
            .user_agent(concat!("peachy-kt-auditor/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        HttpApi {
            agent,
            base: base.trim_end_matches('/').to_string(),
            authorization: format!("Bearer {token}"),
        }
    }

    fn get(&self, path_and_query: &str, max: u64) -> Result<Vec<u8>, ApiError> {
        let url = format!("{}{PREFIX}{path_and_query}", self.base);
        let mut resp = self
            .agent
            .get(&url)
            .header("Authorization", &self.authorization)
            .call()
            .map_err(transient)?;
        let status = resp.status().as_u16();
        let retry_after = resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok());
        let body = resp
            .body_mut()
            .with_config()
            .limit(max)
            .read_to_vec()
            .map_err(transient)?;
        classify(status, retry_after, body)
    }
}

/// A non-2xx answer as an [`ApiError`]; a 200 as its body.
fn classify(status: u16, retry_after: Option<u64>, body: Vec<u8>) -> Result<Vec<u8>, ApiError> {
    match status {
        200 => Ok(body),
        429 => Err(ApiError::RateLimited(retry_after.unwrap_or(60).max(1))),
        500..=599 => Err(ApiError::Transient(format!("HTTP {status}"))),
        _ => Err(ApiError::Refused {
            status,
            code: error_code(&String::from_utf8_lossy(&body)),
        }),
    }
}

impl LogApi for HttpApi {
    fn config(&mut self) -> Result<String, ApiError> {
        let body = self.get("/config", CONFIG_MAX_BYTES)?;
        String::from_utf8(body).map_err(|_| ApiError::Transient("/config is not UTF-8".into()))
    }

    fn entries(
        &mut self,
        from: u64,
        limit: usize,
        wait_s: u64,
        key: Option<&[u8; PUBLIC_KEY_LEN]>,
    ) -> Result<Vec<u8>, ApiError> {
        let mut q = format!("/entries?from={from}&limit={limit}&wait={wait_s}");
        if let Some(k) = key {
            q.push_str("&key=");
            q.push_str(&hex::encode(k));
        }
        self.get(&q, FEED_MAX_BYTES)
    }

    fn submit(&mut self, head: &[u8]) -> Result<Submitted, ApiError> {
        let url = format!("{}{PREFIX}/heads", self.base);
        let mut resp = self
            .agent
            .post(&url)
            .header("Authorization", &self.authorization)
            .content_type("application/octet-stream")
            .send(head)
            .map_err(transient)?;
        let status = resp.status().as_u16();
        let retry_after = resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok());
        let body = resp
            .body_mut()
            .with_config()
            .limit(CONFIG_MAX_BYTES)
            .read_to_vec()
            .map_err(transient)?;
        match status {
            204 | 200 => Ok(Submitted::Kept),
            400 | 403 | 409 => {
                let code = error_code(&String::from_utf8_lossy(&body));
                Ok(Submitted::Refused(
                    code.unwrap_or_else(|| format!("HTTP {status}")),
                ))
            }
            _ => classify(status, retry_after, body).map(|_| Submitted::Kept),
        }
    }

    fn fetch_peer(&mut self, url: &str) -> Result<Vec<u8>, ApiError> {
        let mut resp = self.agent.get(url).call().map_err(transient)?;
        let status = resp.status().as_u16();
        let body = resp
            .body_mut()
            .with_config()
            .limit(PEER_MAX_BYTES)
            .read_to_vec()
            .map_err(transient)?;
        classify(status, None, body)
    }
}
