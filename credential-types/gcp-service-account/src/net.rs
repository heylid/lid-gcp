//! What the type needs from the host, as a trait (the component uses the WIT imports; unit tests
//! use a fake), and the checks on every answer.

use crate::redact::Redactor;

pub struct HttpReq {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub struct HttpResp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub trait Host {
    fn http(&mut self, req: HttpReq) -> Result<HttpResp, String>;
    fn now(&self) -> u64;
    fn log(&mut self, line: &str);
}

/// Why a call to Google failed.
#[derive(Debug, PartialEq, Eq)]
pub enum Fail {
    /// Google refused the key (`invalid_grant`, `invalid_client`): during `refresh`, the credential
    /// needs a new key.
    Auth(String),
    /// Google refused the request itself (a 4xx that is not throttling and not about the clock):
    /// what the user gave, as far as the type can tell. Like `Auth` it is the user's to fix.
    Refused(String),
    /// Anything else: the network, throttling, Google's errors, an answer the type can't read.
    Other(String),
}

impl Fail {
    pub fn message(self) -> String {
        match self {
            Fail::Auth(m) | Fail::Refused(m) | Fail::Other(m) => m,
        }
    }
}

/// The largest answer the type reads (the host's cap is 1 MiB; the token endpoint answers in a
/// few hundred bytes).
pub const MAX_RESPONSE: usize = 64 * 1024;

/// Sends a request; a host error, a redirect (never followed) or an oversized answer is `Other`.
pub fn send<H: Host>(h: &mut H, red: &Redactor, what: &str, req: HttpReq) -> Result<HttpResp, Fail> {
    match h.http(req) {
        Err(reason) => Err(Fail::Other(format!(
            "{what}: the request failed ({})",
            red.clean(&reason, 100)
        ))),
        Ok(r) if (300..400).contains(&r.status) => Err(Fail::Other(format!(
            "{what}: Google answered with a redirect ({}), which Lid does not follow",
            r.status
        ))),
        Ok(r) if r.body.len() > MAX_RESPONSE => Err(Fail::Other(format!("{what}: the answer is too large"))),
        Ok(r) => {
            h.log(&red.clean(&format!("{what}: status {}", r.status), 200));
            Ok(r)
        }
    }
}

/// Retrying may help: throttled or a server error.
pub fn transient(status: u16) -> bool {
    status == 429 || status >= 500
}
