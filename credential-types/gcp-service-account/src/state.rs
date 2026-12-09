//! The type's `state`: opaque to the host, sealed with the secrets (at most 64 KiB). Here: the
//! access token and when it stops working.

use serde::{Deserialize, Serialize};

pub const MAX_STATE: usize = 64 * 1024;
/// The longest access token the type accepts (Google's are about 200 to 2000 characters).
pub const MAX_TOKEN: usize = 4096;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub v: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    /// Seconds since the epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

/// A token is sent as `Bearer <token>`: printable characters of the kinds Google's tokens use,
/// nothing that could break a header.
pub fn is_token(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= MAX_TOKEN
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'-' | b'='))
}

impl State {
    pub fn decode(bytes: &[u8]) -> Result<State, &'static str> {
        if bytes.is_empty() {
            return Ok(State {
                v: 1,
                ..State::default()
            });
        }
        if bytes.len() > MAX_STATE {
            return Err("the credential's state is too large");
        }
        let s: State = serde_json::from_slice(bytes).map_err(|_| "the credential's state is unreadable")?;
        if s.v != 1 {
            return Err("the credential's state has an unknown version");
        }
        if s.access_token.as_deref().is_some_and(|t| !is_token(t)) {
            return Err("the credential's state is unreadable");
        }
        Ok(s)
    }

    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        let b = serde_json::to_vec(self).map_err(|_| "the credential's state can't be written")?;
        if b.len() > MAX_STATE {
            return Err("the credential's state is too large");
        }
        Ok(b)
    }
}
