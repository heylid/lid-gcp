//! The service-account key: its checks (contract amendment 4.3; §1.6) and the RS256 JWT that
//! asks Google's token endpoint for an access token (amendment 4.4).
//!
//! Every refusal here is a fixed message: nothing from the key, the assertion or the signature is
//! ever put in an error.

use rsa::{
    RsaPrivateKey,
    pkcs1v15::SigningKey,
    pkcs8::DecodePrivateKey,
    signature::{SignatureEncoding, Signer},
    traits::PublicKeyParts,
};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::util::base64url;

/// The most the `key_json` value may be, in bytes (a real key file is about 2.4 KiB; the field's
/// `max-length` says the same in characters).
pub const MAX_KEY_JSON: usize = 8192;
/// The only token endpoint the type ever posts to, and the JWT's `aud`.
pub const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
/// The access token's scopes, space separated: `cloud-platform`, and `userinfo.email` because
/// GKE's auth plugin asks for both (#117 contract §4.3).
pub const SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/userinfo.email";
/// A JWT's lifetime in seconds (Google's maximum).
pub const JWT_LIFETIME: u64 = 3600;
pub const MIN_BITS: usize = 2048;
pub const MAX_BITS: usize = 4096;

/// Why a key is refused: a fixed text, never the key's content.
pub type KeyError = &'static str;

#[derive(Deserialize)]
struct KeyFile {
    r#type: String,
    client_email: String,
    private_key: String,
    private_key_id: String,
    /// `Some` for anything present, `null` included: only an absent `token_uri` is allowed.
    #[serde(default, deserialize_with = "present")]
    token_uri: Option<serde_json::Value>,
    #[serde(default)]
    project_id: Option<String>,
}

fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<serde_json::Value>, D::Error> {
    serde_json::Value::deserialize(d).map(Some)
}

pub struct ServiceAccount {
    pub client_email: String,
    pub private_key_id: String,
    /// Only a well-formed project id; anything else is dropped (it is a hint).
    pub project_id: Option<String>,
    /// The `private_key` text and the PEM's base64 body, for redaction.
    pub private_key_text: String,
    pub pem_body: String,
    key: RsaPrivateKey,
}

fn is_hex40(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_label(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// `^[a-z0-9-]{1,63}@[a-z0-9-]{1,63}\.iam\.gserviceaccount\.com$`
pub fn is_client_email(s: &str) -> bool {
    let Some((name, rest)) = s.split_once('@') else {
        return false;
    };
    let Some(project) = rest.strip_suffix(".iam.gserviceaccount.com") else {
        return false;
    };
    is_label(name) && is_label(project)
}

/// `^[a-z][a-z0-9-]{4,28}[a-z0-9]$`
fn is_project_id(s: &str) -> bool {
    let b = s.as_bytes();
    (6..=30).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && (b[b.len() - 1].is_ascii_lowercase() || b[b.len() - 1].is_ascii_digit())
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// The PEM's base64 body (between the header and footer, whitespace removed), for redaction.
fn pem_body(pem: &str) -> String {
    pem.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----"))
        .collect()
}

/// The deepest `[`/`{` nesting a key file may have (a real one has 1). Counted over the text, outside
/// strings, so what the parser skips in an ignored field is bounded too.
const MAX_DEPTH: usize = 8;

fn too_deep(text: &str) -> bool {
    let (mut depth, mut in_str, mut esc) = (0usize, false, false);
    for b in text.bytes() {
        if in_str {
            match (esc, b) {
                (true, _) => esc = false,
                (false, b'\\') => esc = true,
                (false, b'"') => in_str = false,
                _ => {}
            }
        } else {
            match b {
                b'"' => in_str = true,
                b'[' | b'{' => {
                    depth += 1;
                    if depth > MAX_DEPTH {
                        return true;
                    }
                }
                b']' | b'}' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
    }
    false
}

/// Checks the key file and returns the account, or a fixed reason (amendment 4.3): a JSON object
/// of at most 8192 bytes with `type` `service_account`; `client_email` of a service account;
/// `private_key_id` 40 hex characters; `private_key` a PEM PKCS#8 RSA key of 2048 to 4096 bits
/// with the public exponent 65537; `token_uri` absent or exactly Google's. Other fields are
/// ignored.
pub fn parse(key_json: &str) -> Result<ServiceAccount, KeyError> {
    if key_json.len() > MAX_KEY_JSON {
        return Err("the service account key is too large (8192 bytes at most)");
    }
    // serde would also read a JSON array as a struct: only an object is a key file.
    if !key_json.trim_start().starts_with('{') {
        return Err("the service account key is not a JSON object");
    }
    if too_deep(key_json) {
        return Err("the service account key is nested too deeply");
    }
    let f: KeyFile = serde_json::from_str(key_json)
        .map_err(|_| "the service account key is not the JSON of a service account key")?;
    if f.r#type != "service_account" {
        return Err("the key's type is not service_account");
    }
    if !is_client_email(&f.client_email) {
        return Err("the key's client_email is not a service account's address");
    }
    if !is_hex40(&f.private_key_id) {
        return Err("the key's private_key_id is not 40 hexadecimal characters");
    }
    if let Some(u) = &f.token_uri
        && u.as_str() != Some(TOKEN_URL)
    {
        return Err("the key's token_uri is not Google's token endpoint");
    }
    let pem = f.private_key.trim();
    if !pem.starts_with("-----BEGIN PRIVATE KEY-----") || !pem.ends_with("-----END PRIVATE KEY-----") {
        return Err("the key's private_key is not a PEM PKCS#8 private key");
    }
    let key =
        RsaPrivateKey::from_pkcs8_pem(pem).map_err(|_| "the key's private_key is not a PKCS#8 RSA private key")?;
    let bits = key.n().bits();
    if !(MIN_BITS..=MAX_BITS).contains(&bits) {
        return Err("the key's RSA key is not 2048 to 4096 bits");
    }
    if key.e() != &rsa::BigUint::from(65537u32) {
        return Err("the key's RSA public exponent is not 65537");
    }
    Ok(ServiceAccount {
        pem_body: pem_body(pem),
        private_key_text: f.private_key,
        client_email: f.client_email,
        private_key_id: f.private_key_id,
        project_id: f.project_id.filter(|p| is_project_id(p)),
        key,
    })
}

#[derive(Serialize)]
struct Header<'a> {
    alg: &'static str,
    typ: &'static str,
    kid: &'a str,
}

/// What the assertion asks Google for: an access token with scopes, or an ID token for an audience.
#[derive(Clone, Copy)]
pub enum Ask<'a> {
    AccessToken,
    IdToken { audience: &'a str },
}

#[derive(Serialize)]
struct Claims<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_audience: Option<&'a str>,
    iat: u64,
    exp: u64,
}

impl ServiceAccount {
    /// The signed assertion (`header.claims.signature`, base64url) valid from `now` for an hour.
    pub fn assertion(&self, now: u64) -> Result<String, KeyError> {
        self.assertion_for(now, Ask::AccessToken)
    }

    /// The same, asking for what `ask` says: a `scope` claim for an access token, a
    /// `target_audience` claim for an ID token (never both).
    pub fn assertion_for(&self, now: u64, ask: Ask<'_>) -> Result<String, KeyError> {
        const FAILED: KeyError = "the assertion could not be signed";
        let header = serde_json::to_vec(&Header {
            alg: "RS256",
            typ: "JWT",
            kid: &self.private_key_id,
        })
        .map_err(|_| FAILED)?;
        let claims = serde_json::to_vec(&Claims {
            iss: &self.client_email,
            sub: &self.client_email,
            aud: TOKEN_URL,
            scope: matches!(ask, Ask::AccessToken).then_some(SCOPE),
            target_audience: match ask {
                Ask::IdToken { audience } => Some(audience),
                Ask::AccessToken => None,
            },
            iat: now,
            exp: now + JWT_LIFETIME,
        })
        .map_err(|_| FAILED)?;
        let input = format!("{}.{}", base64url(&header), base64url(&claims));
        // PKCS#1 v1.5 with SHA-256 (RS256): deterministic, no randomness (the host offers none).
        let sig = SigningKey::<Sha256>::new(self.key.clone())
            .try_sign(input.as_bytes())
            .map_err(|_| FAILED)?;
        Ok(format!("{input}.{}", base64url(&sig.to_bytes())))
    }
}
