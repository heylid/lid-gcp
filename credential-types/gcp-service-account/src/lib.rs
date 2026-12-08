//! The `gcp-service-account` credential type (lid:credential-type@0.1.0; contract §6 and
//! amendment 4 of heylid/lid-system-docs#96): authenticates requests to Google's Vertex AI with
//! a service account's access token, which it gets by signing an RS256 JWT with the account's key
//! and exchanging it at Google's token endpoint.
//!
//! The logic is written against [`net::Host`]; the component's exports (wasm32 only) pass the
//! WIT imports in. Nothing here trusts its input: the key is checked again before anything is
//! signed (§1.6), every answer is size-capped, parsed strictly and never echoed whole (§1.7), and
//! no message carries the key, the assertion or a token.

#[allow(dead_code, clippy::all, unsafe_op_in_unsafe_fn)]
mod bindings {
    wit_bindgen::generate!({ path: "../../wit", world: "credential-type" });
}

pub mod key;
pub mod net;
pub mod redact;
pub mod state;
pub mod token;
pub mod util;

pub use bindings::lid::credential_type::types::ErrorKind;
pub use bindings::lid::credential_type::types::{
    AppliesTo, CommandDef, Delivery, Field, FieldKind, OnResponseResult, Refreshed, Request, ResponseMeta, Step,
    StepError, Stored, TypeMetadata,
};
use key::{MAX_KEY_JSON, ServiceAccount};
use net::{Fail, Host};
use state::State;

pub const SLUG: &str = "gcp-service-account";
pub const KEY_FIELD: &str = "key_json";
pub const OAUTH_HOST: &str = "oauth2.googleapis.com";
/// Vertex's `global` endpoint (amendment 4.2).
pub const GLOBAL_HOST: &str = "aiplatform.googleapis.com";
/// The Vertex AI generative AI locations, each reached at `<location>-aiplatform.googleapis.com`
/// (amendment 4.2). Taken from Google's list of Vertex AI generative AI locations,
/// <https://cloud.google.com/vertex-ai/generative-ai/docs/learn/locations> (the Google, partner
/// and open-model tables; read on 2026-12-07). A location not in it needs a new release of the
/// type, and lid-profiles' save check refuses it by name.
pub const LOCATIONS: &[&str] = &[
    // United States
    "us-west1",
    "us-west4",
    "us-central1",
    "us-east1",
    "us-east4",
    "us-east5",
    "us-south1",
    // Americas
    "northamerica-northeast1",
    "southamerica-east1",
    // Europe
    "europe-west2",
    "europe-west1",
    "europe-west4",
    "europe-west6",
    "europe-west3",
    "europe-north1",
    "europe-central2",
    "europe-west8",
    "europe-southwest1",
    "europe-west9",
    // Asia Pacific
    "asia-south1",
    "asia-southeast1",
    "asia-east2",
    "asia-east1",
    "asia-northeast1",
    "australia-southeast1",
    "asia-northeast3",
    // Middle East
    "me-west1",
    "me-central1",
    "me-central2",
];
pub const HEADERS: &[&str] = &["authorization"];
/// Renew the access token when it has less than this left (the host's scheduler asks 5 minutes
/// ahead).
pub const RENEW_BEFORE: u64 = 600;

/// The hosts the type's credentials may reach (amendment 4.2): exact names, no `*`. The token
/// endpoint is for the type's own `http-request`; Vertex's are what `apply` authenticates.
pub fn host_patterns() -> Vec<String> {
    let mut v = vec![OAUTH_HOST.to_string(), GLOBAL_HOST.to_string()];
    v.extend(LOCATIONS.iter().map(|l| format!("{l}-aiplatform.googleapis.com")));
    v
}

fn vertex_host(host: &str) -> bool {
    host == GLOBAL_HOST
        || host
            .strip_suffix("-aiplatform.googleapis.com")
            .is_some_and(|l| LOCATIONS.contains(&l))
}

pub fn metadata_fields() -> Vec<Field> {
    vec![Field {
        name: KEY_FIELD.into(),
        label: "Service account key (JSON)".into(),
        kind: FieldKind::Secret,
        required: true,
        max_length: MAX_KEY_JSON as u32,
        pattern: None,
        options: vec![],
        shown_when: None,
    }]
}

pub fn metadata() -> TypeMetadata {
    TypeMetadata {
        slug: SLUG.into(),
        name: "Google Cloud service account".into(),
        description: "Authenticates requests to Vertex AI with a Google Cloud service account's key: Lid signs a short-lived assertion with it and keeps the access token it gets.".into(),
        fields: metadata_fields(),
        commands: vec![CommandDef { name: "connect".into(), label: "Connect".into(), applies_to: AppliesTo::New }],
        host_patterns: host_patterns(),
        headers: HEADERS.iter().map(|s| s.to_string()).collect(),
        body_hash: false,
        delivery: Delivery::Proxy,
        on_response: false,
    }
}

/// The key file among the values: exactly `key_json`, once, and nothing else.
fn key_from_values(input: &[(String, String)]) -> Result<&str, String> {
    let mut found = None;
    for (k, v) in input {
        if k != KEY_FIELD {
            return Err("the credential takes only key_json".into());
        }
        if found.replace(v.as_str()).is_some() {
            return Err("key_json is given twice".into());
        }
    }
    found.ok_or_else(|| "key_json is required".into())
}

fn stored_from(acct: &ServiceAccount, key_json: &str, state: &State, expires_at: u64) -> Result<Stored, Fail> {
    let mut fields = vec![("client_email".to_string(), acct.client_email.clone())];
    if let Some(p) = &acct.project_id {
        fields.push(("project_id".to_string(), p.clone()));
    }
    Ok(Stored {
        secrets: vec![(KEY_FIELD.to_string(), key_json.to_string())],
        fields,
        state: state.encode().map_err(|e| Fail::Other(e.into()))?,
        expires_at: Some(expires_at),
    })
}

/// An error step for what the user gave or Google refusing it (`type_error`, 422).
fn refused(message: impl Into<String>) -> Step {
    Step::Error(StepError {
        kind: ErrorKind::Refused,
        message: message.into(),
    })
}

/// A failure as a step (amendment 5.2): `Auth` and `Refused` are the user's to fix; `Other` is the
/// provider's (unreachable, throttling, failing, an answer the type can't read).
fn fail_step(f: Fail) -> Step {
    let kind = match &f {
        Fail::Auth(_) | Fail::Refused(_) => ErrorKind::Refused,
        Fail::Other(_) => ErrorKind::Provider,
    };
    Step::Error(StepError {
        kind,
        message: f.message(),
    })
}

/// `connect`: checks the key, exchanges once to prove it works, and stores it with the first
/// token. The account's email (and the project, as a hint) are shown on the credential.
pub fn command<H: Host>(
    h: &mut H,
    name: &str,
    input: &[(String, String)],
    existing: Option<&Stored>,
    continuation: Option<&[u8]>,
) -> Step {
    if name != "connect" {
        return refused("unknown command");
    }
    if existing.is_some() {
        return refused("connect is for a new credential");
    }
    if continuation.is_some() {
        return refused("there is nothing to continue");
    }
    if input.is_empty() {
        return Step::Form((metadata_fields(), Vec::new()));
    }
    let key_json = match key_from_values(input) {
        Ok(k) => k,
        Err(e) => return refused(e),
    };
    let acct = match key::parse(key_json) {
        Ok(a) => a,
        Err(e) => return refused(e),
    };
    let res = token::exchange(h, &acct, key_json).and_then(|(st, exp)| stored_from(&acct, key_json, &st, exp));
    match res {
        Ok(s) => Step::Store(s),
        Err(f) => fail_step(f),
    }
}

pub fn refresh<H: Host>(h: &mut H, current: &Stored) -> Refreshed {
    const INVALID: &str = "the stored credential is invalid; connect it again";
    let Some((_, key_json)) = current.secrets.iter().find(|(k, _)| k == KEY_FIELD) else {
        return Refreshed::NeedsReauth(INVALID.into());
    };
    let Ok(acct) = key::parse(key_json) else {
        return Refreshed::NeedsReauth(INVALID.into());
    };
    let Ok(st) = State::decode(&current.state) else {
        return Refreshed::NeedsReauth(INVALID.into());
    };
    let now = h.now();
    if st.access_token.is_some() && st.expires_at.is_some_and(|e| e > now + RENEW_BEFORE) {
        return Refreshed::Unchanged;
    }
    match token::exchange(h, &acct, key_json).and_then(|(st, exp)| stored_from(&acct, key_json, &st, exp)) {
        Ok(s) => Refreshed::New(s),
        Err(Fail::Auth(m) | Fail::Refused(m)) => Refreshed::NeedsReauth(m),
        Err(Fail::Other(m)) => {
            // Transient: the host keeps the stored credential and retries with backoff; `apply`
            // refuses once the token expires.
            h.log(&format!("refresh failed: {m}"));
            Refreshed::Failed(m)
        }
    }
}

/// The host of an `https://host[:443]/...` URL, lower-cased; `None` for anything else (another
/// scheme, user info, another port, an IP literal or a malformed authority).
fn https_host(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.strip_suffix(":443").unwrap_or(authority);
    let ok = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        && !host.ends_with('.');
    ok.then(|| host.to_ascii_lowercase())
}

/// Authentication for a Vertex request: `authorization: Bearer <token>`. Only Vertex's hosts
/// (the token endpoint is not one: nothing Lid calls needs a token there). The key is not read.
pub fn apply(h: &impl Host, req: &Request, current: &Stored) -> Result<Vec<(String, String)>, String> {
    let host = https_host(&req.url).ok_or("this credential authenticates https requests to Vertex AI only")?;
    if !vertex_host(&host) {
        return Err("this credential authenticates requests to Vertex AI only".into());
    }
    let st = State::decode(&current.state).map_err(String::from)?;
    let (Some(token), Some(expires_at)) = (st.access_token, st.expires_at) else {
        return Err("the credential has no access token yet".into());
    };
    if expires_at <= h.now() {
        return Err("the credential's access token has expired".into());
    }
    Ok(vec![("authorization".to_string(), format!("Bearer {token}"))])
}

pub fn on_response(_meta: &ResponseMeta) -> OnResponseResult {
    OnResponseResult::Allow
}

// ---- the component's exports ----

/// The only randomness source in the component: none (see Cargo.toml). A caller gets an error.
#[cfg(target_arch = "wasm32")]
fn no_randomness(_buf: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}
#[cfg(target_arch = "wasm32")]
getrandom::register_custom_getrandom!(no_randomness);

#[cfg(target_arch = "wasm32")]
mod component {
    use super::bindings::lid::credential_type::host;
    use super::*;

    struct Wasm;

    impl Host for Wasm {
        fn http(&mut self, req: net::HttpReq) -> Result<net::HttpResp, String> {
            host::http_request(&host::HttpReq {
                method: req.method,
                url: req.url,
                headers: req.headers,
                body: req.body,
            })
            .map(|r| net::HttpResp {
                status: r.status,
                headers: r.headers,
                body: r.body,
            })
        }
        fn now(&self) -> u64 {
            host::now()
        }
        fn log(&mut self, line: &str) {
            host::log(line)
        }
    }

    struct Component;

    impl bindings::Guest for Component {
        fn metadata() -> TypeMetadata {
            super::metadata()
        }
        fn command(
            name: String,
            input: Vec<(String, String)>,
            existing: Option<Stored>,
            continuation: Option<Vec<u8>>,
        ) -> Step {
            super::command(&mut Wasm, &name, &input, existing.as_ref(), continuation.as_deref())
        }
        fn refresh(current: Stored) -> Refreshed {
            super::refresh(&mut Wasm, &current)
        }
        fn apply(req: Request, current: Stored) -> Result<Vec<(String, String)>, String> {
            super::apply(&Wasm, &req, &current)
        }
        fn on_response(meta: ResponseMeta) -> OnResponseResult {
            super::on_response(&meta)
        }
    }

    bindings::export!(Component with_types_in bindings);
}
