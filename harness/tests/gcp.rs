//! The `gcp-service-account` type, run as a component through the harness (typehost's linker and
//! limits) against a fake token endpoint. The JWTs it signs are verified with `ring`, which is
//! independent of the `rsa` crate the component signs with.
//!
//! Needs the built component: `scripts/build.sh` (or `$LID_GCP_WASM`).

use std::sync::{Arc, Mutex, OnceLock};

use gcp_service_account::util::{base64, base64url};
use lid_gcp_harness::{
    ErrorKind, Harness, HttpReq, HttpResp, Net, OnResponseResult, PayloadHash, Refreshed, Request, ResponseMeta,
    SandboxKind, Step, Stored, Trace, gcp_component, user_message,
};
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
use serde_json::{Value, json};

const NOW: u64 = 1_765_000_000;
const EMAIL: &str = "lid-test@lid-test-project.iam.gserviceaccount.com";
const KEY_ID: &str = "0123456789abcdef0123456789abcdef01234567";
const PROJECT: &str = "lid-test-project";
const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const ACCESS_TOKEN: &str = "ya29.c.b0AXv0zTMOCKACCESSTOKENxyz-_.~";
/// `cloud-platform` and `userinfo.email` (#117 contract §4.3), space separated.
const SCOPES: &str = "https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/userinfo.email";
const VERTEX: &str = "https://us-east5-aiplatform.googleapis.com/v1/projects/p/locations/us-east5/publishers/google/models/gemini-2.5-pro:streamGenerateContent?alt=sse";

fn pem(size: u32) -> &'static str {
    match size {
        2048 => include_str!("keys/rsa2048.pkcs8.pem"),
        3072 => include_str!("keys/rsa3072.pkcs8.pem"),
        4096 => include_str!("keys/rsa4096.pkcs8.pem"),
        _ => panic!("no such key"),
    }
}

fn pub_der(size: u32) -> &'static [u8] {
    match size {
        2048 => include_bytes!("keys/rsa2048.pub.der"),
        3072 => include_bytes!("keys/rsa3072.pub.der"),
        4096 => include_bytes!("keys/rsa4096.pub.der"),
        _ => panic!("no such key"),
    }
}

fn harness() -> &'static Harness {
    static H: OnceLock<Harness> = OnceLock::new();
    H.get_or_init(|| {
        let path = gcp_component();
        Harness::load(&path).unwrap_or_else(|e| panic!("{}: {e:#} (build it with scripts/build.sh)", path.display()))
    })
}

fn good_json(private_key: &str) -> Value {
    json!({
        "type": "service_account",
        "project_id": PROJECT,
        "private_key_id": KEY_ID,
        "private_key": private_key,
        "client_email": EMAIL,
        "client_id": "123456789012345678901",
        "auth_uri": "https://accounts.google.com/o/oauth2/auth",
        "token_uri": TOKEN_URL,
        "auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs",
        "client_x509_cert_url": "https://www.googleapis.com/robot/v1/metadata/x509/x",
        "universe_domain": "googleapis.com"
    })
}

/// One line, as lid-web gives it.
fn key_json(size: u32) -> String {
    good_json(pem(size)).to_string()
}

fn input(key: &str) -> Vec<(String, String)> {
    vec![("key_json".into(), key.into())]
}

fn ok(body: &str) -> Result<HttpResp, String> {
    status(200, body)
}

fn status(code: u16, body: &str) -> Result<HttpResp, String> {
    Ok(HttpResp {
        status: code,
        headers: vec![("content-type".into(), "application/json".into())],
        body: body.as_bytes().to_vec(),
    })
}

fn token_ok() -> String {
    json!({"access_token": ACCESS_TOKEN, "expires_in": 3599, "token_type": "Bearer"}).to_string()
}

fn b64url_decode(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => panic!("not base64url: {c}"),
        } as u32;
        acc = acc << 6 | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

/// The assertion in a token request's body (and the body's other fields, checked).
fn assertion_of(req: &HttpReq) -> String {
    assert_eq!(req.method, "POST");
    assert_eq!(req.url, TOKEN_URL);
    assert!(
        req.headers
            .iter()
            .any(|(k, v)| k == "content-type" && v == "application/x-www-form-urlencoded")
    );
    let body = String::from_utf8(req.body.clone()).unwrap();
    let parts: Vec<&str> = body.split('&').collect();
    assert_eq!(parts.len(), 2, "{body}");
    assert_eq!(
        parts[0],
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer"
    );
    parts[1].strip_prefix("assertion=").expect("assertion").to_string()
}

/// Verifies an assertion with `ring` and returns (header, claims).
fn verify(jwt: &str, size: u32, signed_at: u64) -> (Value, Value) {
    verify_with(jwt, size, signed_at, json!({"scope": SCOPES}))
}

/// The same, for an assertion whose claims are the standard ones plus `extra`.
fn verify_with(jwt: &str, size: u32, signed_at: u64, extra: Value) -> (Value, Value) {
    let p: Vec<&str> = jwt.split('.').collect();
    assert_eq!(p.len(), 3);
    let msg = format!("{}.{}", p[0], p[1]);
    let sig = b64url_decode(p[2]);
    assert_eq!(sig.len(), size as usize / 8);
    UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, pub_der(size))
        .verify(msg.as_bytes(), &sig)
        .expect("the signature verifies");
    // A flipped bit must not.
    let mut bad = sig.clone();
    bad[0] ^= 1;
    assert!(
        UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, pub_der(size))
            .verify(msg.as_bytes(), &bad)
            .is_err()
    );
    let header: Value = serde_json::from_slice(&b64url_decode(p[0])).unwrap();
    let claims: Value = serde_json::from_slice(&b64url_decode(p[1])).unwrap();
    assert_eq!(header, json!({"alg": "RS256", "typ": "JWT", "kid": KEY_ID}));
    let mut want = json!({
        "iss": EMAIL,
        "sub": EMAIL,
        "aud": TOKEN_URL,
        "iat": signed_at,
        "exp": signed_at + 3600
    });
    for (k, v) in extra.as_object().unwrap() {
        want[k] = v.clone();
    }
    assert_eq!(claims, want);
    (header, claims)
}

type Seen = Arc<Mutex<Vec<String>>>;

/// A token endpoint answering `answer` and recording the assertions it was given.
fn endpoint(answer: impl Fn() -> Result<HttpResp, String> + Send + 'static) -> (Net, Seen) {
    let seen: Seen = Arc::default();
    let s = seen.clone();
    let net = Net::new(move |req| {
        s.lock().unwrap().push(assertion_of(req));
        answer()
    });
    (net, seen)
}

fn no_net() -> Net {
    Net::new(|req| panic!("unexpected request {}", req.url))
}

/// Every secret of a call, to prove none is in an error or a log.
struct Secrets(Vec<String>);

impl Secrets {
    fn of(size: u32, assertions: &[String]) -> Secrets {
        let pem = pem(size);
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let mut v = vec![
            pem.to_string(),
            pem.trim().to_string(),
            body,
            KEY_ID.to_string(),
            ACCESS_TOKEN.to_string(),
        ];
        v.extend(
            pem.lines()
                .filter(|l| l.len() > 20 && !l.starts_with("-----"))
                .map(String::from),
        );
        v.extend(assertions.iter().cloned());
        v.extend(assertions.iter().map(|a| a.rsplit('.').next().unwrap().to_string()));
        Secrets(v)
    }

    fn assert_clean(&self, text: &str) {
        for s in &self.0 {
            assert!(!text.contains(s.as_str()), "a secret leaked: {text}");
            assert!(
                !text.contains(&base64(s.as_bytes())),
                "a secret leaked (base64): {text}"
            );
            assert!(
                !text.contains(&base64url(s.as_bytes())),
                "a secret leaked (base64url): {text}"
            );
        }
        // The host would redact again; its message is what the user sees.
        let refs: Vec<&str> = self.0.iter().map(String::as_str).collect();
        assert!(user_message(text, &refs).chars().count() <= 500);
    }

    fn assert_trace_clean(&self, t: &Trace) {
        for l in &t.logs {
            self.assert_clean(l);
        }
    }
}

fn connect(size: u32, key: &str, net: Net) -> (Step, Trace) {
    let _ = size;
    harness().command(net, NOW, "connect", &input(key), None, None).unwrap()
}

fn stored_of(step: Step) -> Stored {
    match step {
        Step::Store(s) => s,
        other => panic!("not a store: {other:?}"),
    }
}

fn connected() -> Stored {
    let (net, _) = endpoint(|| ok(&token_ok()));
    stored_of(connect(2048, &key_json(2048), net).0)
}

fn is_refused(step: &Step) -> bool {
    matches!(step, Step::Error(e) if e.kind == ErrorKind::Refused)
}

// ---- metadata ----

#[test]
fn metadata_is_the_contracts() {
    let (m, _) = harness().metadata().unwrap();
    assert_eq!(m.slug, "gcp-service-account");
    assert_eq!(m.headers, vec!["authorization"]);
    assert!(!m.body_hash);
    assert!(!m.on_response);
    assert_eq!(m.commands.len(), 1);
    assert_eq!(m.commands[0].name, "connect");
    assert_eq!(m.fields.len(), 1);
    let f = &m.fields[0];
    assert_eq!(f.name, "key_json");
    assert!(matches!(f.kind, lid_gcp_harness::FieldKind::Secret));
    assert!(f.required);
    assert_eq!(f.max_length, 8192);
    // All of Google's APIs and GKE's DNS endpoints (#117 contract §4.3).
    assert_eq!(m.host_patterns, vec!["**.googleapis.com", "**.gke.goog"]);
    assert!(matches!(m.sandbox, Some(SandboxKind::Google)));
    let ops: Vec<(&str, bool, Vec<&str>)> = m
        .operations
        .iter()
        .map(|o| {
            (
                o.name.as_str(),
                o.sandbox,
                o.fields.iter().map(|f| f.name.as_str()).collect(),
            )
        })
        .collect();
    assert_eq!(
        ops,
        vec![("id-token", true, vec!["audience"]), ("access-token", true, vec![])]
    );
}

#[test]
fn the_component_imports_only_the_host_interface() {
    let engine = lid_gcp_harness::engine().unwrap();
    let c = wasmtime::component::Component::from_file(&engine, gcp_component()).unwrap();
    let imports: Vec<String> = c
        .component_type()
        .imports(&engine)
        .map(|(n, _)| n.to_string())
        .collect();
    assert_eq!(
        imports,
        ["lid:credential-type/host@0.3.0", "lid:credential-type/types@0.3.0"]
    );
    let n = harness().needs();
    assert!(n.instances <= 8 && n.memories == 1, "{n:?}");
}

#[test]
fn an_empty_connect_returns_the_form() {
    let (step, _) = harness().command(no_net(), NOW, "connect", &[], None, None).unwrap();
    let Step::Form((fields, cont)) = step else { panic!() };
    assert_eq!(fields.len(), 1);
    assert!(cont.is_empty());
}

// ---- connect, and the JWT against an independent verifier ----

#[test]
fn the_assertion_verifies_with_an_independent_implementation() {
    for size in [2048, 3072, 4096] {
        let (net, seen) = endpoint(|| ok(&token_ok()));
        let t = std::time::Instant::now();
        let (step, trace) = connect(size, &key_json(size), net);
        eprintln!("connect with a {size}-bit key took {:?}", t.elapsed());
        let stored = stored_of(step);
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "one exchange");
        verify(&seen[0], size, NOW);
        // One request, to the token endpoint, nowhere else.
        assert_eq!(trace.requests.len(), 1);
        assert_eq!(trace.requests[0].0.url, TOKEN_URL);
        assert!(trace.requests[0].1.is_none());
        Secrets::of(size, &seen).assert_trace_clean(&trace);
        // What is stored: the key as given, the email and the project (non-secret), the token.
        assert_eq!(stored.secrets, vec![("key_json".to_string(), key_json(size))]);
        assert_eq!(
            stored.fields,
            vec![
                ("client_email".to_string(), EMAIL.to_string()),
                ("project_id".to_string(), PROJECT.to_string())
            ]
        );
        assert_eq!(stored.expires_at, Some(NOW + 3599));
        let state: Value = serde_json::from_slice(&stored.state).unwrap();
        assert_eq!(
            state,
            json!({"v": 1, "access_token": ACCESS_TOKEN, "expires_at": NOW + 3599})
        );
    }
}

#[test]
fn signing_is_deterministic_and_needs_no_randomness() {
    // RS256 is PKCS#1 v1.5: the same assertion twice, and the component has no random source.
    let first = || {
        let (net, seen) = endpoint(|| ok(&token_ok()));
        connect(2048, &key_json(2048), net);
        let guard = seen.lock().unwrap();
        guard[0].clone()
    };
    let (a, b) = (first(), first());
    assert_eq!(a, b);
}

#[test]
fn a_pretty_printed_key_file_is_read() {
    // Google's downloads are indented, with real newlines; the type reads them (lid-web
    // minifies, since the host takes one line for a `secret`).
    let pretty = serde_json::to_string_pretty(&good_json(pem(2048))).unwrap();
    assert!(pretty.contains('\n'));
    let (net, _) = endpoint(|| ok(&token_ok()));
    assert!(matches!(connect(2048, &pretty, net).0, Step::Store(_)));
}

#[test]
fn a_key_without_token_uri_or_project_is_accepted() {
    let mut j = good_json(pem(2048));
    j.as_object_mut().unwrap().remove("token_uri");
    j["project_id"] = json!("Not A Project");
    let (net, seen) = endpoint(|| ok(&token_ok()));
    let stored = stored_of(connect(2048, &j.to_string(), net).0);
    verify(&seen.lock().unwrap()[0], 2048, NOW);
    // The signed assertion still goes to Google's endpoint; a bad project id is only a hint.
    assert_eq!(stored.fields, vec![("client_email".to_string(), EMAIL.to_string())]);
}

// ---- every refusal of amendment 4.3 ----

fn refused(label: &str, key: &str) {
    let (step, trace) = harness()
        .command(no_net(), NOW, "connect", &input(key), None, None)
        .unwrap();
    let msg = match step {
        Step::Error(e) => {
            assert_eq!(e.kind, ErrorKind::Refused, "{label}: a key file's fault is `refused`");
            e.message
        }
        other => panic!("{label}: not refused: {other:?}"),
    };
    assert!(!msg.is_empty(), "{label}");
    assert!(trace.requests.is_empty(), "{label}: a request was made");
    // The message is fixed text: no key, no id, no assertion, not even the email.
    Secrets::of(2048, &[]).assert_clean(&msg);
    assert!(!msg.contains(EMAIL), "{label}: {msg}");
    assert!(!msg.contains("lid-test"), "{label}: {msg}");
}

fn with(f: impl FnOnce(&mut Value)) -> String {
    let mut j = good_json(pem(2048));
    f(&mut j);
    j.to_string()
}

#[test]
fn a_bad_type_is_refused() {
    refused("type user", &with(|j| j["type"] = json!("authorized_user")));
    refused("type case", &with(|j| j["type"] = json!("Service_Account")));
    refused("type spaces", &with(|j| j["type"] = json!(" service_account")));
    refused(
        "type absent",
        &with(|j| drop(j.as_object_mut().unwrap().remove("type"))),
    );
    refused("type number", &with(|j| j["type"] = json!(1)));
    refused("type null", &with(|j| j["type"] = Value::Null));
}

#[test]
fn a_bad_email_is_refused() {
    for (label, e) in [
        ("other domain", "a@b.example.com"),
        ("user account", "someone@gmail.com"),
        ("compute default", "123-compute@developer.gserviceaccount.com"),
        ("no at", "a.iam.gserviceaccount.com"),
        ("empty name", "@p.iam.gserviceaccount.com"),
        ("upper case", "A@p.iam.gserviceaccount.com"),
        ("extra subdomain", "a@x.p.iam.gserviceaccount.com"),
        ("suffix elsewhere", "a@p.iam.gserviceaccount.com.evil.example"),
        ("two ats", "a@b@p.iam.gserviceaccount.com"),
        ("underscore", "a_b@p.iam.gserviceaccount.com"),
        ("newline", "a@p.iam.gserviceaccount.com\n"),
        (
            "name too long",
            &format!("{}@p.iam.gserviceaccount.com", "a".repeat(64)),
        ),
        (
            "project too long",
            &format!("a@{}.iam.gserviceaccount.com", "p".repeat(64)),
        ),
        ("empty", ""),
    ] {
        refused(label, &with(|j| j["client_email"] = json!(e)));
    }
    refused(
        "absent",
        &with(|j| drop(j.as_object_mut().unwrap().remove("client_email"))),
    );
    // The longest allowed is accepted.
    let longest = format!("{}@{}.iam.gserviceaccount.com", "a".repeat(63), "p".repeat(63));
    let (net, _) = endpoint(|| ok(&token_ok()));
    assert!(matches!(
        connect(2048, &with(|j| j["client_email"] = json!(longest)), net).0,
        Step::Store(_)
    ));
}

#[test]
fn a_bad_private_key_id_is_refused() {
    for id in [
        "",
        "abc",
        &KEY_ID[..39],
        &format!("{KEY_ID}0"),
        &KEY_ID.replace('0', "g"),
        " 123456789abcdef0123456789abcdef012345678",
    ] {
        refused(id, &with(|j| j["private_key_id"] = json!(id)));
    }
    refused(
        "absent",
        &with(|j| drop(j.as_object_mut().unwrap().remove("private_key_id"))),
    );
}

#[test]
fn a_token_uri_elsewhere_is_refused_and_nothing_is_sent() {
    for uri in [
        "https://evil.example/token",
        "https://oauth2.googleapis.com/token/",
        "https://oauth2.googleapis.com/token?x=1",
        "http://oauth2.googleapis.com/token",
        "https://oauth2.googleapis.com.evil.example/token",
        "https://OAUTH2.googleapis.com/token",
        "https://oauth2.googleapis.com:443/token",
        "https://accounts.google.com/o/oauth2/token",
        "https://169.254.169.254/token",
        "",
    ] {
        refused(uri, &with(|j| j["token_uri"] = json!(uri)));
    }
    refused("null", &with(|j| j["token_uri"] = Value::Null));
    // Repeated, even when the first is right and when one is written with a \u escape: the key
    // names are decoded before they are compared, and which one counts would be a guess.
    let good = key_json(2048);
    let dup = good.replacen(
        "\"token_uri\"",
        "\"token_uri\":\"https://evil.example/t\",\"token_uri\"",
        1,
    );
    assert_ne!(dup, good);
    refused("duplicate token_uri", &dup);
    let escaped = good
        .replacen("\"token_uri\"", "\"\\u0074oken_uri\"", 1)
        .replace(TOKEN_URL, "https://evil.example/t");
    assert!(escaped.contains("\\u0074oken_uri") && escaped.contains("evil.example"));
    refused("escaped token_uri", &escaped);
    let both = good.replacen(
        "\"token_uri\"",
        "\"\\u0074oken_uri\":\"https://evil.example/t\",\"token_uri\"",
        1,
    );
    refused("escaped and plain token_uri", &both);
    refused("number", &with(|j| j["token_uri"] = json!(5)));
}

#[test]
fn a_bad_private_key_is_refused() {
    refused(
        "pkcs1",
        &with(|j| j["private_key"] = json!(include_str!("keys/rsa2048.pkcs1.pem"))),
    );
    refused(
        "encrypted",
        &with(|j| j["private_key"] = json!(include_str!("keys/rsa2048.encrypted.pem"))),
    );
    refused(
        "ec",
        &with(|j| j["private_key"] = json!(include_str!("keys/ec256.pkcs8.pem"))),
    );
    refused(
        "rsa 1024",
        &with(|j| j["private_key"] = json!(include_str!("keys/rsa1024.pkcs8.pem"))),
    );
    refused(
        "rsa 4112",
        &with(|j| j["private_key"] = json!(include_str!("keys/rsa4112.pkcs8.pem"))),
    );
    refused("empty", &with(|j| j["private_key"] = json!("")));
    refused("garbage", &with(|j| j["private_key"] = json!("not a key")));
    refused(
        "absent",
        &with(|j| drop(j.as_object_mut().unwrap().remove("private_key"))),
    );
    refused("number", &with(|j| j["private_key"] = json!(7)));
    let p = pem(2048);
    refused(
        "no footer",
        &with(|j| j["private_key"] = json!(p.replace("-----END PRIVATE KEY-----", ""))),
    );
    refused(
        "no header",
        &with(|j| j["private_key"] = json!(p.replace("-----BEGIN PRIVATE KEY-----", ""))),
    );
    let lines: Vec<&str> = p.lines().collect();
    let mut cut = lines[..lines.len() / 2].to_vec();
    cut.push("-----END PRIVATE KEY-----");
    refused("truncated", &with(|j| j["private_key"] = json!(cut.join("\n"))));
    // A corrupted body: a character changed inside the base64.
    let mut bytes = p.as_bytes().to_vec();
    bytes[100] = if bytes[100] == b'A' { b'B' } else { b'A' };
    refused(
        "corrupted",
        &with(|j| j["private_key"] = json!(String::from_utf8(bytes).unwrap())),
    );
    // Two keys in one value.
    refused("two keys", &with(|j| j["private_key"] = json!(format!("{p}{p}"))));
}

#[test]
fn a_key_that_is_not_a_key_file_is_refused() {
    refused("array", "[\"service_account\"]");
    refused("string", "\"service_account\"");
    refused("number", "1");
    refused("null", "null");
    refused("empty", "");
    refused("not json", "{type: service_account}");
    refused("truncated", &key_json(2048)[..200]);
    refused("empty object", "{}");
    refused("trailing garbage", &format!("{} x", key_json(2048)));
    // A repeated key: which one counts would be a guess.
    let dup = key_json(2048).replacen(
        "\"type\":\"service_account\"",
        "\"type\":\"service_account\",\"type\":\"authorized_user\"",
        1,
    );
    assert_ne!(dup, key_json(2048));
    refused("duplicate", &dup);
    // As an array of the right values in order.
    refused(
        "tuple",
        &json!(["service_account", EMAIL, pem(2048), KEY_ID, TOKEN_URL, PROJECT]).to_string(),
    );
}

#[test]
fn deep_nesting_in_an_ignored_field_is_refused() {
    // Inside the 8192 bytes, but far past serde_json's recursion limit.
    let deep = format!("{}{}", "[".repeat(1500), "]".repeat(1500));
    let key = with(|j| j["note"] = Value::Null).replace("\"note\":null", &format!("\"note\":{deep}"));
    assert!(key.len() < 8192 && key.contains("[[[[[["));
    refused("deep nesting", &key);
}

#[test]
fn oversized_input_is_refused() {
    // Over 8192 bytes, however valid: a padded key file.
    let big = with(|j| j["note"] = json!("x".repeat(9000)));
    assert!(big.len() > 8192);
    refused("big", &big);
    let exactly = {
        let base = key_json(2048);
        let pad = 8192 - base.len() - ",\"note\":\"\"".len();
        let s = with(|j| j["note"] = json!("x".repeat(pad)));
        assert_eq!(s.len(), 8192);
        s
    };
    let (net, _) = endpoint(|| ok(&token_ok()));
    assert!(
        matches!(connect(2048, &exactly, net).0, Step::Store(_)),
        "8192 bytes is allowed"
    );
    let over = exactly.replace("\"note\":\"x", "\"note\":\"xx");
    assert_eq!(over.len(), 8193);
    refused("8193", &over);
    // The most a call may carry is 256 KiB (the harness refuses more, as the host does); the
    // type refuses 200 KiB long before parsing.
    refused("200 KiB", &"x".repeat(200_000));
    let (net_err, _) = (
        harness().command(no_net(), NOW, "connect", &input(&"x".repeat(1 << 20)), None, None),
        0,
    );
    assert!(net_err.is_err());
}

#[test]
fn other_fields_are_ignored_and_not_stored() {
    let (net, _) = endpoint(|| ok(&token_ok()));
    let stored = stored_of(
        connect(
            2048,
            &with(|j| j["secret_extra"] = json!("SHOULD-NOT-BE-STORED-ANYWHERE")),
            net,
        )
        .0,
    );
    // The key is stored as given (it is the secret); nothing else of it is.
    let all = format!("{:?} {:?}", stored.fields, String::from_utf8_lossy(&stored.state));
    assert!(!all.contains("SHOULD-NOT-BE-STORED"));
    assert!(!all.contains("client_id"), "{all}");
    assert!(!all.contains("123456789012345678901"));
}

#[test]
fn connect_refuses_other_values_and_commands() {
    let key = key_json(2048);
    let two = vec![("key_json".into(), key.clone()), ("other".into(), "x".into())];
    let (s, t) = harness().command(no_net(), NOW, "connect", &two, None, None).unwrap();
    assert!(is_refused(&s) && t.requests.is_empty());
    let twice = vec![("key_json".into(), key.clone()), ("key_json".into(), key.clone())];
    let (s, _) = harness().command(no_net(), NOW, "connect", &twice, None, None).unwrap();
    assert!(is_refused(&s));
    let (s, _) = harness()
        .command(no_net(), NOW, "sign_in_again", &input(&key), None, None)
        .unwrap();
    assert!(is_refused(&s));
    let (s, _) = harness()
        .command(no_net(), NOW, "connect", &input(&key), Some(&connected()), None)
        .unwrap();
    assert!(is_refused(&s));
    let (s, _) = harness()
        .command(no_net(), NOW, "connect", &input(&key), None, Some(b"x"))
        .unwrap();
    assert!(is_refused(&s));
}

// ---- the token endpoint: errors, hostile answers, redaction ----

fn exchange_error(
    answer: impl Fn(&HttpReq) -> Result<HttpResp, String> + Send + 'static,
) -> (String, Trace, Vec<String>) {
    let (_, msg, trace, seen) = exchange_error_kind(answer);
    (msg, trace, seen)
}

fn exchange_error_kind(
    answer: impl Fn(&HttpReq) -> Result<HttpResp, String> + Send + 'static,
) -> (ErrorKind, String, Trace, Vec<String>) {
    let seen: Seen = Arc::default();
    let s = seen.clone();
    let net = Net::new(move |req| {
        s.lock().unwrap().push(assertion_of(req));
        answer(req)
    });
    let (step, trace) = connect(2048, &key_json(2048), net);
    let Step::Error(e) = step else {
        panic!("not an error: {step:?}")
    };
    let seen = seen.lock().unwrap().clone();
    (e.kind, e.message, trace, seen)
}

#[test]
fn invalid_grant_and_invalid_client_are_rejected_keys() {
    for code in ["invalid_grant", "invalid_client"] {
        let (msg, trace, seen) = exchange_error(move |_| {
            status(
                400,
                &json!({"error": code, "error_description": "Invalid JWT Signature."}).to_string(),
            )
        });
        assert!(msg.starts_with("Google rejected this key"), "{msg}");
        assert!(msg.contains(code) && msg.contains("Invalid JWT Signature."), "{msg}");
        let s = Secrets::of(2048, &seen);
        s.assert_clean(&msg);
        s.assert_trace_clean(&trace);
    }
}

#[test]
fn other_failures_are_not_rejected_keys() {
    for (label, resp) in [
        ("500", status(500, "boom")),
        ("503 json", status(503, &json!({"error": "backend_error"}).to_string())),
        ("429", status(429, &json!({"error": "rate_limit_exceeded"}).to_string())),
        ("invalid_request", status(400, &json!({"error": "invalid_request"}).to_string())),
        ("invalid_grant 500", status(500, &json!({"error": "invalid_grant"}).to_string())),
        (
            "clock",
            status(
                400,
                &json!({"error": "invalid_grant", "error_description": "Invalid JWT: Token must be a short-lived token (60 minutes) and in a reasonable timeframe. Check your iat and exp values in the JWT claim."}).to_string(),
            ),
        ),
        ("redirect", status(302, "")),
        ("host error", Err("timeout".to_string())),
    ] {
        let resp = Mutex::new(Some(resp));
        let (msg, _, _) = exchange_error(move |_| resp.lock().unwrap().take().unwrap());
        assert!(!msg.starts_with("Google rejected this key"), "{label}: {msg}");
        assert!(msg.chars().count() <= 500, "{label}");
    }
}

/// Amendment 5.2: every error the type returns says whose fault it is.
#[test]
fn error_kinds_follow_whose_fault_it_is() {
    let clock = json!({"error": "invalid_grant", "error_description": "Invalid JWT: Token must be a short-lived token (60 minutes) and in a reasonable timeframe."}).to_string();
    let cases: Vec<(&str, Result<HttpResp, String>, ErrorKind)> = vec![
        // Google refusing the key or the request: the user's.
        (
            "invalid_grant",
            status(400, &json!({"error": "invalid_grant"}).to_string()),
            ErrorKind::Refused,
        ),
        (
            "invalid_client",
            status(401, &json!({"error": "invalid_client"}).to_string()),
            ErrorKind::Refused,
        ),
        (
            "invalid_request",
            status(400, &json!({"error": "invalid_request"}).to_string()),
            ErrorKind::Refused,
        ),
        // Google unreachable, throttling, failing, or unreadable: the provider's.
        ("host error", Err("timeout".to_string()), ErrorKind::Provider),
        ("500", status(500, "boom"), ErrorKind::Provider),
        (
            "503 json",
            status(503, &json!({"error": "backend_error"}).to_string()),
            ErrorKind::Provider,
        ),
        (
            "429",
            status(429, &json!({"error": "rate_limit_exceeded"}).to_string()),
            ErrorKind::Provider,
        ),
        (
            "invalid_grant 500",
            status(500, &json!({"error": "invalid_grant"}).to_string()),
            ErrorKind::Provider,
        ),
        ("clock", status(400, &clock), ErrorKind::Provider),
        ("redirect", status(302, ""), ErrorKind::Provider),
        ("not json", ok("<html>nope</html>"), ErrorKind::Provider),
        ("4xx not json", status(403, "<html>no</html>"), ErrorKind::Provider),
        (
            "no token",
            ok(&json!({"expires_in": 3599, "token_type": "Bearer"}).to_string()),
            ErrorKind::Provider,
        ),
        (
            "too large",
            Ok(HttpResp {
                status: 200,
                headers: vec![],
                body: vec![b'y'; 70_000],
            }),
            ErrorKind::Provider,
        ),
    ];
    for (label, resp, want) in cases {
        let resp = Mutex::new(Some(resp));
        let (kind, msg, _, _) = exchange_error_kind(move |_| resp.lock().unwrap().take().unwrap());
        assert_eq!(kind, want, "{label}: {msg}");
    }
}

#[test]
fn hostile_answers_are_errors_without_secrets() {
    let huge = "x".repeat(70_000);
    let over_host_cap = vec![b'y'; (1 << 20) + 1];
    let cases: Vec<(&str, Result<HttpResp, String>)> = vec![
        ("not json", ok("<html>nope</html>")),
        ("empty", ok("")),
        ("array", ok("[]")),
        (
            "no token",
            ok(&json!({"expires_in": 3599, "token_type": "Bearer"}).to_string()),
        ),
        (
            "empty token",
            ok(&json!({"access_token": "", "expires_in": 3599, "token_type": "Bearer"}).to_string()),
        ),
        (
            "token with space",
            ok(&json!({"access_token": "a b", "expires_in": 3599, "token_type": "Bearer"}).to_string()),
        ),
        (
            "token with newline",
            ok(&json!({"access_token": "a\nb: c", "expires_in": 3599, "token_type": "Bearer"}).to_string()),
        ),
        (
            "token too long",
            ok(&json!({"access_token": "a".repeat(5000), "expires_in": 3599, "token_type": "Bearer"}).to_string()),
        ),
        (
            "token type",
            ok(&json!({"access_token": "abc", "expires_in": 3599, "token_type": "MAC"}).to_string()),
        ),
        (
            "no token type",
            ok(&json!({"access_token": "abc", "expires_in": 3599}).to_string()),
        ),
        (
            "no expiry",
            ok(&json!({"access_token": "abc", "token_type": "Bearer"}).to_string()),
        ),
        (
            "zero expiry",
            ok(&json!({"access_token": "abc", "expires_in": 0, "token_type": "Bearer"}).to_string()),
        ),
        (
            "negative expiry",
            ok(&json!({"access_token": "abc", "expires_in": -5, "token_type": "Bearer"}).to_string()),
        ),
        (
            "string expiry",
            ok(&json!({"access_token": "abc", "expires_in": "3599", "token_type": "Bearer"}).to_string()),
        ),
        ("huge json", ok(&format!("{{\"access_token\":\"{huge}\"}}"))),
        (
            "huge error",
            status(
                400,
                &format!("{{\"error\":\"invalid_grant\",\"error_description\":\"{huge}\"}}"),
            ),
        ),
        (
            "over the host's cap",
            Ok(HttpResp {
                status: 200,
                headers: vec![],
                body: over_host_cap,
            }),
        ),
        ("deep nesting", ok(&format!("{}{}", "[".repeat(5000), "]".repeat(5000)))),
    ];
    for (label, resp) in cases {
        let resp = Mutex::new(Some(resp));
        let (msg, trace, seen) = exchange_error(move |_| resp.lock().unwrap().take().unwrap());
        assert!(!msg.is_empty() && msg.chars().count() <= 500, "{label}: {msg}");
        let s = Secrets::of(2048, &seen);
        s.assert_clean(&msg);
        s.assert_trace_clean(&trace);
    }
}

#[test]
fn an_error_that_echoes_the_key_or_the_assertion_is_redacted() {
    // The endpoint repeats what it was sent (and the key's parts) in its error text.
    let pem = pem(2048).to_string();
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let (msg, trace, seen) = exchange_error(move |req| {
        let assertion = assertion_of(req);
        let echo = format!(
            "bad assertion {assertion} key {body} id {KEY_ID} sig {}",
            assertion.rsplit('.').next().unwrap()
        );
        status(
            400,
            &json!({"error": "invalid_grant", "error_description": echo}).to_string(),
        )
    });
    assert!(msg.starts_with("Google rejected this key"), "{msg}");
    assert!(msg.contains("[redacted]"), "{msg}");
    let s = Secrets::of(2048, &seen);
    s.assert_clean(&msg);
    s.assert_trace_clean(&trace);
    // Also when it echoes only a part of the assertion that is itself a secret (the signature),
    // and the key as the user typed it.
    let key = key_json(2048);
    let (msg, _, seen) = exchange_error(move |_| {
        status(
            400,
            &json!({"error": "invalid_client", "error_description": key}).to_string(),
        )
    });
    Secrets::of(2048, &seen).assert_clean(&msg);
    assert!(msg.contains("[redacted]"), "{msg}");
}

#[test]
fn an_error_code_is_only_a_short_word() {
    let (msg, _, _) = exchange_error(|_| {
        status(
            400,
            &json!({"error": "Invalid Grant: <script>alert(1)</script>"}).to_string(),
        )
    });
    assert!(!msg.contains("script"), "{msg}");
}

#[test]
fn the_endpoint_is_asked_once_and_only_google_is_reached() {
    // Whatever the answer, one request, to the constant URL.
    let (_, trace, _) = exchange_error(|_| status(400, "{}"));
    assert_eq!(trace.requests.len(), 1);
    assert_eq!(trace.requests[0].0.url, TOKEN_URL);
}

// ---- refresh ----

#[test]
fn refresh_leaves_a_fresh_token_alone_and_renews_a_stale_one() {
    let stored = connected();
    // 3599 s left at NOW: unchanged, with no network.
    let (r, trace) = harness().refresh(no_net(), NOW + 60, &stored).unwrap();
    assert!(matches!(r, Refreshed::Unchanged));
    assert!(trace.requests.is_empty());
    // Within 10 minutes of the end: a new token.
    let later = NOW + 3599 - 300;
    let (net, seen) = endpoint(|| {
        ok(&json!({"access_token": "ya29.second", "expires_in": 3599, "token_type": "Bearer"}).to_string())
    });
    let (r, trace) = harness().refresh(net, later, &stored).unwrap();
    let Refreshed::New(s) = r else { panic!("{r:?}") };
    assert_eq!(s.expires_at, Some(later + 3599));
    assert_eq!(s.secrets, stored.secrets);
    assert_eq!(s.fields, stored.fields);
    verify(&seen.lock().unwrap()[0], 2048, later);
    assert_eq!(trace.requests.len(), 1);
    let state: Value = serde_json::from_slice(&s.state).unwrap();
    assert_eq!(state["access_token"], "ya29.second");
    // And an expired one.
    let (net, _) = endpoint(|| ok(&token_ok()));
    let (r, _) = harness().refresh(net, NOW + 7200, &stored).unwrap();
    assert!(matches!(r, Refreshed::New(_)));
}

#[test]
fn refresh_failures_map_to_needs_reauth_or_failed() {
    let stored = connected();
    let late = NOW + 3599 - 100;
    let (net, seen) = endpoint(|| {
        status(
            400,
            &json!({"error": "invalid_grant", "error_description": "Invalid JWT Signature."}).to_string(),
        )
    });
    let (r, trace) = harness().refresh(net, late, &stored).unwrap();
    let Refreshed::NeedsReauth(m) = r else { panic!("{r:?}") };
    assert!(m.starts_with("Google rejected this key"), "{m}");
    let s = Secrets::of(2048, &seen.lock().unwrap());
    s.assert_clean(&m);
    s.assert_trace_clean(&trace);
    let (net, _) = endpoint(|| status(503, "unavailable"));
    let (r, _) = harness().refresh(net, late, &stored).unwrap();
    assert!(matches!(r, Refreshed::Failed(_)), "{r:?}");
    let (net, _) = endpoint(|| Err("timeout".into()));
    let (r, _) = harness().refresh(net, late, &stored).unwrap();
    assert!(matches!(r, Refreshed::Failed(_)));
}

#[test]
fn a_stored_credential_that_does_not_check_is_needs_reauth() {
    let good = connected();
    let late = NOW + 3599 - 100;
    let mut tampered = good.clone();
    tampered.secrets = vec![(
        "key_json".into(),
        with(|j| j["token_uri"] = json!("https://evil.example/token")),
    )];
    let (r, t) = harness().refresh(no_net(), late, &tampered).unwrap();
    assert!(matches!(r, Refreshed::NeedsReauth(_)));
    assert!(t.requests.is_empty());
    let mut none = good.clone();
    none.secrets.clear();
    assert!(matches!(
        harness().refresh(no_net(), late, &none).unwrap().0,
        Refreshed::NeedsReauth(_)
    ));
    let mut bad_state = good.clone();
    bad_state.state = b"{\"v\":2}".to_vec();
    assert!(matches!(
        harness().refresh(no_net(), late, &bad_state).unwrap().0,
        Refreshed::NeedsReauth(_)
    ));
    let mut junk_state = good;
    junk_state.state = b"not json".to_vec();
    assert!(matches!(
        harness().refresh(no_net(), late, &junk_state).unwrap().0,
        Refreshed::NeedsReauth(_)
    ));
}

// ---- apply ----

fn req(url: &str) -> Request {
    Request {
        method: "POST".into(),
        url: url.into(),
        headers: vec![("host".into(), "example.googleapis.com".into())],
        scope: None,
        payload: PayloadHash::Literal("UNSIGNED-PAYLOAD".into()),
    }
}

fn apply(url: &str, stored: &Stored, now: u64) -> Result<Vec<(String, String)>, String> {
    harness().apply(now, &req(url), stored).unwrap().0
}

#[test]
fn apply_sets_a_bearer_token_for_vertex_hosts() {
    let stored = connected();
    for url in [
        VERTEX,
        "https://aiplatform.googleapis.com/v1/projects/p/locations/global/publishers/google/models/m:generateContent",
        "https://europe-west4-aiplatform.googleapis.com:443/v1/x",
        "https://US-EAST5-aiplatform.googleapis.com/v1/x",
        "https://us-central1-aiplatform.googleapis.com",
        "https://us-central1-aiplatform.googleapis.com?x=1",
    ] {
        let h = apply(url, &stored, NOW + 10).unwrap_or_else(|e| panic!("{url}: {e}"));
        assert_eq!(
            h,
            vec![("authorization".to_string(), format!("Bearer {ACCESS_TOKEN}"))],
            "{url}"
        );
    }
}

#[test]
fn apply_sets_a_bearer_token_for_any_google_api_and_gke_host() {
    let stored = connected();
    for url in [
        "https://oauth2.googleapis.com/token",
        "https://storage.googleapis.com/storage/v1/b",
        "https://www.googleapis.com/",
        "https://container.googleapis.com/v1/projects/p/locations/l/clusters",
        "https://x.y.googleapis.com/",
        "https://nowhere1-aiplatform.googleapis.com/",
        "https://gke-abc123-def.us-central1.gke.goog/api/v1/namespaces",
        "https://a.gke.goog:443/",
    ] {
        let h = apply(url, &stored, NOW + 10).unwrap_or_else(|e| panic!("{url}: {e}"));
        assert_eq!(
            h,
            vec![("authorization".to_string(), format!("Bearer {ACCESS_TOKEN}"))],
            "{url}"
        );
    }
}

#[test]
fn apply_refuses_everything_else() {
    let stored = connected();
    for url in [
        "https://googleapis.com/",
        "https://gke.goog/",
        "https://evil-googleapis.com/",
        "https://notgke.goog/",
        "https://googleapis.com.evil.example/",
        "https://gke.goog.evil.example/",
        "https://evil.example/",
        "https://us-east5-aiplatform.googleapis.com.evil.example/",
        "https://evil.example/us-east5-aiplatform.googleapis.com",
        "https://us-east5-aiplatform.googleapis.com@evil.example/",
        "https://evil.example@us-east5-aiplatform.googleapis.com/",
        "https://us-east5-aiplatform.googleapis.com:8443/",
        "https://us-east5-aiplatform.googleapis.com:443:443/",
        "http://us-east5-aiplatform.googleapis.com/",
        "https://us-east5-aiplatform.googleapis.com./",
        "https://[::1]/",
        "https://169.254.169.254/",
        "us-east5-aiplatform.googleapis.com",
        "//us-east5-aiplatform.googleapis.com/",
        "",
        "https://",
    ] {
        let r = apply(url, &stored, NOW + 10);
        assert!(r.is_err(), "{url}: {r:?}");
        Secrets::of(2048, &[]).assert_clean(&r.unwrap_err());
    }
}

#[test]
fn apply_refuses_without_a_usable_token() {
    let stored = connected();
    // Expired exactly at expires_at.
    assert!(apply(VERTEX, &stored, NOW + 3599).is_err());
    assert!(apply(VERTEX, &stored, NOW + 3598).is_ok());
    let mut none = stored.clone();
    none.state = vec![];
    assert!(apply(VERTEX, &none, NOW).is_err());
    let mut bad = stored.clone();
    bad.state = serde_json::to_vec(&json!({"v": 1, "access_token": "a b", "expires_at": NOW + 100})).unwrap();
    assert!(apply(VERTEX, &bad, NOW).is_err());
    let mut crlf = stored;
    crlf.state =
        serde_json::to_vec(&json!({"v": 1, "access_token": "a\r\nx-evil: 1", "expires_at": NOW + 100})).unwrap();
    assert!(apply(VERTEX, &crlf, NOW).is_err());
}

#[test]
fn apply_needs_no_key_and_on_response_is_off() {
    let mut stored = connected();
    stored.secrets.clear();
    assert!(apply(VERTEX, &stored, NOW + 10).is_ok());
    let meta = ResponseMeta {
        host: "us-east5-aiplatform.googleapis.com".into(),
        method: "POST".into(),
        status: 200,
        headers: vec![],
    };
    assert!(matches!(
        harness().on_response(&meta).unwrap().0,
        OnResponseResult::Allow
    ));
}

#[test]
fn the_component_has_no_network_in_apply() {
    // `apply` runs with no network: nothing it does can reach out.
    let (_, trace) = harness().apply(NOW + 10, &req(VERTEX), &connected()).unwrap();
    assert!(trace.requests.is_empty());
}

// ---- operations (#117 contract §1.3, §4.3) ----

const ID_JWT_EXP: u64 = NOW + 3000;

/// An ID token as Google issues one: a JWT whose `exp` the type reads (the signature is not checked).
fn id_jwt(exp: Value) -> String {
    let header = base64url(br#"{"alg":"RS256","typ":"JWT"}"#);
    let claims = base64url(json!({"aud": "https://svc", "exp": exp}).to_string().as_bytes());
    format!("{header}.{claims}.c2lnbmF0dXJl")
}

fn id_answer(jwt: &str) -> String {
    json!({"id_token": jwt}).to_string()
}

fn audience(a: &str) -> Vec<(String, String)> {
    vec![("audience".into(), a.into())]
}

fn op(
    net: Net,
    stored: &Stored,
    name: &str,
    input: &[(String, String)],
) -> Result<Result<lid_gcp_harness::OpResult, lid_gcp_harness::StepError>, String> {
    harness()
        .operation(net, NOW + 100, stored, name, input)
        .map(|(r, _)| r)
        .map_err(|e| format!("{e:#}"))
}

#[test]
fn id_token_posts_the_target_audience_grant_and_returns_the_token() {
    let jwt = id_jwt(json!(ID_JWT_EXP));
    let a = id_answer(&jwt);
    let (net, seen) = endpoint(move || ok(&a));
    let r = op(net, &connected(), "id-token", &audience("https://svc-abc.a.run.app"))
        .unwrap()
        .unwrap();
    assert_eq!(r.values, vec![("id_token".to_string(), jwt)]);
    assert_eq!(r.expires_at, Some(ID_JWT_EXP));
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    // Signed with the key, `target_audience` and no `scope`.
    let (_, claims) = verify_with(
        &seen[0],
        2048,
        NOW + 100,
        json!({"target_audience": "https://svc-abc.a.run.app"}),
    );
    assert!(claims.get("scope").is_none());
}

#[test]
fn id_token_lifetime_is_capped_at_an_hour() {
    let a = id_answer(&id_jwt(json!(NOW + 100 + 86_400)));
    let (net, _) = endpoint(move || ok(&a));
    let r = op(net, &connected(), "id-token", &audience("x")).unwrap().unwrap();
    assert_eq!(r.expires_at, Some(NOW + 100 + 3600));
}

#[test]
fn id_token_answers_that_are_not_usable_are_provider_errors() {
    let long_exp = id_jwt(json!("soon"));
    let past = id_jwt(json!(NOW));
    for (label, body) in [
        ("no id_token", json!({"access_token": ACCESS_TOKEN}).to_string()),
        ("not a jwt", id_answer("nodots")),
        ("bad base64", id_answer("a.!!!.c")),
        ("exp not a number", id_answer(&long_exp)),
        ("expired", id_answer(&past)),
        ("blank", id_answer("")),
        ("spaces", id_answer("a b.c.d")),
        ("not json", "<html>".to_string()),
    ] {
        let (net, _) = endpoint(move || ok(&body));
        let e = op(net, &connected(), "id-token", &audience("x")).unwrap().unwrap_err();
        assert_eq!(e.kind, ErrorKind::Provider, "{label}");
    }
}

#[test]
fn operation_failures_follow_whose_fault_it_is() {
    for (code, body, kind) in [
        (
            400,
            r#"{"error":"invalid_grant","error_description":"Invalid JWT Signature."}"#,
            ErrorKind::Refused,
        ),
        (400, r#"{"error":"invalid_target_audience"}"#, ErrorKind::Refused),
        (503, r#"{"error":"backend_error"}"#, ErrorKind::Provider),
        (429, r#"{"error":"rate_limit"}"#, ErrorKind::Provider),
    ] {
        let (net, _) = endpoint(move || status(code, body));
        let e = op(net, &connected(), "id-token", &audience("x")).unwrap().unwrap_err();
        assert_eq!(e.kind, kind, "{code}");
        Secrets::of(2048, &[]).assert_clean(&e.message);
        let (net, _) = endpoint(move || status(code, body));
        let e = op(net, &connected(), "access-token", &[]).unwrap().unwrap_err();
        assert_eq!(e.kind, kind, "{code}");
    }
    let (net, _) = endpoint(|| Err("timeout".into()));
    let e = op(net, &connected(), "access-token", &[]).unwrap().unwrap_err();
    assert_eq!(e.kind, ErrorKind::Provider);
}

#[test]
fn access_token_returns_a_fresh_token_capped_at_an_hour() {
    let (net, seen) = endpoint(|| ok(&token_ok()));
    let r = op(net, &connected(), "access-token", &[]).unwrap().unwrap();
    assert_eq!(r.values, vec![("token".to_string(), ACCESS_TOKEN.to_string())]);
    // `expires_in` 3599 from the call's clock.
    assert_eq!(r.expires_at, Some(NOW + 100 + 3599));
    let seen = seen.lock().unwrap();
    verify(&seen[0], 2048, NOW + 100);

    // Google never gives more than an hour, and the type would cap it anyway.
    let (net, _) = endpoint(|| {
        ok(&json!({"access_token": ACCESS_TOKEN, "expires_in": 86400, "token_type": "Bearer"}).to_string())
    });
    let r = op(net, &connected(), "access-token", &[]).unwrap().unwrap();
    assert_eq!(r.expires_at, Some(NOW + 100 + 3600));
}

#[test]
fn operations_check_their_input_before_touching_the_network() {
    let s = connected();
    let bad: Vec<(&str, Vec<(String, String)>)> = vec![
        ("id-token", vec![]),
        ("id-token", audience("")),
        ("id-token", audience("a b")),
        ("id-token", audience("a\nb")),
        ("id-token", audience(&"a".repeat(1025))),
        (
            "id-token",
            vec![("audience".into(), "a".into()), ("audience".into(), "b".into())],
        ),
        (
            "id-token",
            vec![("audience".into(), "a".into()), ("scope".into(), "b".into())],
        ),
        ("id-token", vec![("scope".into(), "a".into())]),
        ("access-token", audience("a")),
        ("nope", vec![]),
        ("", vec![]),
    ];
    for (name, input) in bad {
        let e = op(no_net(), &s, name, &input);
        // An unknown name is the host's `unknown_operation`; the rest is the type's refusal.
        match e {
            Ok(r) => assert_eq!(r.unwrap_err().kind, ErrorKind::Refused, "{name} {input:?}"),
            Err(m) => assert!(m.contains("unknown_operation"), "{m}"),
        }
    }
    // The longest audience is accepted.
    let a = id_answer(&id_jwt(json!(ID_JWT_EXP)));
    let (net, _) = endpoint(move || ok(&a));
    assert!(op(net, &s, "id-token", &audience(&"a".repeat(1024))).unwrap().is_ok());
}

#[test]
fn an_audience_with_quotes_stays_inside_its_claim() {
    let a = id_answer(&id_jwt(json!(ID_JWT_EXP)));
    let (net, seen) = endpoint(move || ok(&a));
    let aud = r#"x","scope":"evil"#;
    op(net, &connected(), "id-token", &audience(aud)).unwrap().unwrap();
    let seen = seen.lock().unwrap();
    let (_, claims) = verify_with(&seen[0], 2048, NOW + 100, json!({"target_audience": aud}));
    assert!(claims.get("scope").is_none());
}

#[test]
fn operations_refuse_a_stored_credential_that_does_not_check() {
    let mut none = connected();
    none.secrets.clear();
    let mut bad = connected();
    bad.secrets = vec![("key_json".into(), "{}".into())];
    for s in [none, bad] {
        for (name, input) in [("id-token", audience("x")), ("access-token", vec![])] {
            let e = op(no_net(), &s, name, &input).unwrap().unwrap_err();
            assert_eq!(e.kind, ErrorKind::Refused);
        }
    }
}

#[test]
fn operation_logs_and_errors_hold_no_secrets() {
    let a = id_answer(&id_jwt(json!(ID_JWT_EXP)));
    let (net, seen) = endpoint(move || ok(&a));
    let (_, trace) = harness()
        .operation(net, NOW + 100, &connected(), "id-token", &audience("x"))
        .unwrap();
    let seen = seen.lock().unwrap().clone();
    Secrets::of(2048, &seen).assert_trace_clean(&trace);
    // The ID token itself is not in a log either.
    for l in &trace.logs {
        assert!(!l.contains("c2lnbmF0dXJl"));
    }
}

#[test]
fn sandbox_operation_results_carry_a_lifetime_the_host_accepts() {
    // The harness mirrors AI20: the type's results all carry `expires_at` within the hour.
    let (net, _) = endpoint(|| ok(&token_ok()));
    let r = harness().operation(net, NOW + 100, &connected(), "access-token", &[]);
    assert!(r.is_ok(), "{r:?}");
}
