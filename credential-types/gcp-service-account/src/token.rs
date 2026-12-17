//! The token exchange: the signed assertion goes to Google's token endpoint and an access token
//! comes back (contract §6, amendment 4.4). The endpoint is a constant: no value from the key
//! or from an answer chooses where the assertion is sent.

use serde::Deserialize;

use crate::key::{Ask, ServiceAccount, TOKEN_URL};
use crate::net::{Fail, Host, HttpReq, send, transient};
use crate::redact::{Redactor, UPSTREAM_MAX};
use crate::state::{State, is_token};
use crate::util::{base64url_decode, form_encode};

/// Google issues an hour; anything shorter than this is not a usable token.
const MIN_LIFETIME: u64 = 60;
const MAX_LIFETIME: u64 = 3600;

#[derive(Deserialize)]
struct Answer {
    access_token: Option<String>,
    expires_in: Option<u64>,
    token_type: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
    id_token: Option<String>,
}

/// An error code from the endpoint: a short snake_case word, or nothing.
fn error_code(c: &str) -> Option<&str> {
    (1..=40)
        .contains(&c.len())
        .then_some(c)
        .filter(|c| c.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
}

/// A refused exchange. `invalid_grant` and `invalid_client` are Google refusing the key (a
/// deleted or disabled key or account, a signature that doesn't match, or a key so new Google
/// does not know it yet): a plain message for the user (no machine prefix: the host reports a
/// step's error as text), and during `refresh` the credential needs a new key. The one
/// `invalid_grant` that is about the clock (a time Google finds unreasonable) is not the key's
/// fault and is retried. Any other 4xx but 429 is Google refusing the request (`refused`, amendment
/// 5.2); throttling and 5xx are the provider's.
fn refusal(red: &Redactor, status: u16, a: &Answer) -> Fail {
    let code = a.error.as_deref().and_then(error_code).unwrap_or("");
    let desc = a
        .error_description
        .as_deref()
        .map(|d| red.clean(d, UPSTREAM_MAX))
        .unwrap_or_default();
    let clock = desc.to_ascii_lowercase().contains("reasonable timeframe");
    let rejected = matches!(code, "invalid_grant" | "invalid_client") && !clock && !transient(status);
    let mut text = if rejected {
        format!(
            "Google rejected this key ({code}). If the key was created in the last minute, wait and try again; otherwise check it hasn't been deleted or disabled."
        )
    } else {
        let mut t = format!("Google's token endpoint refused the request (status {status}");
        if !code.is_empty() {
            t.push_str(", ");
            t.push_str(code);
        }
        t.push(')');
        t
    };
    if !desc.is_empty() {
        text.push_str(if rejected { " Google said: " } else { ": " });
        text.push_str(&desc);
    }
    if rejected {
        Fail::Auth(text)
    } else if (400..500).contains(&status) && status != 429 && !clock {
        Fail::Refused(text)
    } else {
        Fail::Other(text)
    }
}

/// The redactor for a service account's secrets: the key, its PEM, its id and the assertion.
pub fn redactor(acct: &ServiceAccount, key_json: &str, assertion: Option<&str>) -> Redactor {
    let mut r = Redactor::default();
    r.add(key_json);
    r.add(&acct.private_key_text);
    r.add(&acct.pem_body);
    r.add(&acct.private_key_id);
    if let Some(a) = assertion {
        r.add(a);
        // Its signature on its own, too.
        if let Some(sig) = a.rsplit('.').next() {
            r.add(sig);
        }
    }
    r
}

/// Signs an assertion for `ask` and posts it to the token endpoint; a `200` answer is returned,
/// any other status is the error.
fn post<H: Host>(h: &mut H, acct: &ServiceAccount, key_json: &str, ask: Ask<'_>) -> Result<Answer, Fail> {
    let now = h.now();
    let assertion = acct.assertion_for(now, ask).map_err(|e| Fail::Other(e.into()))?;
    let red = redactor(acct, key_json, Some(&assertion));
    let body = form_encode(&[
        ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
        ("assertion", &assertion),
    ]);
    let resp = send(
        h,
        &red,
        "Google's token endpoint",
        HttpReq {
            method: "POST".into(),
            url: TOKEN_URL.into(),
            headers: vec![("content-type".into(), "application/x-www-form-urlencoded".into())],
            body: body.into_bytes(),
        },
    )?;
    let answer: Answer = serde_json::from_slice(&resp.body).map_err(|_| {
        if resp.status == 200 {
            unreadable()
        } else {
            Fail::Other(format!(
                "Google's token endpoint refused the request (status {})",
                resp.status
            ))
        }
    })?;
    if resp.status != 200 {
        return Err(refusal(&red, resp.status, &answer));
    }
    Ok(answer)
}

fn unreadable() -> Fail {
    Fail::Other("Google's token endpoint answered with something the type can't read".into())
}

/// Signs an assertion and exchanges it. Returns the new state and when the token expires.
pub fn exchange<H: Host>(h: &mut H, acct: &ServiceAccount, key_json: &str) -> Result<(State, u64), Fail> {
    let now = h.now();
    let answer = post(h, acct, key_json, Ask::AccessToken)?;
    let token = answer.access_token.filter(|t| is_token(t)).ok_or_else(unreadable)?;
    if !answer
        .token_type
        .as_deref()
        .is_some_and(|t| t.eq_ignore_ascii_case("bearer"))
    {
        return Err(unreadable());
    }
    let lifetime = answer
        .expires_in
        .filter(|n| *n >= MIN_LIFETIME)
        .ok_or_else(unreadable)?
        .min(MAX_LIFETIME);
    let expires_at = now + lifetime;
    Ok((
        State {
            v: 1,
            access_token: Some(token),
            expires_at: Some(expires_at),
        },
        expires_at,
    ))
}

/// The `exp` claim of a JWT (not verified: Google just answered it over TLS).
fn jwt_exp(jwt: &str) -> Option<u64> {
    let payload = jwt.split('.').nth(1)?;
    let claims: serde_json::Value = serde_json::from_slice(&base64url_decode(payload)?).ok()?;
    claims.get("exp")?.as_u64()
}

/// An ID token for `audience` (the JWT grant with `target_audience`). Returns the token and when
/// it expires: its own `exp`, capped at an hour from now (the host refuses more, AI20).
pub fn id_token<H: Host>(
    h: &mut H,
    acct: &ServiceAccount,
    key_json: &str,
    audience: &str,
) -> Result<(String, u64), Fail> {
    let now = h.now();
    let answer = post(h, acct, key_json, Ask::IdToken { audience })?;
    let token = answer.id_token.filter(|t| is_token(t)).ok_or_else(unreadable)?;
    let exp = jwt_exp(&token).ok_or_else(unreadable)?;
    if exp <= now + MIN_LIFETIME {
        return Err(unreadable());
    }
    Ok((token, exp.min(now + MAX_LIFETIME)))
}
