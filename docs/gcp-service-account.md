# The `gcp-service-account` credential type

Contract: §6 and amendment 4 (points 2 to 4) of heylid/lid-system-docs#96, under §1's threat
model. This page states what the code does.

## The credential

One field: `key_json` (kind `secret`, required, at most 8192 characters, no pattern: the type
checks it). It is the JSON key file of a Google Cloud service account.

The credential reaches the hosts the type lists, only through Lid's forward endpoint: Lid sets
`Authorization: Bearer <access token>`. The key and the token never enter a sandbox.

## What is checked in the key file

The host checks the field's length before the type runs; the type checks everything again
before it signs anything (`key.rs`). A key is refused, with a fixed message that names the rule
and never quotes the input, unless:

- it is at most 8192 bytes, a JSON object (not an array or a scalar) nested at most 8 deep, with no repeated key (a key name written with a `\u` escape counts as the same key);
- `type` is exactly `service_account`;
- `client_email` matches `^[a-z0-9-]{1,63}@[a-z0-9-]{1,63}\.iam\.gserviceaccount\.com$`;
- `private_key_id` is 40 hexadecimal characters;
- `token_uri` is absent or exactly `https://oauth2.googleapis.com/token`;
- `private_key` is an unencrypted PEM PKCS#8 (`BEGIN PRIVATE KEY`) RSA key of 2048 to 4096 bits
  with the public exponent 65537.

Other fields are ignored and are not stored apart from the secret as given. `project_id` is
shown as a hint if it looks like a project id.

## Commands

`connect` (new credential): with no values, the form; with `key_json`, the checks above, then
one token exchange (so a wrong key fails here, with a plain message: "Google rejected this key
(invalid_grant). If the key was created in the last minute, wait and try again; otherwise check
it hasn't been deleted or disabled." The host reports a step's error as text, so there is no
machine code), then the credential is stored with the token.
The credential shows `client_email` (the account) and `project_id` (a hint). `sign_in_again` does
not exist: a key Google refuses needs a new key (connect a new credential).

## The token

`refresh` (and `connect`) sign an RS256 JWT: header `{"alg":"RS256","typ":"JWT","kid":
<private_key_id>}`; claims `iss` = `sub` = `client_email`, `aud` = `https://oauth2.googleapis.com/token`,
`scope` = `https://www.googleapis.com/auth/cloud-platform`, `iat` = now (the host's clock),
`exp` = now + 3600. They POST it to `https://oauth2.googleapis.com/token` (a constant: nothing
read from the key or an answer chooses it) as `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`
and `assertion`. The answer must be JSON with `token_type` `Bearer`, an `access_token` of at
most 4096 token characters and `expires_in` of at least 60 (capped at 3600). The token and its
expiry are the credential's `state` (`{"v":1,"access_token":...,"expires_at":...}`) and
`expires_at`.

`refresh` leaves a token with more than 10 minutes left alone (the host asks 5 minutes before
expiry). `invalid_grant` and `invalid_client` from the endpoint mean Google rejected the key (the
credential needs a new key: `needs-reauth` on refresh; a key created seconds ago can be refused
until Google knows it); a clock complaint, throttling, a 5xx, a network error or an unreadable answer
are a transient failure that the host retries.

`apply` sets `authorization: Bearer <token>` for an https request to Vertex AI's hosts (no user
info, port 443 or none), and refuses everything else and an expired or missing token. It reads
no key and has no network.

## Hosts

Exact names, no `*`: `oauth2.googleapis.com` (the type's own `http-request`),
`aiplatform.googleapis.com` (Vertex's `global`) and `<location>-aiplatform.googleapis.com` for
each location in `LOCATIONS` (`src/lib.rs`, taken from [Google's list of Vertex AI generative AI
locations](https://cloud.google.com/vertex-ai/generative-ai/docs/learn/locations)). A new
location needs a release of the type. `on-response` is off.

## What an error carries

Never the key, the assertion, a token or the state. Messages are fixed text, or the status and
a short snake_case error code and at most 200 characters of the endpoint's `error_description`
with every secret (the key text, its PEM and base64, the key id, the assertion and its
signature, in their base64 and URL-encoded forms) replaced by `[redacted]`. The host redacts
again.

## Not supported

- **Multi-region endpoints** (`us` and `eu`, at `aiplatform.us.rep.googleapis.com` and
  `aiplatform.eu.rep.googleapis.com`) are a non-goal: the host list is the regional locations and
  `global` only, and lid-profiles' location pattern does not accept `us` or `eu`. Use a regional
  location of the continent you need.

## Known advisory: RUSTSEC-2023-0071 (Marvin, `rsa` 0.9)

`cargo audit` reports a timing side channel in `rsa` 0.9 for private-key operations, with no
patched 0.9 release (the fix is in 0.10, still a pre-release). It does not apply here: the only
key operated on is the caller's own, in a fresh wasm instance per call behind the host, where
nobody can time the signing, and `apply` never touches the key. `rsa` moves to 0.10 when it is
stable.
