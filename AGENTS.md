# lid-gcp: agent instructions

The Google Cloud extension for Lid: the `gcp-service-account` credential type, a wasm component
run by lid-credentials' `typehost`. Public, MIT. Built-in: Lid pins this repository's commit
(lid-profiles, for `lid-extension.yaml`) and a release's `gcp-service-account-<version>.wasm` by
sha256 (lid-credentials). How work moves across Lid is in `heylid/lid-system-docs`
`CONTRIBUTING.md`; this repository came from epic heylid/lid-system-docs#96 (grown in #117: WIT 0.3.0, operations, the `gcloud` integration), whose contract (§1
threat model, §2 WIT, §4 extensions, §6 `gcp-service-account`, amendments 1 to 4) binds it.

## Layout

- `lid-extension.yaml`: the manifest (`credential_types`; the format is lid-system-docs
  `docs/extensions.md`).
- `credential-types/gcp-service-account/src/`: `lib.rs` (metadata, `connect`, refresh, apply,
  the operations, the component's exports), `key.rs` (the key file's checks and the RS256
  assertion), `token.rs` (the exchange, the ID-token grant and their errors), `state.rs` (the opaque state), `redact.rs`,
  `net.rs` (the `Host` trait the logic is written against), `util.rs`.
- `integrations/gcloud.yaml`, `files/`, `scripts/gcloud-setup.sh`: the `gcloud` integration (the
  format is lid-system-docs `docs/extensions.md`). Environment variables are not in the manifest
  format: `files/lid-gcloud-profile.sh` (to `/etc/profile.d`, static: never source a file the sandbox
  user can write) sets them for login shells. `schemas/`: vendored from lid-profiles (see its README). Check with
  `python3 -I scripts/validate-manifests.py`, `scripts/lint-scripts.sh` (shellcheck),
  `scripts/test-gcloud-setup.sh`. The `mcp` entry is Google's remote Cloud
  CLI server (`transport: http`, `credential: gcp`, a `probe`): no sandbox process; the forward in
  lid-credentials authenticates it with this type's `apply` (so the type's hosts must keep
  `**.googleapis.com`). Its instructions carry the residual-risk paragraph (heylid/lid-system-docs#117, AI35).
- `setup.md`: the setup guide (`setup:` in `lid-extension.yaml`; at most 16 KiB, no templates, a
  `## Failures` section). Keep it true to the key checks in `docs/gcp-service-account.md` and to
  what the sandbox refuses; `scripts/validate-manifests.py` checks its shape and
  `scripts/test-setup-guide.sh` tests that.
- `wit/0.3.0/`: vendored from lid-credentials; never edit here (see `wit/README.md`). The type is
  built against 0.3.0 only.
- `harness/`: wasmtime with typehost's linker and limits, a fake network (`src/lib.rs`), and the
  tests that cross the boundary (`tests/gcp.rs`, `tests/boundary.rs`). Keep its limits equal to
  typehost's (contract §1.1–§1.3, §1.5, §2) when either changes. `tests/keys/`: throwaway test
  keys (see its README).
- `tools/componentize/`: core module to component, no WASI.
- `scripts/`: `build.sh`, `repro.sh`, `test.sh`, `check-wit.sh`. `docs/gcp-service-account.md`:
  the type's behavior.

## Commands

```sh
scripts/test.sh                                       # build the component, run every test
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --target wasm32-unknown-unknown -p lid-gcp-type --locked -- -D warnings
scripts/repro.sh                                      # two builds compared
scripts/check-wit.sh <branch>                         # wit/0.3.0/ vs lid-credentials'
```

On the shared laptop, run cargo through `lid-cargo` (`CARGO_CMD=lid-cargo scripts/test.sh`).

## Rules

- **Never print a secret yourself**, not even to check its format: a key, a token, a `.env`
  or credentials file. Load it into an environment variable and check it by its length or by
  a request's status. (Guardrail 7 in
  [CONTRIBUTING](https://github.com/heylid/lid-system-docs/blob/main/CONTRIBUTING.md#guardrails).)
- **Clean up after your tests**: stop every process and remove every container your run
  started, and check (`ps`, `docker ps`) before you report done. A container that was already
  running belongs to other work: never reuse or stop it. (Guardrail 8.)
- **Security is the bar** (the epic's §1). The type assumes hostile input: check the key again
  before anything is signed (`key.rs`), cap and strictly parse every answer, never echo an
  upstream body, never put the key, the assertion, a token or the state in an error or a log
  (`redact.rs`; an error's text is fixed or cut from a known field), refuse rather than guess.
- **The assertion goes to one URL.** `key::TOKEN_URL` is a constant; a key file naming another
  `token_uri` is refused, and nothing read from a key or an answer ever picks a destination.
- **Imports:** the component may import only `lid:credential-type/host` (and `/types`). No
  WASI: don't switch the build to `wasm32-wasip2`, and don't add a dependency that needs an OS
  (randomness, clocks, files). `rsa` pulls in `rand`; its `getrandom` is a custom source that
  always fails (`lib.rs`), so a code path that asks for randomness fails instead of reading
  something. A harness test checks the imports.
- **Hosts** (#117 contract §4.3): `**.googleapis.com` and `**.gke.goog`, nothing wider; `apply`
  checks the same suffixes with at least one label in front. The `operation`s are `sandbox: true`:
  every result carries an `expires-at` at most an hour ahead (the host refuses otherwise, AI20),
  and no operation may return the key, the assertion or a stored token.
- **Stored data is a contract:** field names, `state`'s JSON (`v: 1`) and what `connect` stores
  are read by later versions. Changing them needs a version and a reader for the old form.
- **Signing:** every JWT the tests make is verified with `ring`, which is independent of the
  `rsa` crate the component uses; a change to what is signed needs a case there.
- **wit/** changes come from lid-credentials only (its CI compares the copies). **Releases:**
  the build and tests run read-only; only the publish job holds a write token, and runs no
  cargo. `vX.Y.Z` tags only on `main` (lid-credentials' `main` pins only these);
  `vX.Y.Z-rc.N` tags only on an `epic-*` branch, published as pre-releases for an epic's
  preview. The crate's version is bumped in the same PR. A pin's sha256 comes from a local
  `scripts/repro.sh <version>` on the tagged commit, never from the release notes. Never rewrite
  a published tag (Lid pins its sha256). Agents don't push tags unless asked.
- CI runs on GitHub-hosted runners (public repository): never runs-on or self-hosted labels.
