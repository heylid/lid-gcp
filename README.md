# lid-gcp

The Google Cloud extension for [Lid](https://heylid.com). It is built into Lid, like
[`lid-github`](https://github.com/heylid/lid-github) and
[`lid-aws`](https://github.com/heylid/lid-aws): Lid pins a commit of this repository for the
manifest, and a release of it for the compiled credential type.

## What it does

It holds the **`gcp-service-account` credential type**: a WebAssembly component that
authenticates requests to **Google Cloud** (Vertex AI, and any `*.googleapis.com` or `*.gke.goog` host) with a service account's access token, and mints ID tokens and short-lived access tokens for an agent's sandbox. Lid runs it
inside its credential service, in a sandboxed wasm runtime with no access to anything but the one
credential it is applying; the key never enters a sandbox.

You give it a service account's **JSON key file**. Lid checks it, signs a short-lived RS256
assertion with the key, exchanges it at `https://oauth2.googleapis.com/token` for an access token,
keeps the token (an hour; renewed before it expires) and sets `Authorization: Bearer <token>` on
requests to Google. Connecting does the first exchange, so a wrong or disabled key is refused
at once, and shows the account's email and the key's project. The details (what is checked, the
hosts, errors, limits) are in [`docs/gcp-service-account.md`](docs/gcp-service-account.md).

What the service account needs: the `Vertex AI User` role (`roles/aiplatform.user`) on the
project, and the models enabled (Claude models on Vertex need enabling in Model Garden).

## The `gcloud` integration

`integrations/gcloud.yaml` signs an agent's sandbox in to Google Cloud (heylid/lid-system-docs#117,
contract §5.2). Its slot `gcp` accepts a `gcp-service-account` credential (no rules: the hosts come
from the type). The sandbox gets a **placeholder** key file at `~/.config/lid/gcp-key.json` (and the
same at gcloud's Application Default Credentials path), `gcloud auth activate-service-account` runs
on every boot, and the project (the `project` parameter, or the key's own `project_id`) and the
optional `region` become gcloud's defaults. Lid's egress proxy answers the sandbox's token requests
and swaps the placeholder for the real token; the real key never enters the sandbox. `mcp` (off by
default) is Google's **remote Cloud CLI MCP server** (`https://cloudcli.googleapis.com/mcp`, tools
`run_gcloud_command` and `run_bq_command`): lid-sessions calls it through lid-credentials' forward, which adds
the service account's bearer token, so it needs no sandbox and nothing is installed (the earlier sandbox
`gcloud-mcp` variant is gone). It runs commands **inside Google Cloud as the service account**, where Lid
cannot see them: Lid refuses commands that try to get credentials out and checks every answer, but the
service account's IAM roles are the boundary. The instructions say what to set up (enable the Cloud CLI
Execution API, grant `roles/mcp.toolUser`), which roles not to grant (those that mint credentials or act as
other accounts), and to put `--billing-project` or `--project` on every command. A test run makes one
read-only signed call, `probe`: `gcloud projects describe <project> --billing-project=<project>` (the
`project` parameter; with none set, no probe). `probe` and `credential` on an MCP entry are read by
lid-profiles (epic 117 amendment); the vendored schema has both, and `scripts/validate-manifests.py`
adds the depth and size limits of the probe's arguments, which a schema can't express.

The manifest format has no environment variables, so `/etc/profile.d/lid-gcloud.sh` (a static,
root-owned file of the integration, filled in when applied) sets `GOOGLE_APPLICATION_CREDENTIALS`
and, when the `project` parameter is set, `CLOUDSDK_CORE_PROJECT`: **only login shells get them**.
Everything else works without them (gcloud's config, and the same placeholder key at the ADC
path). The boot script also points gcloud at the system CA bundle, which holds Lid's egress CA.
The key file's template `{{credentials.gcp.key_file_json}}` is a field of a wasm type: lid-profiles validates it from its
epic-117 branch on (against `main` of lid-profiles it is refused).

## The setup guide

`setup.md` is the extension's setup guide, named by `setup: setup.md` in `lid-extension.yaml`. Lid
serves it to the person connecting Google Cloud and to Lid's setup agent, which reads it before telling
the user what to create. It covers where to create the credential, the exact permissions and
why, what to enter for each setting, and a Failures table that maps an error to its fix. It covers creating the service account and key, organization policies that block key
creation, and keeps the roles for models (Vertex AI) apart from those for the sandbox (the
`gcloud` integration).
It is Markdown, at most 16 KiB, with no templates (`{{ ... }}`), and it must keep a `## Failures`
section. Every step is checked against the provider's current documentation, which the guide
links; the provider's wording may change, so update the guide when it does.
`scripts/test-setup-guide.sh` tests these checks, and the validator runs them.

## How it is laid out

```
lid-extension.yaml                     the extension: name, title, its setup guide, its integration and credential types
setup.md                               the setup guide (served to people and to Lid's setup agent)
integrations/gcloud.yaml               the `gcloud` integration (files/, scripts/ hold what it writes and runs)
schemas/                               the manifest JSON Schemas, vendored from lid-profiles (see schemas/README.md)
credential-types/gcp-service-account/  the type: a Rust crate compiled to a component
wit/0.3.0/                             lid:credential-type@0.3.0, vendored from lid-credentials (see wit/README.md)
harness/                               tests only: runs a component the way Lid's typehost does
tools/componentize/                    wraps the compiled module into a component (no WASI)
scripts/                               build.sh, repro.sh, test.sh, check-wit.sh; the integration's setup
                                       script and its checks (validate-manifests.py, lint-scripts.sh,
                                       test-gcloud-setup.sh)
```

## Development

Rust is pinned by `rust-toolchain.toml` (with the `wasm32-unknown-unknown` target).

```sh
scripts/build.sh              # dist/gcp-service-account.wasm and dist/SHA256SUMS
scripts/test.sh               # build, then every test (the harness runs the component)
scripts/repro.sh              # two builds from scratch at different paths; fails if they differ
scripts/check-wit.sh [branch] # wit/0.3.0/ against lid-credentials' (needs gh with access to it)
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --target wasm32-unknown-unknown -p lid-gcp-type --locked -- -D warnings
```

`CARGO_CMD` makes the scripts run another cargo (e.g. a wrapper that limits jobs).

**Why not `wasm32-wasip2`.** Rust's standard library for `wasm32-wasip2` makes the component
import `wasi:cli`, `wasi:io` and `wasi:clocks`, and Lid's host links nothing but its own `host`
interface, so it would refuse the component. The type is built for `wasm32-unknown-unknown` and
wrapped into a component by `tools/componentize` (`wit-component`, no WASI adapter); its only
imports are `lid:credential-type/host` and `/types`.

**RSA in wasm.** The signature is RS256 (PKCS#1 v1.5 with SHA-256), done in pure Rust with the
`rsa` and `sha2` crates: it is deterministic and needs no randomness, which the host does not
offer. The time comes from the host's `now()`.

**Tests.** Unit tests (`cargo test -p lid-gcp-type`) cover the small checks. The harness tests
(`harness/tests/`) run the built component in wasmtime with typehost's linker and limits against
a fake token endpoint: every JWT the component signs is verified with `ring` (independent of the
`rsa` crate), every refusal of a key file is covered (type, email, key id, `token_uri`, key kind
and size, oversized input), and hostile answers (huge, malformed, redirects, errors echoing the
key or the assertion) must give errors that carry none of them.

**CI** (`.github/workflows/ci.yml`, GitHub-hosted runners: this repository is public): fmt,
clippy, the build, the tests and the reproducibility check. `wit/` is compared with
lid-credentials' from lid-credentials' CI, which can read this public repository;
`scripts/check-wit.sh` is the same check, run by hand.

## Releases

Two kinds of tag, both matching the version `X.Y.Z` in `credential-types/*/Cargo.toml`:

| Tag | Tagged commit | Published as | Pinned by |
|---|---|---|---|
| `vX.Y.Z` | on `main` | a release | lid-credentials' `main` (only final releases) |
| `vX.Y.Z-rc.N` | on an `epic-*` branch | a pre-release | an epic's preview, before the epic merges |

`.github/workflows/release.yml` checks the tag against its branch and the version, builds twice
from scratch and compares, and runs the tests on the result, in a read-only job (no token on
disk); a second job, which runs no build, checks `SHA256SUMS` and publishes
`gcp-service-account-<version>.wasm` and `SHA256SUMS` (`<version>` is the tag without the `v`,
`-rc.N` included).

Lid's credential service pins a release's URL and sha256 (`credential-types.toml` in
lid-credentials); a new release reaches Lid only through a reviewed bump there. **Take the
sha256 for a pin from a local `scripts/repro.sh <version>` run on the tagged commit**, not from
the release notes or the release's `SHA256SUMS`: the build is reproducible, so a local build is
the independent check that the published file is what the source builds.

A change to a field's name or what is stored is a change to every stored credential in
Lid: it must read what earlier versions stored.

## License

MIT, see [`LICENSE`](LICENSE). The test keys in `harness/tests/keys/` are throwaway keys made for
the tests.
