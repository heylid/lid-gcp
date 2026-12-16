# Vendored schemas

`extension.json` and `integration.json` are copies of `schemas/` in the private
`heylid/lid-profiles` repository, which owns them (epic 99 contract, section 1.4). They are
copied here because this public repository's CI cannot read a private one.

Copied from: heylid/lid-profiles at cb1c81a (branch `epic-117-aws-gcp-sandboxes`). It has the `credential` field of
an MCP entry (epic 109) but not yet `probe` (epic 117, AI30): `scripts/validate-manifests.py`
adds `probe` to the schema until a vendored copy has it.

The schemas check shapes and limits only. lid-profiles' own build also checks names across the
manifest, `when`, and the references in templates, **including the fields of a wasm type
(`{{credentials.gcp.key_file_json}}`, epic heylid/lid-system-docs#117)**: those arrive with
lid-profiles' epic-117 branch, so a validation against `main` of lid-profiles may refuse this
manifest until that branch merges.
