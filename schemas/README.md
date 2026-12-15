# Vendored schemas

`extension.json` and `integration.json` are copies of `schemas/` in the private
`heylid/lid-profiles` repository, which owns them (epic 99 contract, section 1.4). They are
copied here because this public repository's CI cannot read a private one.

Copied from: heylid/lid-profiles at 75b7d79e01cb9f11bba050a9f909ec553f65a48f (branch
`epic-117-aws-gcp-sandboxes`, whose schemas are those of `main`), except
`extension.json`, which is from 17265326901f83118e3b130cbf7bc499cae9cbe4 (branch `epic-139-onboarding`, epic
heylid/lid-system-docs#139: it adds the `setup` key and nothing else). Re-vendor both from `main`
once that branch has merged.

The schemas check shapes and limits only. lid-profiles' own build also checks names across the
manifest, `when`, and the references in templates, **including the fields of a wasm type
(`{{credentials.gcp.key_file_json}}`, epic heylid/lid-system-docs#117)**: those arrive with
lid-profiles' epic-117 branch, so a validation against `main` of lid-profiles may refuse this
manifest until that branch merges.
