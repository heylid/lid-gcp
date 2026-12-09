# Vendored WIT

`credential-type.wit` is `lid:credential-type@0.1.0`, the interface between a credential type and
Lid's host (`typehost`). It belongs to the private `heylid/lid-credentials` repository (its
`wit/`), which owns it (heylid/lid-system-docs#96, contract §2); this copy must stay identical.
Don't edit it here: change it in lid-credentials and copy it again.

Copied from: heylid/lid-credentials at c99aca8 (branch `epic-96-wasm-credential-types`; the same
file lid-aws vendors), which has the text of contract amendment 5.2 (`error-kind`, `step-error`).

lid-credentials' CI compares the copies; `scripts/check-wit.sh [branch]` does the same by hand
(it needs `gh` with read access to lid-credentials).
