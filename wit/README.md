# Vendored WIT

`0.3.0/credential-type.wit` is `lid:credential-type@0.3.0`, the interface between a credential
type and Lid's host (`typehost`). It belongs to the private `heylid/lid-credentials` repository
(its `wit/0.3.0/`), which owns it (heylid/lid-system-docs#117, contract §1); this copy must stay
identical. Don't edit it here: change it in lid-credentials and copy it again. This repository
builds against 0.3.0 only (0.1.0, the version of epic #96, is no longer vendored here).

Copied from: heylid/lid-credentials main at c3f31a173ed9675d5de72d726b7fbdb8b36f05a5, the commit that last
changed `wit/0.3.0/credential-type.wit` (the file is byte-identical to the earlier copy).

lid-credentials' CI compares the copies; `scripts/check-wit.sh [branch]` does the same by hand
(it needs `gh` with read access to lid-credentials).
