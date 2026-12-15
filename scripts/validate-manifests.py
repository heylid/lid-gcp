#!/usr/bin/env python3
"""Validate lid-extension.yaml and the integrations it lists against the JSON Schemas in schemas/.

Also checks that every `source:` file exists and stays inside the repo, and that every
`credential_types` path holds a crate.
"""
import json
import pathlib
import re
import sys

import jsonschema
import yaml

root = pathlib.Path(__file__).resolve().parent.parent
errors = []


def load_schema(name):
    return json.loads((root / "schemas" / name).read_text())


def check(doc, schema, label):
    for e in jsonschema.Draft202012Validator(schema).iter_errors(doc):
        where = "/".join(str(p) for p in e.absolute_path) or "(root)"
        errors.append(f"{label}: {where}: {e.message}")


ext = yaml.safe_load((root / "lid-extension.yaml").read_text())
check(ext, load_schema("extension.json"), "lid-extension.yaml")
integration_schema = load_schema("integration.json")
for rel in ext.get("integrations", []):
    doc = yaml.safe_load((root / rel).read_text())
    check(doc, integration_schema, rel)
    for kind in ("files", "scripts"):
        for prim in doc.get(kind, []):
            src = prim.get("source")
            if src is None:
                continue
            p = (root / src).resolve()
            if ".." in pathlib.PurePosixPath(src).parts or root not in p.parents:
                errors.append(f"{rel}: source {src} leaves the repo")
            elif not p.is_file():
                errors.append(f"{rel}: source {src} does not exist")

# The MCP server's pinned version must be the same in both places of its command (the image's marker
# and the npx fallback).
gcloud = yaml.safe_load((root / "integrations/gcloud.yaml").read_text())
for m in gcloud.get("mcp", []):
    cmd = m.get("command", "")
    npx = set(re.findall(r"gcloud-mcp@([0-9][^\s'\"]*)", cmd))
    marker = set(re.findall(r'\.version[^=]*= ([0-9][^\s;\]]*)', cmd))
    if len(npx) != 1 or npx != marker:
        errors.append(f"gcloud-mcp: pinned versions differ in the command (npx {sorted(npx)}, marker {sorted(marker)})")

for t in ext.get("credential_types", []):
    if not (root / t["path"] / "Cargo.toml").is_file():
        errors.append(f"lid-extension.yaml: credential type {t['name']}: {t['path']}/Cargo.toml does not exist")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)
print("manifests valid")
