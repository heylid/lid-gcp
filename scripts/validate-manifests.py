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
# `probe` (epic 117 amendment, AI30) is added to lid-profiles' schema on its epic branch; until
# the vendored copy has it, the check adds it here: a tool name and at most 8 top-level arguments
# of any JSON (templating applies to string leaves), at most 3 deep and 1 KiB serialized (the
# depth and size are checked below, as JSON Schema cannot count bytes). Remove this when schemas/
# is re-vendored with it.
_mcp = integration_schema["definitions"]["mcp"]["properties"]
if "probe" not in _mcp:
    _mcp["probe"] = {
        "type": "object",
        "additionalProperties": False,
        "required": ["tool", "arguments"],
        "properties": {
            "tool": {"type": "string", "minLength": 1, "maxLength": 128},
            "arguments": {"type": "object", "maxProperties": 8},
        },
    }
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

# The remote MCP entry: https, a credential slot the integration has, a probe whose tool and
# arguments name what the Cloud CLI server takes, and nothing of the removed sandbox variant.
gcloud = yaml.safe_load((root / "integrations/gcloud.yaml").read_text())
slots = {c["name"] for c in gcloud.get("credentials", [])}
for m in gcloud.get("mcp", []):
    if m.get("transport") != "http" or not m.get("url", "").startswith("https://cloudcli.googleapis.com/"):
        errors.append("gcloud mcp: must be the remote https://cloudcli.googleapis.com server")
    if "command" in m or "env" in m:
        errors.append("gcloud mcp: the sandbox (stdio) variant is removed")
    if m.get("credential") not in slots:
        errors.append("gcloud mcp: credential must name a slot of the integration")
    probe = m.get("probe") or {}

    def depth(v):
        # An object or array is one level, and so are its members' levels below it.
        if isinstance(v, dict):
            return 1 + max(map(depth, v.values()), default=0)
        if isinstance(v, list):
            return 1 + max(map(depth, v), default=0)
        return 0

    args = probe.get("arguments", {})
    if depth(args) > 3 or len(json.dumps(args, separators=(",", ":")).encode()) > 1024:
        errors.append("gcloud mcp: probe arguments are at most 3 deep and 1 KiB serialized")
    if probe.get("tool") != "run_gcloud_command" or set(probe.get("arguments", {})) != {"command", "project"}:
        errors.append("gcloud mcp: the probe is run_gcloud_command with the arguments command and project")
    elif "--billing-project={{params.project}}" not in probe["arguments"]["command"]:
        errors.append("gcloud mcp: the probe's command needs --billing-project")

for t in ext.get("credential_types", []):
    if not (root / t["path"] / "Cargo.toml").is_file():
        errors.append(f"lid-extension.yaml: credential type {t['name']}: {t['path']}/Cargo.toml does not exist")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)
print("manifests valid")
