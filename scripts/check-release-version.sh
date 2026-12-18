#!/usr/bin/env bash
# 校验 release tag 与 Cargo/Python/Node 版本一致。
set -euo pipefail
cd "$(dirname "$0")/.."

tag="${1:-${GITHUB_REF_NAME:-}}"
tag="${tag#v}"
if [[ -z "$tag" ]]; then
  echo "usage: $0 <tag>" >&2
  exit 2
fi

python3 - "$tag" <<'PY'
import json
import sys
import tomllib
from pathlib import Path

expected = sys.argv[1]

with Path("Cargo.toml").open("rb") as handle:
    cargo = tomllib.load(handle)
workspace_version = cargo["workspace"]["package"]["version"]
package_version = cargo["package"]["version"]

with Path("bindings/python/pyproject.toml").open("rb") as handle:
    pyproject = tomllib.load(handle)
python_version = pyproject["project"]["version"]

with Path("bindings/node/package.json").open() as handle:
    node_version = json.load(handle)["version"]

with Path("bindings/node/package-lock.json").open() as handle:
    node_lock_version = json.load(handle)["version"]

values = {
    "tag": expected,
    "Cargo.toml package": package_version,
    "Cargo.toml workspace": workspace_version,
    "pyproject.toml": python_version,
    "package.json": node_version,
    "package-lock.json": node_lock_version,
}
bad = {name: value for name, value in values.items() if value != expected}
if bad:
    print("version mismatch:", file=sys.stderr)
    for name, value in values.items():
        print(f"  {name}: {value}", file=sys.stderr)
    raise SystemExit(1)
print(f"release versions match: {expected}")
PY
