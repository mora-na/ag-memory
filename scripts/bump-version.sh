#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

usage() {
  echo "Usage: $0 --check | <X.Y.Z>" >&2
  exit 2
}

if [[ $# -ne 1 ]]; then
  usage
fi

MODE="$1"

if [[ "$MODE" == "--check" ]]; then
  python3 - <<'PY'
import json, re, sys, pathlib

def fail(msg):
    print(f"VERSION CHECK FAILED: {msg}", file=sys.stderr)
    sys.exit(1)

cargo_toml = pathlib.Path("Cargo.toml").read_text(encoding="utf-8")
m = re.search(r'(?ms)^\[workspace\.package\].*?^version\s*=\s*"([^"]+)"', cargo_toml)
if not m:
    fail("could not find [workspace.package] version in Cargo.toml")
ver = m.group(1)
if not re.match(r"^\d+\.\d+\.\d+$", ver):
    fail(f"invalid semver '{ver}' in Cargo.toml")

# Check Cargo.lock entries for all 7 workspace crates
lock_txt = pathlib.Path("Cargo.lock").read_text(encoding="utf-8")
crates = [
    "ag-mem-types", "ag-mem-text", "ag-mem-store",
    "ag-mem-engine", "ag-mem-hooks", "ag-mem-mcp", "ag-mem-cli",
]
for crate in crates:
    pat = rf'(?ms)\[\[package\]\]\s*\nname = "{re.escape(crate)}"\s*\nversion = "([^"]+)"'
    cm = re.search(pat, lock_txt)
    if not cm or cm.group(1) != ver:
        found = cm.group(1) if cm else "MISSING"
        fail(f"Cargo.lock {crate} version={found}, expected {ver}")

# Check plugin.json
pj = json.loads(pathlib.Path("plugin.json").read_text(encoding="utf-8"))
if pj.get("version") != ver:
    fail(f"plugin.json version={pj.get('version')}, expected {ver}")

# Check server.json
sj = json.loads(pathlib.Path("server.json").read_text(encoding="utf-8"))
if sj.get("version") != ver:
    fail(f"server.json version={sj.get('version')}, expected {ver}")
for i, pkg in enumerate(sj.get("packages", [])):
    if pkg.get("version") != ver:
        fail(f"server.json packages[{i}].version={pkg.get('version')}, expected {ver}")

# Check all 5 npm package.json files + main optionalDependencies + repository.directory
npm_files = [
    ("npm/ag-memory/package.json", "npm/ag-memory"),
    ("npm/ag-memory-darwin-arm64/package.json", "npm/ag-memory-darwin-arm64"),
    ("npm/ag-memory-darwin-x64/package.json", "npm/ag-memory-darwin-x64"),
    ("npm/ag-memory-linux-x64/package.json", "npm/ag-memory-linux-x64"),
    ("npm/ag-memory-linux-arm64/package.json", "npm/ag-memory-linux-arm64"),
]
for nf, expected_dir in npm_files:
    p = json.loads(pathlib.Path(nf).read_text(encoding="utf-8"))
    if p.get("version") != ver:
        fail(f"{nf} version={p.get('version')}, expected {ver}")
    repo_dir = (p.get("repository") or {}).get("directory")
    if repo_dir != expected_dir:
        fail(f"{nf} repository.directory={repo_dir}, expected {expected_dir}")
    if nf == "npm/ag-memory/package.json":
        for dep, dver in p.get("optionalDependencies", {}).items():
            if dver != ver:
                fail(f"{nf} optionalDependencies[{dep}]={dver}, expected {ver}")

# Check versioned doc headers so they never drift from Cargo.toml
doc_headers = [
    ("rules/AGENTS.md", r"^# `ag-memory` v(\d+\.\d+\.\d+) \(Schema v12 / Config v4\)$"),
    ("skills/memory-ops/SKILL.md", r"^# Project Memory Operations \(`memory-ops` — v(\d+\.\d+\.\d+) / Schema v12 / Config v4 / Envelope v5\)$"),
    ("skills/memory-ops/references/dreaming-and-v11.md", r"^# ag-memory v(\d+\.\d+\.\d+) Reference \(Schema v12 / Config v4 / Envelope v5\):"),
    ("docs/OPERATIONS.md", r"^# `ag-memory` Operations Runbook \(v(\d+\.\d+\.\d+) / Schema v12 / Config v4 / Envelope v5\)$"),
]
for df, pat in doc_headers:
    txt = pathlib.Path(df).read_text(encoding="utf-8")
    dm = re.search(pat, txt, re.MULTILINE)
    if not dm:
        fail(f"{df} missing expected versioned header")
    if dm.group(1) != ver:
        fail(f"{df} header version={dm.group(1)}, expected {ver}")

print(f"VERSION CHECK OK: all manifests and doc headers match {ver}")
PY
  exit 0
fi

NEW_VER="$MODE"
if [[ ! "$NEW_VER" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "Error: version must be X.Y.Z, got '$NEW_VER'" >&2
  exit 2
fi

python3 - "$NEW_VER" <<'PY'
import json, re, sys, pathlib

new_ver = sys.argv[1]

# 1. Cargo.toml ([workspace.package] version)
ct_path = pathlib.Path("Cargo.toml")
ct = ct_path.read_text(encoding="utf-8")
ct_new, n = re.subn(
    r'(?ms)(^\[workspace\.package\].*?^version\s*=\s*")[^"]+(")',
    rf'\g<1>{new_ver}\2',
    ct,
    count=1,
)
if n != 1:
    sys.exit("failed to update [workspace.package] version in Cargo.toml")
ct_path.write_text(ct_new, encoding="utf-8")

# 2. plugin.json
pj_path = pathlib.Path("plugin.json")
pj = json.loads(pj_path.read_text(encoding="utf-8"))
pj["version"] = new_ver
pj_path.write_text(json.dumps(pj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

# 3. server.json
sj_path = pathlib.Path("server.json")
sj = json.loads(sj_path.read_text(encoding="utf-8"))
sj["version"] = new_ver
for pkg in sj.get("packages", []):
    pkg["version"] = new_ver
sj_path.write_text(json.dumps(sj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

# 4. npm/*/package.json
npm_files = [
    "npm/ag-memory/package.json",
    "npm/ag-memory-darwin-arm64/package.json",
    "npm/ag-memory-darwin-x64/package.json",
    "npm/ag-memory-linux-x64/package.json",
    "npm/ag-memory-linux-arm64/package.json",
]
for nf in npm_files:
    p_path = pathlib.Path(nf)
    p = json.loads(p_path.read_text(encoding="utf-8"))
    p["version"] = new_ver
    if nf == "npm/ag-memory/package.json" and "optionalDependencies" in p:
        for dep in list(p["optionalDependencies"].keys()):
            p["optionalDependencies"][dep] = new_ver
    p_path.write_text(json.dumps(p, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
# 5. Versioned doc headers
doc_headers = [
    ("rules/AGENTS.md", r"(?m)^(# `ag-memory` v)\d+\.\d+\.\d+( \(Schema v12 / Config v4\))$"),
    ("skills/memory-ops/SKILL.md", r"(?m)^(# Project Memory Operations \(`memory-ops` — v)\d+\.\d+\.\d+( / Schema v12 / Config v4 / Envelope v5\))$"),
    ("skills/memory-ops/references/dreaming-and-v11.md", r"(?m)^(# ag-memory v)\d+\.\d+\.\d+( Reference \(Schema v12 / Config v4 / Envelope v5\):)"),
    ("docs/OPERATIONS.md", r"(?m)^(# `ag-memory` Operations Runbook \(v)\d+\.\d+\.\d+( / Schema v12 / Config v4 / Envelope v5\))$"),
]
for df, pat in doc_headers:
    dp = pathlib.Path(df)
    txt = dp.read_text(encoding="utf-8")
    updated, count = re.subn(pat, rf"\g<1>{new_ver}\2", txt, count=1)
    if count != 1:
        sys.exit(f"failed to update versioned header in {df}")
    dp.write_text(updated, encoding="utf-8")
PY

cargo update --workspace --offline >/dev/null
"$0" --check
