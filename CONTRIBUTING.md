# Contributing & Release Runbook

## Development Setup

Prerequisite: `Rust >= 1.80` (macOS or Linux).

```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
bash scripts/bump-version.sh --check
```

## Engineering Invariants

- **Never add hard deletes** (`std::fs::remove_file`, `std::fs::remove_dir_all`, `libc::unlink`) under `crates/*/src/`. Use `ag_mem_store::move_to_trash`.
- **Single-source versions**: Always bump versions using `./scripts/bump-version.sh <X.Y.Z>`.
- **No real secrets or personal paths**: Verify with `gitleaks detect --redact --config .gitleaks.toml`.
- **Preserve Pin immutability**: Never weaken `ag_pin_admin_ok()` triggers or `HumanPinGuard` ancestor checks.

## Release & Publishing Runbook (Step 1 + Step 2)

### 1. First-time GitHub & Homebrew Tap Setup
1. Create public repository `mora-na/homebrew-tap` and **initialize it with a README** so a default branch (`main`) exists for `actions/checkout`.
2. Create a Fine-Grained PAT scoped strictly to `mora-na/homebrew-tap` (`Contents: Read and write`) and add it as Actions secret `HOMEBREW_TAP_TOKEN`.
3. Set repository variable `ENABLE_HOMEBREW_TAP=true` when ready.

### 2. First-time npm Trusted Publishing (OIDC) Cold Start
> If your npm username/org is NOT `mora-na`, update `@mora-na` across `npm/*/package.json`, `npm/ag-memory/bin/ag-memory.js`, `server.json`, `.github/workflows/release.yml`, and `README.md` first.
>
> **WARNING**: Never manually publish the unpopulated `npm/ag-memory-*` directories at a real release version (such as `10.1.0`) — npm versions are immutable and users installing that version would get packages without binaries. Always bootstrap with a throwaway pre-release tag (e.g. `0.0.0-bootstrap.0` on dist-tag `bootstrap`).

1. Ensure 2FA is enabled on your npm account and that `.github/workflows/release.yml` is already merged to `main`.
2. Perform a **one-time manual bootstrap publish** from a temporary copy using `0.0.0-bootstrap.0` and `--tag bootstrap` (OIDC cannot create brand-new packages):
   ```bash
   npm login
   TMP_NPM="$(mktemp -d)"
   cp -R npm "$TMP_NPM/npm"
   cp README.md LICENSE "$TMP_NPM/npm/ag-memory/"
   for PKG in ag-memory-darwin-arm64 ag-memory-darwin-x64 ag-memory-linux-x64 ag-memory-linux-arm64; do
     cp LICENSE "$TMP_NPM/npm/${PKG}/"
   done
   python3 - "$TMP_NPM/npm" <<'PY'
   import json, pathlib, sys
   root = pathlib.Path(sys.argv[1])
   for p in root.glob("*/package.json"):
       data = json.loads(p.read_text(encoding="utf-8"))
       data["version"] = "0.0.0-bootstrap.0"
       if "optionalDependencies" in data:
           data["optionalDependencies"] = {k: "0.0.0-bootstrap.0" for k in data["optionalDependencies"]}
       p.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
   PY
   for PKG in ag-memory-darwin-arm64 ag-memory-darwin-x64 ag-memory-linux-x64 ag-memory-linux-arm64 ag-memory; do
     npm publish "$TMP_NPM/npm/${PKG}" --access public --tag bootstrap
   done
   ```
3. On **the same day**, configure **Trusted Publishers -> GitHub Actions** on all 5 packages on `npmjs.com`:
   - Owner: `mora-na`
   - Repository: `ag-memory`
   - Workflow filename: `release.yml`
   - Environment: `npm-release`
4. Set repository variable `ENABLE_NPM_PUBLISH=true` (and create the `npm-release` GitHub Environment).
5. **Within 48 hours** of configuring Trusted Publishers, push the real release tag (`git tag vX.Y.Z && git push origin vX.Y.Z`) to execute the first OIDC publish with real binaries and bind the immutable repository ID.

### 3. Official MCP Registry Activation
1. Confirm `npm view @mora-na/ag-memory@<ver> mcpName` returns `io.github.mora-na/ag-memory`.
2. Set repository variable `ENABLE_MCP_REGISTRY=true`.
3. The `publish-mcp-registry` job validates `server.json`, authenticates via `mcp-publisher login github-oidc`, publishes idempotently (`--skip-existing`) to `https://registry.modelcontextprotocol.io/v0.1/servers`, and verifies exact JSON fields in the live listing.
   *(Remember: Registry versions are strictly immutable — never enable before npm smoke tests pass.)*

### 4. Manual Re-Runs (`workflow_dispatch`) & OIDC Attestation Binding
When re-running `.github/workflows/release.yml` manually via **Actions -> Release -> Run workflow**:
- Always select **"Use workflow from: Tag `vX.Y.Z`"** (not `main`) AND enter the matching `tag` input (`vX.Y.Z`).
- GitHub Actions OIDC tokens (`actions/attest` SLSA provenance, npm Trusted Publishing, and MCP Registry `github-oidc`) bind their `ref` claim to the ref the workflow was dispatched from. Re-running from the Tag ref ensures attestations and OIDC provenance match `refs/tags/vX.Y.Z`.
- Release upload (`gh release upload --clobber`), npm publishing (per-package existence check), and MCP Registry publishing (`--skip-existing`) are all idempotent on retry.
