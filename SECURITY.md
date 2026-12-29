# Security Policy

## Supported Versions

Only the latest release line (`10.x`) receives security fixes.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.
Report vulnerabilities privately via **GitHub Security Advisories** ("Report a vulnerability" in the repository's **Security** tab), or contact the maintainer directly.

Please include:
- `ag-memory --version` and OS/architecture
- Reproduction steps or proof-of-concept
- Potential impact (e.g., secret exposure, Pin immutability bypass, workspace escape, symlink traversal)

## Security Architecture Highlights

- **Zero network / zero egress**: `ag-memory` contains no HTTP client and sends no data off-machine.
- **Data-only trust boundary**: Memories, WAL events, and resources are tagged `trust="data-only"` to defend against prompt injection.
- **Secret redaction**: Tier-1/Tier-2 secret scanner blocks and redacts credentials across write paths, code slices, and telemetry.
- **Filesystem hardening**: `0700` dirs, `0600` files, `O_NOFOLLOW`, atomic temp-file writes, and zero hard deletes (OS Trash only).
- **Database hardening**: `PRAGMA trusted_schema = OFF`, SQLite authorizer-enforced read-only connections, and `ag_pin_admin_ok()` trigger-protected `pinned=1` records requiring a verified foreground human TTY.
- **Optional fail-closed allowlist**: Set `AG_MEMORY_ALLOWED_WORKSPACES` to restrict accessible repositories.
