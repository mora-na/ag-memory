"""Pure-Python Git/Worktree/Submodule topology resolver, 3-level branch promotion, and drift sweep."""

from __future__ import annotations

import hashlib
import os
import posixpath
import re
import shutil
import sqlite3
import subprocess
import sys
import time
from dataclasses import dataclass

_GIT_BIN: str | None = None
_RG_BIN: str | None = None
_SUBCMD_NO_EXT = {"diff", "diff-tree", "log", "show"}
_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40,64}$")
_GIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_WORKTREE_CONFIG_RE = re.compile(r"^\s*worktree\s*=\s*(.+?)\s*$", re.IGNORECASE)
_REMOTE_ORIGIN_RE = re.compile(r'^\[remote\s+"origin"\]\s*$', re.IGNORECASE)
_SECTION_RE = re.compile(r"^\[.*\]\s*$")
_URL_LINE_RE = re.compile(r"^\s*url\s*=\s*(.+?)\s*$", re.IGNORECASE)


def is_valid_git_sha(val: object) -> bool:
    """Return True only for 7..64 hex git SHAs (blocks option/path injection such as --output=...)."""
    return isinstance(val, str) and bool(_GIT_SHA_RE.match(val.strip()))


@dataclass
class ProjectCtx:
    project_id: str
    canonical_key: str
    slug: str
    root_path: str
    git_dir: str | None
    git_common_dir: str | None
    is_git: bool
    is_submodule: bool
    branch: str
    default_branch: str
    head_sha: str | None
    rel_prefix: str = ""


def normalize_rel_path(path_str: str, root_path: str = "") -> str:
    """Normalize a repo-relative or root-contained absolute path without damaging dotfiles (.github)."""
    if not path_str:
        return ""
    s = path_str.strip()
    if not s:
        return ""
    if root_path and os.path.isabs(os.path.expanduser(s)):
        real_r = os.path.realpath(os.path.expanduser(root_path))
        real_p = os.path.realpath(os.path.expanduser(s))
        if real_p == real_r:
            return "."
        if real_p.startswith(real_r.rstrip(os.sep) + os.sep):
            s = os.path.relpath(real_p, real_r)
        else:
            return ""
    s = s.replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    if s == "." or s == "":
        return "." if s == "." else ""
    norm = posixpath.normpath(s).rstrip("/")
    if not norm or norm == "..":
        return "" if norm == ".." else "."
    if norm.startswith("../"):
        return ""
    while norm.startswith("./"):
        norm = norm[2:]
    return norm or "."


def _fallback_tool_paths(name: str) -> list[str]:
    cands: list[str] = []
    hb_prefix = os.environ.get("HOMEBREW_PREFIX", "").strip()
    if hb_prefix:
        cands.append(os.path.join(hb_prefix, "bin", name))
    cands.extend([os.path.join(os.path.dirname(sys.executable), name), f"/usr/local/bin/{name}", f"/usr/bin/{name}"])
    return cands


def _git_bin() -> str:
    global _GIT_BIN
    if _GIT_BIN is None:
        found = shutil.which("git")
        if not found:
            for cand in _fallback_tool_paths("git"):
                if os.path.isfile(cand) and os.access(cand, os.X_OK):
                    found = cand
                    break
        _GIT_BIN = found or "git"
    return _GIT_BIN


def _rg_bin() -> str | None:
    global _RG_BIN
    if _RG_BIN is None:
        found = shutil.which("rg")
        if not found:
            for cand in _fallback_tool_paths("rg"):
                if os.path.isfile(cand) and os.access(cand, os.X_OK):
                    found = cand
                    break
        _RG_BIN = found or ""
    return _RG_BIN or None


def run_git_ro(
    root_path: str,
    args: list[str],
    timeout: float = 1.5,
) -> subprocess.CompletedProcess[str]:
    """Run a read-only, lock-free git command without invoking repo fsmonitor or external diff/textconv."""
    cmd: list[str] = [
        _git_bin(),
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.quotepath=false",
        "--no-optional-locks",
        "-C",
        root_path,
    ]
    if args:
        sub = args[0]
        cmd.append(sub)
        if sub in _SUBCMD_NO_EXT:
            cmd.extend(["--no-ext-diff", "--no-textconv"])
        cmd.extend(args[1:])
    try:
        return subprocess.run(
            cmd,
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return subprocess.CompletedProcess(cmd, 128, "", str(exc))


def is_excluded_path(path_str: str) -> bool:
    """Return True if path_str is /, $HOME exact, temp dir, or internal Antigravity/memory dir."""
    if not path_str:
        return True
    real = os.path.realpath(os.path.expanduser(path_str))
    home = os.path.realpath(os.path.expanduser("~"))
    if real in ("/", home):
        return True
    from .db import get_data_dir

    data_dir = os.path.realpath(get_data_dir())
    internal_prefixes = (
        os.path.realpath(os.path.expanduser("~/.gemini")),
        data_dir,
        os.path.realpath(os.path.expanduser("~/.ssh")),
        os.path.realpath(os.path.expanduser("~/.aws")),
        os.path.realpath(os.path.expanduser("~/.kube")),
    )
    for p in internal_prefixes:
        if real == p or real.startswith(p + os.sep):
            return True
    if os.environ.get("AG_MEMORY_ALLOW_TMP_WORKSPACE") == "1":
        return False
    tmp_prefixes = ("/tmp", "/private/tmp", "/private/var/folders")
    for p in tmp_prefixes:
        if real == p or real.startswith(p + os.sep):
            return True
    return False


def _normalize_remote_url(raw_url: str) -> str:
    url = raw_url.strip()
    if not url:
        return ""
    if url.startswith("git@") and ":" in url:
        host_part, path_part = url[4:].split(":", 1)
        norm = f"{host_part}/{path_part}"
    else:
        m = re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://(?:[^/@]+@)?([^/]+)/(.*)$", url)
        if m:
            host = m.group(1).split(":", 1)[0]
            norm = f"{host}/{m.group(2)}"
        else:
            norm = url
    norm = norm.rstrip("/").removesuffix(".git")
    return norm.lower()


def _read_origin_url(git_common_dir: str) -> str:
    cfg = os.path.join(git_common_dir, "config")
    if not os.path.isfile(cfg):
        return ""
    in_origin = False
    try:
        with open(cfg, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if _REMOTE_ORIGIN_RE.match(line):
                    in_origin = True
                    continue
                if _SECTION_RE.match(line):
                    in_origin = False
                    continue
                if in_origin:
                    m = _URL_LINE_RE.match(line)
                    if m:
                        return _normalize_remote_url(m.group(1))
    except OSError:
        return ""
    return ""


def _resolve_ref_sha(ref: str, git_dir: str, git_common_dir: str) -> str | None:
    for base in (git_dir, git_common_dir):
        p = os.path.join(base, ref)
        if os.path.isfile(p):
            try:
                with open(p, "r", encoding="utf-8", errors="replace") as fh:
                    val = fh.read().strip()
                if _HEX40_RE.match(val):
                    return val
            except OSError:
                pass
    packed = os.path.join(git_common_dir, "packed-refs")
    if os.path.isfile(packed):
        try:
            with open(packed, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if not line or line.startswith(("#", "^")):
                        continue
                    parts = line.strip().split(" ", 1)
                    if len(parts) == 2 and parts[1] == ref and _HEX40_RE.match(parts[0]):
                        return parts[0]
        except OSError:
            pass
    return None


def _ref_exists(ref: str, git_common_dir: str) -> bool:
    if os.path.isfile(os.path.join(git_common_dir, ref)):
        return True
    packed = os.path.join(git_common_dir, "packed-refs")
    if os.path.isfile(packed):
        try:
            with open(packed, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if line.rstrip().endswith(" " + ref):
                        return True
        except OSError:
            pass
    return False


def _read_head_state(git_dir: str, git_common_dir: str) -> tuple[str, str | None]:
    head_file = os.path.join(git_dir, "HEAD")
    if not os.path.isfile(head_file):
        return "main", None
    try:
        with open(head_file, "r", encoding="utf-8", errors="replace") as fh:
            raw = fh.read().strip()
    except OSError:
        return "main", None
    if raw.startswith("ref: "):
        ref = raw[5:].strip()
        sha = _resolve_ref_sha(ref, git_dir, git_common_dir)
        if ref.startswith("refs/heads/"):
            return ref[len("refs/heads/") :], sha
        return ref, sha
    if _HEX40_RE.match(raw):
        return f"DETACHED:{raw[:12]}", raw
    return "main", None


def _detect_default_branch(git_common_dir: str, git_dir: str = "") -> str:
    origin_head = os.path.join(git_common_dir, "refs", "remotes", "origin", "HEAD")
    if os.path.isfile(origin_head):
        try:
            with open(origin_head, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read().strip()
            if content.startswith("ref: refs/remotes/origin/"):
                return content.split("ref: refs/remotes/origin/", 1)[1].strip()
        except OSError:
            pass
    for cand in ("main", "master", "trunk", "develop", "dev"):
        if _ref_exists(f"refs/heads/{cand}", git_common_dir):
            return cand
    if git_dir:
        br, _ = _read_head_state(git_dir, git_common_dir)
        if br and not br.startswith("DETACHED:"):
            return br
    return "main"


def _sha16(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()[:16]


def _slugify(name: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9._-]+", "-", name).strip("-._").lower()
    return (s or "proj")[:40]


def resolve_workspace(target_path: str, fallback_ws: str = "") -> ProjectCtx | None:
    """Resolve workspace topology in pure Python (<0.2ms, zero git subprocesses)."""
    probe = target_path or fallback_ws
    if not probe:
        return None
    expanded = os.path.expanduser(probe)
    if not os.path.exists(expanded):
        parent = os.path.dirname(expanded)
        if not parent or not os.path.exists(parent):
            if not fallback_ws:
                return None
            expanded = os.path.expanduser(fallback_ws)
    real_probe = os.path.realpath(expanded)
    start_dir = real_probe if os.path.isdir(real_probe) else os.path.dirname(real_probe)
    if is_excluded_path(start_dir):
        return None

    home = os.path.realpath(os.path.expanduser("~"))
    cur = start_dir
    while cur and cur != "/" and cur != home:
        dot_git = os.path.join(cur, ".git")
        if os.path.islink(dot_git) and os.environ.get("AG_MEMORY_ALLOW_UNVERIFIED_GITDIR") != "1":
            real_dot = os.path.realpath(dot_git)
            if os.path.dirname(real_dot) != os.path.realpath(cur):
                # Reject symlinked .git pointing outside current repo directory; fall through to dir_*
                parent = os.path.dirname(cur)
                if parent == cur:
                    break
                cur = parent
                continue
        if os.path.isdir(dot_git):
            git_dir = os.path.realpath(dot_git)
            git_common_dir = git_dir
            is_sub = "/.git/modules/" in git_common_dir.replace("\\", "/")
            break
        if os.path.isfile(dot_git):
            try:
                with open(dot_git, "r", encoding="utf-8", errors="replace") as fh:
                    line = fh.readline().strip()
            except OSError:
                line = ""
            if line.startswith("gitdir:"):
                gd_raw = line.split("gitdir:", 1)[1].strip()
                cand_git_dir = os.path.realpath(gd_raw if os.path.isabs(gd_raw) else os.path.join(cur, gd_raw))
                allow_unverified = os.environ.get("AG_MEMORY_ALLOW_UNVERIFIED_GITDIR") == "1"
                verified_gitdir = allow_unverified
                if not verified_gitdir and os.path.isdir(cand_git_dir) and os.path.isfile(os.path.join(cand_git_dir, "HEAD")):
                    real_dot_git = os.path.realpath(dot_git)
                    real_cur = os.path.realpath(cur)
                    back_file = os.path.join(cand_git_dir, "gitdir")
                    if os.path.isfile(back_file):
                        try:
                            with open(back_file, "r", encoding="utf-8", errors="replace") as bfh:
                                back_raw = bfh.read().strip()
                            if back_raw:
                                back_real = os.path.realpath(
                                    back_raw if os.path.isabs(back_raw) else os.path.join(cand_git_dir, back_raw)
                                )
                                if back_real == real_dot_git:
                                    verified_gitdir = True
                        except OSError:
                            pass
                    if not verified_gitdir:
                        gd_posix = cand_git_dir.replace("\\", "/")
                        if "/.git/modules/" in gd_posix:
                            wt_cfg: str | None = None
                            cfg_file = os.path.join(cand_git_dir, "config")
                            if os.path.isfile(cfg_file):
                                try:
                                    with open(cfg_file, "r", encoding="utf-8", errors="replace") as cfh:
                                        for cline in cfh:
                                            wm = _WORKTREE_CONFIG_RE.match(cline)
                                            if wm:
                                                wt_cfg = wm.group(1).strip()
                                                break
                                except OSError:
                                    pass
                            if wt_cfg:
                                wt_real = os.path.realpath(
                                    wt_cfg if os.path.isabs(wt_cfg) else os.path.join(cand_git_dir, wt_cfg)
                                )
                                if wt_real == real_cur:
                                    verified_gitdir = True
                            else:
                                super_root = gd_posix.split("/.git/modules/", 1)[0]
                                if super_root and real_cur.startswith(super_root.rstrip("/") + "/"):
                                    verified_gitdir = True
                if not verified_gitdir:
                    # Reject forged/unverified .git pointer files; fall through to isolated dir_* project
                    parent = os.path.dirname(cur)
                    if parent == cur:
                        break
                    cur = parent
                    continue
                git_dir = cand_git_dir
                commondir_file = os.path.join(git_dir, "commondir")
                if os.path.isfile(commondir_file):
                    try:
                        with open(commondir_file, "r", encoding="utf-8", errors="replace") as fh:
                            cd_raw = fh.read().strip()
                        git_common_dir = os.path.realpath(
                            cd_raw if os.path.isabs(cd_raw) else os.path.join(git_dir, cd_raw)
                        )
                    except OSError:
                        git_common_dir = git_dir
                    is_sub = "/.git/modules/" in git_common_dir.replace("\\", "/")
                else:
                    git_common_dir = git_dir
                    # Distinguish git submodules (under .git/modules/) from --separate-git-dir repos
                    is_sub = "/.git/modules/" in git_common_dir.replace("\\", "/")
                break
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    else:
        ws_root = os.path.realpath(os.path.expanduser(fallback_ws or start_dir))
        if is_excluded_path(ws_root):
            return None
        ck = f"dir:{ws_root}"
        return ProjectCtx(
            project_id=f"dir_{_sha16(ws_root)}",
            canonical_key=ck,
            slug=_slugify(os.path.basename(ws_root)),
            root_path=ws_root,
            git_dir=None,
            git_common_dir=None,
            is_git=False,
            is_submodule=False,
            branch="*",
            default_branch="*",
            head_sha=None,
            rel_prefix="",
        )

    root_path = cur
    branch, head_sha = _read_head_state(git_dir, git_common_dir)
    default_branch = _detect_default_branch(git_common_dir, git_dir)
    origin = _read_origin_url(git_common_dir)
    ck = f"origin:{origin}" if (origin and not is_sub) else f"local:{git_common_dir}"
    prefix = "sub_" if is_sub else "git_"
    pid = f"{prefix}{_sha16(git_common_dir)}"
    rel_prefix = ""
    if fallback_ws:
        fb_real = os.path.realpath(os.path.expanduser(fallback_ws))
        if fb_real.startswith(root_path + os.sep):
            rel_prefix = normalize_rel_path(os.path.relpath(fb_real, root_path))
    return ProjectCtx(
        project_id=pid,
        canonical_key=ck,
        slug=_slugify(os.path.basename(root_path)),
        root_path=root_path,
        git_dir=git_dir,
        git_common_dir=git_common_dir,
        is_git=True,
        is_submodule=is_sub,
        branch=branch,
        default_branch=default_branch,
        head_sha=head_sha,
        rel_prefix=rel_prefix,
    )


def register_or_resolve_project(reg_con: sqlite3.Connection, ctx: ProjectCtx, create: bool = True) -> ProjectCtx:
    """Resolve stable project_id in registry.db (handles dual clones, non-Git subdirs, git init upgrades & moved repos)."""
    now = int(time.time())
    row = None
    if ctx.is_git and ctx.git_common_dir:
        row = reg_con.execute(
            "SELECT * FROM projects WHERE git_common_dir = ?",
            (ctx.git_common_dir,),
        ).fetchone()
        if row is None and not ctx.is_submodule:
            # Handle directory that started non-Git and ran `git init` later
            dir_row = reg_con.execute(
                "SELECT * FROM projects WHERE root_path = ? AND git_common_dir IS NULL",
                (ctx.root_path,),
            ).fetchone()
            if dir_row is not None:
                row = dir_row
            else:
                cand = reg_con.execute(
                    "SELECT * FROM projects WHERE canonical_key = ?",
                    (ctx.canonical_key,),
                ).fetchone()
                if cand is not None and not os.path.exists(str(cand["root_path"])):
                    row = cand
    else:
        row = reg_con.execute(
            "SELECT * FROM projects WHERE canonical_key = ?",
            (ctx.canonical_key,),
        ).fetchone()
        if row is None:
            # Bind non-Git subdirectory to longest registered parent non-Git workspace without mutating parent root
            non_git_rows = reg_con.execute(
                "SELECT * FROM projects WHERE git_common_dir IS NULL AND is_submodule = 0"
            ).fetchall()
            best_row = None
            best_len = -1
            for r in non_git_rows:
                rr = str(r["root_path"]).rstrip(os.sep)
                if (ctx.root_path == rr or ctx.root_path.startswith(rr + os.sep)) and len(rr) > best_len:
                    best_len = len(rr)
                    best_row = r
            if best_row is not None:
                row = best_row
                rel = os.path.relpath(ctx.root_path, str(row["root_path"]))
                ctx.rel_prefix = "" if rel == "." else normalize_rel_path(rel)
                ctx.root_path = str(row["root_path"])
                ctx.canonical_key = str(row["canonical_key"])

    target_pid = str(row["project_id"]) if row is not None else ctx.project_id
    if row is not None:
        if str(row["canonical_key"]).startswith(ctx.canonical_key + "#"):
            ctx.canonical_key = str(row["canonical_key"])
        ctx.project_id = target_pid
        ctx.slug = str(row["slug"])

    # Unified canonical_key collision disambiguation (covers dual clones & git init upgrades)
    if create:
        clash = reg_con.execute(
            "SELECT project_id FROM projects WHERE canonical_key = ? AND project_id != ?",
            (ctx.canonical_key, target_pid),
        ).fetchone()
        if clash is not None:
            ctx.canonical_key = f"{ctx.canonical_key}#{_sha16(ctx.git_common_dir or ctx.root_path)[:8]}"

    if row is not None:
        if create:
            is_linked_wt = bool(
                ctx.is_git and ctx.git_dir and ctx.git_common_dir and ctx.git_dir != ctx.git_common_dir
            )
            existing_root = str(row["root_path"] or "") if "root_path" in set(row.keys()) else ""
            persist_root = (
                existing_root
                if (is_linked_wt and existing_root and os.path.exists(existing_root))
                else ctx.root_path
            )
            reg_con.execute("BEGIN IMMEDIATE;")
            try:
                reg_con.execute(
                    """
                    UPDATE projects
                    SET canonical_key = ?, root_path = ?, git_common_dir = ?, is_submodule = ?, default_branch = ?, last_seen_at = ?
                    WHERE project_id = ?
                    """,
                    (
                        ctx.canonical_key,
                        persist_root,
                        ctx.git_common_dir,
                        1 if ctx.is_submodule else 0,
                        ctx.default_branch,
                        now,
                        ctx.project_id,
                    ),
                )
                reg_con.execute("COMMIT;")
            except BaseException:
                try:
                    reg_con.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                raise
        return ctx

    if not create:
        return ctx

    is_linked_wt_ins = bool(
        ctx.is_git and ctx.git_dir and ctx.git_common_dir and ctx.git_dir != ctx.git_common_dir
    )
    reg_con.execute("BEGIN IMMEDIATE;")
    try:
        cur_existing = reg_con.execute(
            "SELECT root_path FROM projects WHERE project_id = ?",
            (ctx.project_id,),
        ).fetchone()
        existing_rp_ins = str(cur_existing["root_path"] or "") if cur_existing is not None else ""
        persist_rp_ins = (
            existing_rp_ins
            if (is_linked_wt_ins and existing_rp_ins and os.path.exists(existing_rp_ins))
            else ctx.root_path
        )
        reg_con.execute(
            """
            INSERT INTO projects(
                project_id, canonical_key, slug, root_path, git_common_dir,
                is_submodule, default_branch, last_sweep_sha, has_pending_wal, created_at, last_seen_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, 0, ?, ?)
            ON CONFLICT(project_id) DO UPDATE SET
                canonical_key = excluded.canonical_key,
                root_path = excluded.root_path,
                git_common_dir = excluded.git_common_dir,
                is_submodule = excluded.is_submodule,
                default_branch = excluded.default_branch,
                last_seen_at = excluded.last_seen_at
            """,
            (
                ctx.project_id,
                ctx.canonical_key,
                ctx.slug,
                persist_rp_ins,
                ctx.git_common_dir,
                1 if ctx.is_submodule else 0,
                ctx.default_branch,
                now,
                now,
            ),
        )
        reg_con.execute("COMMIT;")
    except BaseException:
        try:
            reg_con.execute("ROLLBACK;")
        except sqlite3.Error:
            pass
        raise
    return ctx


def _default_ref(root_path: str, default_branch: str) -> str | None:
    for ref in (f"refs/heads/{default_branch}", f"refs/remotes/origin/{default_branch}"):
        p = run_git_ro(root_path, ["rev-parse", "--verify", "-q", ref])
        if p.returncode == 0 and p.stdout.strip():
            return ref
    return None


def _rem_git_timeout(deadline: float | None, cap: float) -> float | None:
    if deadline is None:
        return cap
    rem = deadline - time.monotonic()
    if rem <= 0.0:
        return None
    return min(cap, max(0.05, rem))


def compute_verified_binding(
    root_path: str,
    default_branch: str,
    paths: list[str],
    is_git: bool = True,
    *,
    need_verified: bool = True,
) -> tuple[str | None, str | None]:
    """Return (base_sha, verified_sha), setting verified_sha=None if dirty, equal to base_sha, or need_verified=False."""
    if not is_git or not os.path.isdir(root_path):
        return None, None
    head_p = run_git_ro(root_path, ["rev-parse", "--verify", "-q", "HEAD"])
    if head_p.returncode != 0 or not head_p.stdout.strip():
        return None, None
    head_sha = head_p.stdout.strip()

    def_ref = _default_ref(root_path, default_branch)
    base_sha: str | None = None
    if def_ref:
        mb = run_git_ro(root_path, ["merge-base", "HEAD", def_ref])
        if mb.returncode == 0 and mb.stdout.strip():
            base_sha = mb.stdout.strip()

    if not need_verified:
        return base_sha, None

    clean_paths = [normalize_rel_path(p, root_path) for p in paths if p and not p.startswith("-")]
    clean_paths = [p for p in clean_paths if p]
    st_args = ["status", "--porcelain=v1", "-uno"]
    if clean_paths:
        st_args.extend(["--", *clean_paths])
    st = run_git_ro(root_path, st_args)
    if st.returncode == 0 and st.stdout.strip():
        return base_sha, None

    verified_sha = head_sha
    if clean_paths:
        rl = run_git_ro(root_path, ["rev-list", "-n", "1", "HEAD", "--", *clean_paths])
        if rl.returncode == 0 and rl.stdout.strip():
            verified_sha = rl.stdout.strip()

    sym_p = run_git_ro(root_path, ["symbolic-ref", "--short", "-q", "HEAD"])
    on_default_branch = sym_p.returncode == 0 and sym_p.stdout.strip() == default_branch

    if (not on_default_branch) and base_sha and verified_sha == base_sha:
        return base_sha, None
    return base_sha, verified_sha


def _patch_id_of_diff(
    root_path: str,
    diff_args: list[str],
    *,
    deadline: float | None = None,
) -> str | None:
    if any(a.startswith("-") and a not in ("--quiet", "--name-only", "--no-ext-diff", "--no-textconv", "--") for a in diff_args):
        return None
    t_diff = _rem_git_timeout(deadline, 2.0)
    if t_diff is None:
        return None
    d = run_git_ro(root_path, diff_args, timeout=t_diff)
    if d.returncode != 0 or not d.stdout.strip():
        return None
    t_pid = _rem_git_timeout(deadline, 1.5)
    if t_pid is None:
        return None
    try:
        pid = subprocess.run(
            [_git_bin(), "patch-id", "--stable"],
            input=d.stdout,
            text=True,
            capture_output=True,
            timeout=t_pid,
            check=False,
        )
        if pid.returncode == 0 and pid.stdout.strip():
            return pid.stdout.strip().split()[0]
    except (OSError, subprocess.SubprocessError):
        return None
    return None


def is_branch_memory_merged(
    root_path: str,
    scope_branch: str,
    default_branch: str,
    base_sha: str | None,
    verified_sha: str | None,
    paths: list[str],
    *,
    deadline: float | None = None,
) -> bool:
    """3-level branch->default merge verification (Ancestor / Rebase-Cherry / Path-Scoped Squash Patch-ID)."""
    if scope_branch in ("*", default_branch) or not base_sha or not verified_sha or verified_sha == base_sha:
        return False
    if not (is_valid_git_sha(base_sha) and is_valid_git_sha(verified_sha)):
        return False
    base_sha = base_sha.strip()
    verified_sha = verified_sha.strip()
    if deadline is not None and time.monotonic() >= deadline:
        return False
    def_ref = _default_ref(root_path, default_branch)
    if not def_ref:
        return False

    t1 = _rem_git_timeout(deadline, 1.5)
    if t1 is None:
        return False
    l1 = run_git_ro(root_path, ["merge-base", "--is-ancestor", verified_sha, def_ref], timeout=t1)
    if l1.returncode == 0:
        return True

    t2 = _rem_git_timeout(deadline, 1.5)
    if t2 is None:
        return False
    has_parent = run_git_ro(root_path, ["rev-parse", "--verify", "-q", f"{verified_sha}^"], timeout=t2)
    if has_parent.returncode == 0:
        t3 = _rem_git_timeout(deadline, 1.5)
        if t3 is None:
            return False
        l2 = run_git_ro(root_path, ["cherry", def_ref, verified_sha, f"{verified_sha}^"], timeout=t3)
        if l2.returncode == 0 and any(line.startswith("- ") for line in l2.stdout.splitlines()):
            return True

    clean_paths = [normalize_rel_path(p, root_path) for p in paths if p and not p.startswith("-")]
    clean_paths = [p for p in clean_paths if p]
    if not clean_paths:
        return False
    t4 = _rem_git_timeout(deadline, 1.5)
    if t4 is None:
        return False
    branch_changed = run_git_ro(root_path, ["diff", "--quiet", base_sha, verified_sha, "--", *clean_paths], timeout=t4)
    if branch_changed.returncode != 1:
        return False

    t5 = _rem_git_timeout(deadline, 1.5)
    if t5 is None:
        return False
    same_tree = run_git_ro(root_path, ["diff", "--quiet", verified_sha, def_ref, "--", *clean_paths], timeout=t5)
    if same_tree.returncode == 0:
        return True

    branch_pid = _patch_id_of_diff(root_path, ["diff", base_sha, verified_sha, "--", *clean_paths], deadline=deadline)
    if not branch_pid:
        return False
    t6 = _rem_git_timeout(deadline, 1.5)
    if t6 is None:
        return False
    commits_p = run_git_ro(
        root_path,
        ["rev-list", "--no-merges", "-n", "30", f"{base_sha}..{def_ref}", "--", *clean_paths],
        timeout=t6,
    )
    if commits_p.returncode != 0:
        return False
    for sha in commits_p.stdout.splitlines():
        if deadline is not None and time.monotonic() >= deadline:
            return False
        sha = sha.strip()
        if not sha:
            continue
        c_pid = _patch_id_of_diff(root_path, ["diff-tree", "-p", sha, "--", *clean_paths], deadline=deadline)
        if c_pid and c_pid == branch_pid:
            return True
    return False


_FILE_EXTS = frozenset(
    {
        "js", "ts", "tsx", "jsx", "mjs", "cjs", "vue", "py", "java", "kt",
        "go", "rs", "c", "h", "cpp", "cs", "rb", "php", "json", "md", "sh",
        "zsh", "bash", "yml", "yaml", "xml", "html", "css", "scss", "sql",
        "properties", "toml", "ini", "bat", "ps1", "txt", "cfg", "conf",
    }
)
_IDENT_MIN3_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{2,}$")
_IDENT_MIN2_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{1,}$")


_PRUNE_WALK_DIRS = frozenset({".git", "node_modules", "target", "dist", "build", "__pycache__", ".venv"})
_MAX_PY_WALK_FILES = 300
_MAX_PY_FILE_BYTES = 1_048_576
_MAX_FILE_CACHE_ENTRIES = 256


def _read_cached_file(fp: str, file_cache: dict[str, str | None]) -> str | None:
    if fp in file_cache:
        return file_cache[fp]
    if len(file_cache) >= _MAX_FILE_CACHE_ENTRIES:
        return None
    try:
        if os.path.getsize(fp) > _MAX_PY_FILE_BYTES:
            file_cache[fp] = None
            return None
        with open(fp, "r", encoding="utf-8", errors="replace") as fh:
            content = fh.read()
        file_cache[fp] = content
        return content
    except OSError:
        file_cache[fp] = None
        return None


def _collect_walk_files(targets: list[str], max_files: int = _MAX_PY_WALK_FILES) -> tuple[list[str], bool]:
    files_out: list[str] = []
    seen: set[str] = set()
    truncated = False
    for target in targets:
        if len(files_out) >= max_files:
            truncated = True
            break
        if os.path.isfile(target):
            if target not in seen:
                seen.add(target)
                files_out.append(target)
            continue
        if not os.path.isdir(target):
            continue
        for root, dirs, filenames in os.walk(target):
            dirs[:] = [d for d in dirs if d not in _PRUNE_WALK_DIRS]
            for fname in filenames:
                fp = os.path.join(root, fname)
                if fp not in seen:
                    seen.add(fp)
                    files_out.append(fp)
                    if len(files_out) >= max_files:
                        return files_out, True
    return files_out, truncated


def _rg_or_py_match(
    targets: list[str],
    needle: str,
    word_boundary: bool = False,
    timeout: float = 0.8,
    file_cache: dict[str, str | None] | None = None,
) -> bool | None:
    """Return True if found, False if confirmed absent, None if timed out/errored/truncated (inconclusive)."""
    if not needle:
        return True
    if not targets:
        return True
    # Fast path: in-memory cached file search when all targets are regular files (eliminates per-symbol rg forks)
    if file_cache is not None and all(os.path.isfile(t) for t in targets):
        pat = re.compile(r"\b" + re.escape(needle) + r"\b") if word_boundary else None
        all_cached = True
        for fp in targets:
            content = _read_cached_file(fp, file_cache)
            if content is None:
                all_cached = False
                continue
            if (pat.search(content) is not None) if pat is not None else (needle in content):
                return True
        if all_cached:
            return False

    rg = _rg_bin()
    if rg:
        cmd = [rg, "-F", "-q"]
        if word_boundary:
            cmd.append("-w")
        cmd.extend(["--hidden", "--glob", "!.git", "--max-filesize", "1M", "--", needle, *targets])
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=max(0.05, timeout), check=False)
            if proc.returncode == 0:
                return True
            if proc.returncode == 1:
                return False
            # Any error (e.g. rc >= 2) is inconclusive
            return None
        except (OSError, subprocess.SubprocessError):
            return None
    file_targets, truncated = _collect_walk_files(targets, max_files=_MAX_PY_WALK_FILES)
    if not file_targets:
        return False
    pat = re.compile(r"\b" + re.escape(needle) + r"\b") if word_boundary else None
    for fp in file_targets:
        try:
            if os.path.getsize(fp) > _MAX_PY_FILE_BYTES:
                continue
            with open(fp, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read()
                if (pat.search(content) is not None) if pat is not None else (needle in content):
                    return True
        except OSError:
            return None
    if truncated:
        return None
    return False


def _split_rightmost_qualifier(sym: str) -> tuple[str, str, str] | None:
    best_pos = -1
    best_delim = ""
    for delim in ("::", "#", "."):
        pos = sym.rfind(delim)
        if pos > best_pos:
            best_pos = pos
            best_delim = delim
    if best_pos <= 0:
        return None
    owner_full = sym[:best_pos]
    member = sym[best_pos + len(best_delim) :]
    if not member:
        return None
    return owner_full, best_delim, member


def symbol_exists(
    targets: list[str],
    symbol: str,
    timeout: float = 0.8,
    file_cache: dict[str, str | None] | None = None,
) -> bool | None:
    """Return True if symbol found, False if absent, None if search timed out/errored."""
    if not symbol:
        return True
    sym = symbol.strip()
    if not sym:
        return True
    sym_clean = sym[:-2].strip() if sym.endswith("()") else sym

    m1 = _rg_or_py_match(targets, sym, word_boundary=False, timeout=timeout, file_cache=file_cache)
    if m1 is True:
        return True
    if m1 is None:
        return None
    if sym_clean != sym and sym_clean:
        m2 = _rg_or_py_match(targets, sym_clean, word_boundary=False, timeout=timeout, file_cache=file_cache)
        if m2 is True:
            return True
        if m2 is None:
            return None

    split = _split_rightmost_qualifier(sym_clean)
    if split is None:
        return False
    owner_full, delim, member = split
    if delim == "." and member.lower() in _FILE_EXTS:
        return False
    if not _IDENT_MIN2_RE.match(member):
        return False
    m3 = _rg_or_py_match(targets, member, word_boundary=True, timeout=timeout, file_cache=file_cache)
    if m3 is not True:
        return m3

    owner_parts = [p for p in re.split(r"[.#:/]+", owner_full) if p]
    owner = owner_parts[-1] if owner_parts else ""
    if owner and _IDENT_MIN2_RE.match(owner):
        owner_pat = re.compile(r"\b" + re.escape(owner) + r"\b")
        if any(owner_pat.search(os.path.basename(t)) for t in targets):
            return True
        return _rg_or_py_match(targets, owner, word_boundary=True, timeout=timeout, file_cache=file_cache)
    return True


_symbol_exists = symbol_exists


_PRUNE_SOURCE_DIRS = frozenset({"node_modules", "__pycache__", "target", "dist", "build", ".venv", "venv"})


def root_has_source_files(real_root: str) -> bool:
    visited_dirs = 0
    try:
        for _root, dirs, files in os.walk(real_root):
            visited_dirs += 1
            for fname in files:
                if not fname.startswith("."):
                    return True
            dirs[:] = [d for d in dirs if not d.startswith(".") and d not in _PRUNE_SOURCE_DIRS]
            if visited_dirs >= 50:
                break
    except OSError:
        return False
    return False


_root_has_source_files = root_has_source_files


def read_code_slices(root_path: str, paths: list[str], symbols: list[str], max_chars: int = 2400) -> str:
    """Extract small read-only, secret-blocked, scrubbed code snippets around cited symbols/files for Tier-2 arbitration."""
    from .scrub import is_secret_path, redact_with_gitleaks, scrub_text

    if not root_path or not os.path.isdir(root_path):
        return ""
    real_root = os.path.realpath(root_path)
    out: list[str] = []
    total = 0
    for rel in paths[:4]:
        norm = normalize_rel_path(rel, root_path)
        if not norm or norm == ".":
            continue
        if is_secret_path(norm, root_path=real_root):
            continue
        full = os.path.realpath(os.path.join(real_root, norm))
        if not full.startswith(real_root.rstrip(os.sep) + os.sep) or not os.path.isfile(full):
            continue
        if is_secret_path(full, root_path=real_root):
            continue
        try:
            with open(full, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.readlines()
        except OSError:
            continue
        hit_idx = 0
        for idx, line in enumerate(lines):
            if any(sym in line for sym in symbols):
                hit_idx = max(0, idx - 10)
                break
        snippet = "".join(lines[hit_idx : hit_idx + 25])
        safe_snip = scrub_text(snippet, max_len=1200)
        safe_snip, _flagged = redact_with_gitleaks(safe_snip, max_len=1200)
        chunk = f"--- {norm} (L{hit_idx + 1}-L{min(len(lines), hit_idx + 25)}) ---\n{safe_snip}"
        if total + len(chunk) > max_chars:
            break
        out.append(chunk)
        total += len(chunk)
    return "\n".join(out)
