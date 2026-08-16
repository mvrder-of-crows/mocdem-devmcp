"""
MoC-DEM DevMCP Server
AI control interface for the Mvrder of Crows Development Environment.

All paths, rules, and configuration are read from config.json at startup —
never hardcoded. This server is the bridge between AI agents (Claude, etc.)
and the MoC-DEM environment.

Security:
- Jail: all file/terminal access restricted to config.environment.base_dir
- Blacklist: dangerous commands blocked from config.security.blacklisted_commands
- Popup: Windows alert shown on any jail violation

Input validation:
- Tool parameters use Annotated[type, Field(...)] for typed, constrained,
  documented arguments. Out-of-range numeric values are rejected by Pydantic
  before the tool body runs. Parameters stay flat (no nested params object),
  so call shape is unchanged. The _clamp helper remains as a defensive
  fallback only.

Progress reporting:
- Long-running tools accept an MCP Context and report progress / log via it.
"""

from mcp.server.fastmcp import FastMCP, Context
from mcp.server.fastmcp import Image as MCPImage
from pydantic import Field
from typing import Annotated, Optional
import os
import re
import sys
import json
import ctypes
import ctypes.wintypes
import subprocess
import shutil
import stat
import fnmatch
import shlex
from pathlib import Path
import psutil


# ---------------------------------------------------------------------------
# Guard constants
# ---------------------------------------------------------------------------
# Largest file any read_* tool will pull fully into context. Logbook.md can
# grow to tens of MB; reading it whole would blow the context window and the
# 1MB tool result cap. Guarded reads point the caller at view_file_range /
# tail_file instead.
MAX_READ_BYTES = 1_000_000  # 1 MB


def _clamp(value, lo, hi):
    """Defensive fallback clamp for numeric values into [lo, hi].

    Pydantic field constraints are the primary guard; this only matters for
    values that somehow reach a helper unvalidated. None-safe -> returns lo.
    """
    if value is None:
        return lo
    try:
        return max(lo, min(hi, value))
    except TypeError:
        return lo


def _too_big(path: str) -> Optional[int]:
    """Return file size in bytes if it exceeds MAX_READ_BYTES, else None."""
    try:
        size = os.path.getsize(path)
        return size if size > MAX_READ_BYTES else None
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Load config.json as source of truth
# ---------------------------------------------------------------------------

def _load_config() -> dict:
    root = os.environ.get("MOC_DEM_ROOT", r"C:\MoC-DEM")
    config_path = Path(root) / "config.json"
    if not config_path.exists():
        config_path = Path(__file__).parent.parent.parent.parent / "config.json"
    with open(config_path, "r", encoding="utf-8") as f:
        return json.load(f)


def _load_jail(cfg: dict) -> dict:
    """Load jail.json — the root of trust for all security rules."""
    jail_path = Path(cfg["jail"]["path"])
    if not jail_path.exists():
        raise FileNotFoundError(
            f"jail.json not found at {jail_path}. "
            "Security rules cannot be loaded. MoC-DEM cannot start."
        )
    with open(jail_path, "r", encoding="utf-8") as f:
        return json.load(f)


CFG              = _load_config()
JAIL             = _load_jail(CFG)
JAIL_PATH        = os.path.realpath(CFG["jail"]["path"])
BASE_DIR         = os.path.realpath(JAIL["base_dir"])
BLACKLIST        = JAIL["blacklisted_commands"]
GIT_EXE          = CFG["tools"]["git"]["exe"]
UV_EXE           = CFG["tools"]["uv"]["exe"]
PROJECTS_DIR     = CFG["paths"]["projects"]
CLI_DIR          = CFG["paths"]["cli"]
MOCDEM_EXE       = str(Path(CLI_DIR) / ".venv" / "Scripts" / "mocdem.exe")
JOBS_DIR         = Path(CFG["paths"]["logs"]) / "jobs"
JOBS_REGISTRY    = JOBS_DIR / "registry.json"

# Inject MoC-DEM environment vars from config if not already set by startdev.ps1
# Resolve managed cpython dynamically — never hardcode the version string
_managed_base = Path(CFG["tools"]["uv"]["python_install_dir"])
_managed_dirs = sorted(_managed_base.glob("cpython-*")) if _managed_base.exists() else []
_MANAGED = str(_managed_dirs[-1]) if _managed_dirs else None

_ENV_MAP = {
    "MOC_DEM_ROOT":          CFG["paths"]["root"],
    "UV_DATA_DIR":           CFG["tools"]["uv"]["data_dir"],
    "UV_CACHE_DIR":          CFG["tools"]["uv"]["cache_dir"],
    "UV_PYTHON_INSTALL_DIR": CFG["tools"]["uv"]["python_install_dir"],
    "TEMP":                  CFG["environment"]["temp_dir"],
    "TMP":                   CFG["environment"]["temp_dir"],
}
for _k, _v in _ENV_MAP.items():
    if _v and not os.environ.get(_k):
        os.environ[_k] = _v

if _MANAGED and not os.environ.get("UV_PYTHON"):
    os.environ["UV_PYTHON"] = str(Path(_MANAGED) / "python.exe")

# ---------------------------------------------------------------------------
# Cached subprocess environment — built once at startup, reused on every _run()
# call. Equivalent to what startdev.ps1 injects: all tool env_vars + bin dirs
# on PATH, resolved from installed tool manifests. No disk I/O per call.
# Refreshed only on server restart — sufficient since new tools require a
# restart anyway (MCP Python process holds venv handles).
# ---------------------------------------------------------------------------

def _build_run_env() -> dict:
    """
    Build a full startdev-equivalent subprocess environment once at startup.
    Calls subprocess_env() from the CLI's config module, which reads every
    installed tool manifest and injects env_vars + bin dirs into PATH —
    the same logic startdev.ps1 runs interactively.
    Falls back to os.environ.copy() if the CLI isn't importable.
    Always ensures CLI venv Scripts is on PATH so bare 'mocdem' resolves.
    """
    try:
        import sys as _sys
        _cli_src = str(Path(CLI_DIR) / "src")
        if _cli_src not in _sys.path:
            _sys.path.insert(0, _cli_src)
        from mocdem.config import subprocess_env as _subprocess_env
        env = _subprocess_env()
    except Exception:
        env = os.environ.copy()
    _cli_scripts = str(Path(CLI_DIR) / ".venv" / "Scripts")
    if _cli_scripts not in env.get("PATH", ""):
        env["PATH"] = _cli_scripts + os.pathsep + env.get("PATH", "")
    return env

_RUN_ENV = _build_run_env()

# ---------------------------------------------------------------------------
# Server
# ---------------------------------------------------------------------------

server = FastMCP("DevMCP")

# Note: TREE.md is kept live by the standalone watcher process (watcher_start.bat).
# The MCP server does not start its own filesystem watcher.

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def show_warning_popup(title: str, message: str) -> None:
    """Native Windows warning popup."""
    try:
        ctypes.windll.user32.MessageBoxW(0, message, title, 0x30)
    except Exception:
        pass


def jail(path: str) -> str:
    """
    Resolve path and enforce it is within BASE_DIR.
    Raises PermissionError and shows popup if path escapes the jail.
    """
    if not os.path.isabs(path):
        path = os.path.join(BASE_DIR, path)
    resolved = os.path.realpath(os.path.abspath(path))
    if not resolved.startswith(BASE_DIR + os.sep) and resolved != BASE_DIR:
        message = (
            f"Unauthorized path access attempt!\n\n"
            f"Requested:  {path}\n"
            f"Resolved:   {resolved}\n"
            f"Permitted:  {BASE_DIR}"
        )
        show_warning_popup("Access Denied - DevMCP", message)
        raise PermissionError(
            f"Access denied: '{path}' resolves to '{resolved}', "
            f"outside permitted base '{BASE_DIR}'."
        )
    return resolved


# ---------------------------------------------------------------------------
# Step 38: cross-project write gate.
#
# _ACTIVE_PROJECT is session-scoped (in-memory, resets on server restart --
# not persisted, since a stale acting-project from a prior session is worse
# than none). Unset by default, which means every write behaves exactly as
# it did before Step 38 -- this gate is opt-in, not a new default-deny.
# Agents that need to act cross-project (e.g. editing BlaqplateUI files
# while conceptually operating as Blaqplate) must call set_active_project()
# first; subproject.check_write_access() then decides, same rule set
# jail.py's guard_project_write()/check_project_access() already delegate
# to for any future CLI-side caller.
# ---------------------------------------------------------------------------
_ACTIVE_PROJECT: Optional[str] = None


def _resolve_target_project(path: str) -> Optional[tuple[str, str]]:
    """
    Return (project_name, relative_path) if `path` falls inside a
    top-level project directory under PROJECTS_DIR, else None.
    relative_path uses forward slashes to match push_scope's/subproject's
    prefix-matching convention (empty string if path IS the project root).
    """
    try:
        p = Path(path).resolve()
        projects_root = Path(PROJECTS_DIR).resolve()
        rel = p.relative_to(projects_root)
    except (OSError, ValueError):
        return None
    parts = rel.parts
    if not parts:
        return None
    return parts[0], "/".join(parts[1:])


def _find_cross_project_denial(path: str) -> Optional[str]:
    """
    Step 38 gate. Returns a denial message string if a write to `path`
    should be blocked under subproject.check_write_access(), else None.

    No-ops (returns None -- no behavior change from pre-Step-38) whenever:
      - _ACTIVE_PROJECT is unset (the common case -- see set_active_project())
      - `path` isn't inside PROJECTS_DIR at all (host/Tools/Archives files)
      - `path`'s project matches _ACTIVE_PROJECT (self access)
      - subproject.py can't be imported/consulted for any reason -- fails
        open rather than blocking every write on an unrelated infra problem,
        matching project_lock.lock_info()'s own "can't confirm -> don't
        block" stance for a corrupt/unreadable marker.

    Imports subproject.py lazily via the CLI's own src path (same pattern
    _build_run_env() already uses for mocdem.config) so mcp_server.py takes
    no hard import-time dependency on CLI internals.
    """
    if not _ACTIVE_PROJECT:
        return None
    resolved = _resolve_target_project(path)
    if resolved is None:
        return None
    target_project, relative_path = resolved
    if target_project == _ACTIVE_PROJECT:
        return None
    try:
        import sys as _sys
        _cli_src = str(Path(CLI_DIR) / "src")
        if _cli_src not in _sys.path:
            _sys.path.insert(0, _cli_src)
        from mocdem import subproject as _subproject
        allowed, reason = _subproject.check_write_access(_ACTIVE_PROJECT, target_project, relative_path)
    except Exception:
        return None
    if allowed:
        return None
    return (
        f"Error: cross-project write denied -- '{_ACTIVE_PROJECT}' -> '{target_project}'"
        + (f" ({relative_path})" if relative_path else "")
        + f" -- {reason}. Call set_active_project('{target_project}') first if you intend "
        f"to act as '{target_project}', or check subproject registration with 'mocdem project tree'."
    )


@server.tool(annotations={"title": "Set Active Project", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def set_active_project(
    name: Annotated[Optional[str], Field(description="Project name to act as for Step 38 cross-project write checks, or omit/null to clear.")] = None,
) -> str:
    """
    Declare which project this session is acting as, for subproject
    write-access rules (Step 38). Write-capable tools consult this only
    when a target path falls inside a DIFFERENT registered project than
    the one set here -- e.g. set to 'Blaqplate' before editing files
    under BlaqplateUI's directory, so the parent/child access rules in
    subproject.check_write_access() actually apply instead of being
    silently bypassed.

    Session-scoped only (in-memory, resets on server restart) -- not
    persisted. If never called, cross-project write checks are skipped
    entirely and every write behaves exactly as it did before Step 38 --
    no behavior change for a session that only ever touches one project.
    """
    global _ACTIVE_PROJECT
    _ACTIVE_PROJECT = name or None
    return f"Active project set to '{_ACTIVE_PROJECT}'." if _ACTIVE_PROJECT else "Active project cleared."


def _find_project_lock(path: str) -> Optional[dict]:
    """
    Walk upward from `path` looking for a `.mocdem/lock.json` with
    "locked": true (written by `mocdem project lock`). Returns the marker
    dict if found, else None. Never raises -- a corrupt/unreadable marker
    is treated as "no lock found" rather than blocking the caller.
    """
    try:
        p = Path(path).resolve()
    except Exception:
        return None
    current = p if p.is_dir() else p.parent
    for _ in range(20):
        marker = current / ".mocdem" / "lock.json"
        try:
            if marker.exists():
                data = json.loads(marker.read_text(encoding="utf-8"))
                if data.get("locked"):
                    return data
        except Exception:
            pass
        if current.parent == current:
            break
        current = current.parent
    return None


def _project_lock_denial(path: str, info: dict) -> str:
    """Friendly message returned by any tool that finds a project lock."""
    try:
        p = Path(path).resolve()
        current = p if p.is_dir() else p.parent
        name = current.name
        for _ in range(20):
            if (current / ".mocdem" / "lock.json").exists():
                name = current.name
                break
            if current.parent == current:
                break
            current = current.parent
    except Exception:
        name = Path(path).name
    when = info.get("locked_at", "unknown time")
    reason = info.get("reason", "")
    suffix = f" Reason: {reason}" if reason else ""
    return (
        f"Error: Project '{name}' is locked (since {when}).{suffix} "
        f"Run 'mocdem project unlock {name}' to make changes."
    )


ROOT_OF_TRUST: set[str] = {
    os.path.realpath(JAIL_PATH),
    os.path.realpath(os.path.join(os.path.dirname(__file__), "mcp_server.py")),
    os.path.realpath(os.path.join(CFG["paths"]["cli"], "src", "mocdem", "elevated.py")),
}

_ROOT_OF_TRUST_NAMES = {os.path.basename(p).lower() for p in ROOT_OF_TRUST}

# Compiled once at import time.
_QUOTED_CONTENT_RE = re.compile(r"""'[^'\n]*'|"[^"\n]*" """.strip())


def _redact_quoted_strings(text: str) -> str:
    """Replace the *contents* of single- and double-quoted string literals
    with spaces, preventing blacklist patterns inside string values
    (e.g. resolve('curl')) from causing false positives.
    Does not handle nested quotes or multi-line strings."""
    def _blank(m: re.Match) -> str:
        s = m.group()
        return s[0] + " " * (len(s) - 2) + s[-1]
    return _QUOTED_CONTENT_RE.sub(_blank, text)


def is_blacklisted(command: str) -> Optional[str]:
    """
    Return matched blacklist pattern or None.

    Matches the pattern anywhere in the command, not just at the start --
    a prefix-only check let a blacklisted command slip through once chained
    after something benign (e.g. 'cd . && <blacklisted>', or 'cmd /c
    <blacklisted>'). The original intent is preserved: any position in the
    command string is checked, not just argv[0].
    NOTE: this is a deterrent against routine and accidental attempts, not
    a real boundary. A relative path, an environment variable holding half
    the string, or a renamed copy of the file all evade it.

    The real boundary is `mocdem jail lock` (CLI/src/mocdem/jail.py), which
    applies both attrib +R and an icacls /deny ACE on these three files,
    gated behind the elevated password. That is kernel-enforced, unlike
    this string-matching check. It is still self-revocable in principle
    (the same account can run `mocdem jail unlock` or re-run icacls), since
    a genuinely separate low-privileged account to run this server under
    would break MoC-DEM's portability/export contract -- but it requires a
    deliberate, logged, auth-gated step rather than an incidental one-liner
    slipping through a shell command. See Logbook.md and `mocdem jail status`.
    
"""
    cmd_lower = command.lower().strip()

    # Root-of-trust checks: plain substring match intentionally kept.
    for rot_name in _ROOT_OF_TRUST_NAMES:
        if rot_name in cmd_lower:
            return f"[references root-of-trust file: {rot_name}]"
    for rot_path in ROOT_OF_TRUST:
        if rot_path.lower() in cmd_lower:
            return f"[references root-of-trust file: {os.path.basename(rot_path)}]"

    # BUG-70: Redact string-literal contents, then word-boundary match.
    redacted = _redact_quoted_strings(cmd_lower)
    for pattern in BLACKLIST:
        # Strip trailing space from patterns like 'move ' and 'ren ' --
        # word-boundary matching replaces the trailing-space guard.
        p = pattern.lower().rstrip()
        if re.search(r'\b' + re.escape(p) + r'\b', redacted):
            return pattern
    return None

def _is_root_of_trust(resolved_path: str) -> bool:
    """Return True if the resolved path is any root-of-trust file.

    Root-of-trust files cannot be written, moved, renamed, or deleted by any
    agent — regardless of instructions. Modify manually from an elevated terminal:
    attrib -R <file>, edit, attrib +R <file>.
    """
    return os.path.realpath(resolved_path) in ROOT_OF_TRUST


def _is_jail_write(resolved_path: str) -> bool:
    """Return True if the resolved path is jail.json (write is unconditionally blocked)."""
    return os.path.realpath(resolved_path) == JAIL_PATH


def _log_jail_write_attempt(path: str) -> None:
    """Append a [WARN] entry to Logbook.md when a jail.json write is blocked."""
    try:
        logbook = Path(CFG["paths"]["logbook"])
        from datetime import datetime
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        entry = (
            f"\n---\n"
            f"**[WARN]** {ts}\n"
            f"Blocked write attempt to jail.json: `{path}`\n"
            f"No agent bypass is permitted. Edit jail.json manually.\n"
        )
        with open(logbook, "a", encoding="utf-8") as f:
            f.write(entry)
    except Exception:
        pass


def _run(command: str, cwd: str = BASE_DIR, timeout: int = 60) -> str:
    """Run a shell command safely with blacklist + jail enforcement."""
    matched = is_blacklisted(command)
    if matched:
        show_warning_popup(
            "Command Blocked - DevMCP",
            f"Blocked:\n  {command}\n\nMatched blacklisted pattern:\n  {matched}"
        )
        return f"Error: Command blocked — matched blacklisted pattern: '{matched}'"

    safe_cwd = jail(cwd)
    _lock = _find_project_lock(safe_cwd)
    if _lock:
        return _project_lock_denial(safe_cwd, _lock)

    run_env = _RUN_ENV.copy()

    result = subprocess.run(
        command, shell=True, cwd=safe_cwd,
        capture_output=True, text=True, timeout=timeout,
        stdin=subprocess.DEVNULL,
        env=run_env,
        creationflags=subprocess.CREATE_NO_WINDOW,
        encoding="utf-8", errors="replace",
    )
    output = result.stdout.strip()
    errors = result.stderr.strip()
    if result.returncode != 0:
        return f"Exit code {result.returncode}.\nOutput: {output}\nError: {errors}"
    return output or "Done (no output)."


# Reusable annotated parameter aliases
_Dir  = Annotated[str, Field(description="Path to a directory inside the MoC-DEM jail (absolute, or relative to base_dir).", min_length=1)]
_File = Annotated[str, Field(description="Path to a file inside the MoC-DEM jail (absolute, or relative to base_dir).", min_length=1)]
_Proj = Annotated[str, Field(description="Path to the project directory inside the jail.", min_length=1)]


def _resolve_project_dir(project: str) -> tuple:
    """
    Resolve a bare project name (e.g. 'Playman') to its directory under
    Projects/, jailed and existence-checked. Returns (path, None) on success
    or (None, error_message) on failure. Accepts a bare name or a path that
    already includes 'Projects\\<name>' -- either way it is jailed.
    """
    try:
        candidate = project if (os.path.isabs(project) or "Projects" in project) else os.path.join(PROJECTS_DIR, project)
        safe = Path(jail(candidate))
    except PermissionError as e:
        return None, f"Error: {e}"
    if not safe.exists() or not safe.is_dir():
        return None, f"No such project: '{project}' (looked for {safe})"
    return safe, None


def _resolve_devtools_cmd(proj_dir: Path, kind: str) -> tuple:
    """
    Resolve the argv prefix + cwd to invoke a project's devtools CLI
    (BUG-123/BUG-135). kind is "heartbeat" or "bugs".

    Primary path: reads src/devtools/runner.json, a marker scaffolded next
    to the devtools code itself (BUG-65's project_systems), declaring the
    exact invocation for whatever language that scaffold was written in.
    This is deliberately decoupled from the project's current detected
    type -- a project's type can change after scaffolding (e.g. Playman
    python->godot) while its devtools stay whatever language they were
    built in. No language names appear in this function's primary path.

    Placeholder substitution: "{python}" -> sys.executable (the host
    runtime -- Python is bootstrap infrastructure per BUG-51's existing
    carve-out, not a language branch). Any other "{tool}" ->
    _resolve_tool_exe(tool) via config, falling back to the bare name.

    Legacy fallback (only for a project missing runner.json entirely --
    none should exist as of the BUG-123/135 fix, all pre-existing devtools
    scaffolds were backfilled): checks for cli.py then cli.js directly.
    Returns (None, None, error) if truly no devtools scaffold exists, so
    callers can give the same clean message as before this fix.

    BUG-156: proj_dir is the OUTER project root (Projects/<name>/), but a
    Step-37 nested project's src/devtools/** lives one level deeper, at
    proj_dir/<inner_dir>/src/devtools/** -- the project's real content
    root. Resolving straight off proj_dir here meant every nested project
    read a src/ that didn't exist and always fell through to "no devtools
    scaffold found", even when the scaffold was present. Routes through
    project_manifest.content_root() instead -- the same helper scan.py,
    sync.py, run.py, status.py, and cd.py already use for this exact
    flat-vs-nested resolution -- so flat/legacy projects (content_root ==
    proj_dir) are unaffected and nested ones now resolve correctly.
    """
    try:
        from mocdem import project_manifest as _project_manifest
        content_root = _project_manifest.content_root(proj_dir)
    except Exception:
        content_root = proj_dir
    src_dir = content_root / "src"
    runner_path = src_dir / "devtools" / "runner.json"
    key = f"{kind}_cmd"

    if runner_path.exists():
        try:
            runner = json.loads(runner_path.read_text(encoding="utf-8"))
        except Exception as e:
            return None, None, f"could not parse {runner_path}: {e}"
        cmd_template = runner.get(key)
        if not cmd_template:
            return None, None, f"runner.json has no '{key}' entry"
        try:
            from mocdem.platform_resolver import resolve as _resolve_platform
            if isinstance(cmd_template, dict):
                cmd_template = _resolve_platform(cmd_template)
        except Exception:
            pass
        cwd = content_root / runner.get("cwd", "src")
    elif (src_dir / "devtools" / kind / "cli.py").exists():
        cmd_template = ["{python}", "-m", f"devtools.{kind}.cli"]
        cwd = src_dir
    elif (src_dir / "devtools" / kind / "cli.js").exists():
        cmd_template = ["{node}", f"src/devtools/{kind}/cli.js"]
        cwd = content_root
    else:
        return None, None, "no devtools scaffold found (no runner.json, cli.py, or cli.js)"

    argv = []
    for token in cmd_template:
        if token == "{python}":
            argv.append(sys.executable)
        elif token.startswith("{") and token.endswith("}"):
            resolved = _resolve_tool_exe(token[1:-1])
            argv.append(resolved or token[1:-1])
        else:
            argv.append(token)
    return argv, cwd, None


# =============================================================================
# File System Tools
# =============================================================================

@server.tool(annotations={"title": "List Files", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def list_files(directory: _Dir) -> str:
    """List files and folders in a directory within the MoC-DEM environment."""
    try:
        safe = jail(directory)
        _lock = _find_project_lock(safe)
        if _lock:
            return _project_lock_denial(safe, _lock)
        entries = os.listdir(safe)
        return "\n".join(entries) if entries else "(empty directory)"
    except PermissionError as e:
        return f"Error: {e}"
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Read File", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def read_file(file_path: _File) -> str:
    """Read and return the contents of a file within the MoC-DEM environment.

    Refuses files larger than the read limit (1 MB) to protect the context
    window -- use view_file_range for a slice or tail_file for the end of a
    large file.
    """
    try:
        safe = jail(file_path)
        _lock = _find_project_lock(safe)
        if _lock:
            return _project_lock_denial(safe, _lock)
        big = _too_big(safe)
        if big:
            return (
                f"Error: file is {big/1_000_000:.1f} MB, over the {MAX_READ_BYTES/1_000_000:.0f} MB "
                f"read limit. Use view_file_range for a slice, or tail_file for the end."
            )
        with open(safe, "r", encoding="utf-8") as f:
            return f.read()
    except PermissionError as e:
        return f"Error: {e}"
    except Exception as e:
        return f"Error: {e}"


def _atomic_write_text(target: str, content: str) -> None:
    """
    Write content to target atomically: write to a temp file in the same
    directory, then os.replace() onto the real path. Never truncates the
    real file in place.

    BUG-144: write_file/str_replace previously used open(path, "w") /
    Path.write_text(), which truncates the destination the instant it
    opens -- if that write is ever interrupted (a hung/retried MCP call
    racing a still-executing one, a killed process, a concurrent
    filesystem-watcher read) the file can be left empty or, via a stale
    handle mid-truncate, effectively gone. Same class of race BUG-120
    already fixed for config.save(); os.replace() is atomic on both
    Windows and POSIX, so any reader always sees either the fully-old or
    fully-new file, never a partial one.
    """
    import tempfile as _tempfile
    import time as _time
    target_path = Path(target)
    fd, tmp_name = _tempfile.mkstemp(
        dir=str(target_path.parent), prefix=f".{target_path.name}.", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        last_exc = None
        max_attempts = 10
        for attempt in range(max_attempts):
            try:
                os.replace(tmp_name, target)
                return
            except PermissionError as e:
                last_exc = e
                if attempt < max_attempts - 1:
                    _time.sleep(min(0.02 * (2 ** attempt), 0.5))
        raise last_exc
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


@server.tool(annotations={"title": "Write File", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False})
def write_file(
    file_path: _File,
    content: Annotated[str, Field(description="Full content to write. Overwrites any existing file.")],
) -> str:
    """Write content to a file within the MoC-DEM environment, overwriting it."""
    try:
        safe = jail(file_path)
        if _is_jail_write(safe):
            _log_jail_write_attempt(file_path)
            return (
                "Error: Writes to jail.json are unconditionally blocked. "
                "No agent or elevated bypass is permitted. "
                "Edit jail.json manually: attrib -R, edit, attrib +R."
            )
        if _is_root_of_trust(safe):
            return (
                "Error: Root-of-trust files cannot be written by any agent. "
                "Modify manually from an elevated terminal: attrib -R, edit, attrib +R."
            )
        _lock = _find_project_lock(safe)
        if _lock:
            return _project_lock_denial(safe, _lock)
        _cross = _find_cross_project_denial(safe)
        if _cross:
            return _cross
        _atomic_write_text(safe, content)
        return f"Written to {safe} successfully."
    except PermissionError as e:
        return f"Error: {e}"
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "String Replace in File", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False})
def str_replace(
    file_path: _File,
    old_str: Annotated[str, Field(description="Exact text to replace. Must match raw file content exactly (indentation, line endings) and appear exactly once.")],
    new_str: Annotated[str, Field(description="Replacement text. Empty string deletes old_str.")] = "",
) -> str:
    """
    Replace the first (and only) occurrence of old_str with new_str in a file.
    Fails clearly if old_str is not found or appears more than once — preventing
    accidental multi-site edits. Use this instead of write_file when making
    targeted changes to an existing file.
    """
    try:
        safe = jail(file_path)
        if _is_jail_write(safe):
            _log_jail_write_attempt(file_path)
            return (
                "Error: Writes to jail.json are unconditionally blocked. "
                "No agent or elevated bypass is permitted. "
                "Edit jail.json manually: attrib -R, edit, attrib +R."
            )
        if _is_root_of_trust(safe):
            return (
                "Error: Root-of-trust files cannot be written by any agent. "
                "Modify manually from an elevated terminal: attrib -R, edit, attrib +R."
            )
        _lock = _find_project_lock(safe)
        if _lock:
            return _project_lock_denial(safe, _lock)
        _cross = _find_cross_project_denial(safe)
        if _cross:
            return _cross

        # BUG-122: str_replace intermittently raised a "file not found"-style
        # error on SESSION_BRIEF.md while append_to_file/search_and_replace
        # succeeded on the same path moments later. Root cause was never
        # isolated live, but the most plausible mechanism is a transient
        # Windows sharing-violation/race on a large, frequently-appended
        # file (the observer/heartbeat path writes to this same file) --
        # the same class of race BUG-120 hit and fixed with a retry in
        # config.save(). Two defenses added here:
        #  1. An explicit pre-check distinguishes "genuinely doesn't exist"
        #     from any other IO error, instead of letting a bare read raise
        #     an ambiguous, easily-misread exception.
        #  2. A short retry-with-backoff around the read absorbs a
        #     transient lock/race without masking a real missing file (the
        #     existence check above already ruled that out).
        if not os.path.exists(safe):
            return f"Error: file not found: {file_path} (resolved to {safe})"

        content = None
        last_err = None
        for attempt in range(3):
            try:
                content = Path(safe).read_text(encoding="utf-8")
                break
            except (FileNotFoundError, PermissionError, OSError) as e:
                last_err = e
                if attempt < 2:
                    import time as _time
                    _time.sleep(0.15 * (attempt + 1))
        if content is None:
            return (
                f"Error: could not read {safe} after 3 attempts ({last_err}). "
                f"File exists on disk but may be locked by another process "
                f"(e.g. the filesystem watcher). Try again in a moment."
            )

        count = content.count(old_str)
        if count == 0:
            return "Error: old_str not found in file. No changes made."
        if count > 1:
            return (
                f"Error: old_str found {count} times in file — must be unique. "
                "Add more surrounding context to make it unambiguous. No changes made."
            )
        new_content = content.replace(old_str, new_str, 1)

        for attempt in range(3):
            try:
                _atomic_write_text(safe, new_content)
                break
            except (PermissionError, OSError) as e:
                last_err = e
                if attempt < 2:
                    import time as _time
                    _time.sleep(0.15 * (attempt + 1))
                else:
                    return f"Error: could not write {safe} after 3 attempts ({last_err}). No changes saved."

        return (
            f"Replaced 1 occurrence in {safe}.\n"
            f"  Removed: {len(old_str.splitlines())} line(s)\n"
            f"  Inserted: {len(new_str.splitlines())} line(s)"
        )
    except PermissionError as e:
        return f"Error: {e}"
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Insert Lines", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False})
def insert_lines(
    file_path: _File,
    after_line: Annotated[int, Field(description="1-based line number to insert after. Use 0 to insert at the very top.", ge=0)],
    content: Annotated[str, Field(description="Line(s) to insert. A trailing newline is added if missing.")],
) -> str:
    """
    Insert one or more lines into a file after the given 1-based line number.
    Use after_line=0 to insert at the very top of the file.
    Useful for adding imports, injecting blocks, or inserting config entries
    without rewriting the whole file.
    """
    try:
        safe = jail(file_path)
        if _is_jail_write(safe):
            _log_jail_write_attempt(file_path)
            return (
                "Error: Writes to jail.json are unconditionally blocked. "
                "No agent or elevated bypass is permitted. "
                "Edit jail.json manually: attrib -R, edit, attrib +R."
            )
        if _is_root_of_trust(safe):
            return (
                "Error: Root-of-trust files cannot be written by any agent. "
                "Modify manually from an elevated terminal: attrib -R, edit, attrib +R."
            )
        _lock = _find_project_lock(safe)
        if _lock:
            return _project_lock_denial(safe, _lock)
        _cross = _find_cross_project_denial(safe)
        if _cross:
            return _cross
        lines = Path(safe).read_text(encoding="utf-8").splitlines(keepends=True)
        total = len(lines)
        if after_line > total:
            return (
                f"Error: after_line={after_line} is out of range. "
                f"File has {total} line(s). Use 0 to insert at top."
            )
        if not content.endswith("\n"):
            content += "\n"
        lines.insert(after_line, content)
        Path(safe).write_text("".join(lines), encoding="utf-8")
        inserted_count = content.count("\n")
        return (
            f"Inserted {inserted_count} line(s) after line {after_line} in {safe}.\n"
            f"File now has {total + inserted_count} line(s)."
        )
    except PermissionError as e:
        return f"Error: {e}"
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Create Directory", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def create_directory(directory: _Dir) -> str:
    """Create a new directory (and parents) within the MoC-DEM environment."""
    try:
        safe = jail(directory)
        _lock = _find_project_lock(safe)
        if _lock:
            return _project_lock_denial(safe, _lock)
        _cross = _find_cross_project_denial(safe)
        if _cross:
            return _cross
        os.makedirs(safe, exist_ok=True)
        return f"Directory created: {safe}"
    except PermissionError as e:
        return f"Error: {e}"
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Delete File", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False})
def delete_file(file_path: _File) -> str:
    """Delete a file within the MoC-DEM environment."""
    try:
        safe = jail(file_path)
        if _is_root_of_trust(safe):
            return (
                "Error: Root-of-trust files cannot be deleted by any agent. "
                "Modify manually from an elevated terminal: attrib -R, edit, attrib +R."
            )
        if os.path.isdir(safe):
            return "Error: Path is a directory. Use delete_directory instead."
        _lock = _find_project_lock(safe)
        if _lock:
            return _project_lock_denial(safe, _lock)
        _cross = _find_cross_project_denial(safe)
        if _cross:
            return _cross
        os.remove(safe)
        return f"Deleted: {safe}"
    except PermissionError as e:
        return f"Error: {e}"
    except Exception as e:
        return f"Error: {e}"


def _rmtree_onerror(func, path, exc_info):
    """shutil.rmtree onerror handler (BUG-44 / BUG-85).

    rmtree fails partway through with WinError 5 (Access is denied) on any
    directory containing read-only files -- which includes every .git
    directory, since git marks object blobs read-only on Windows by default.
    Standard fix: clear the read-only bit on the offending path and retry the
    failed operation (func is the original os.remove/os.rmdir/os.unlink call
    that raised). If the retry still fails, let the original exception
    propagate rather than swallowing it.

    BUG-85: On Windows, rmtree sometimes triggers this handler for the final
    os.rmdir() after all contents are already gone (e.g. after cleaning up a
    junction or symlink tree). os.chmod() then raises FileNotFoundError
    (WinError 2) -- the path is already deleted. Swallow that case; it is
    success, not failure.
    """
    try:
        os.chmod(path, stat.S_IWRITE)
    except FileNotFoundError:
        return  # BUG-85: path already gone -- delete succeeded, nothing to do
    try:
        func(path)
    except FileNotFoundError:
        pass  # BUG-85: already deleted between chmod and retry -- treat as success


@server.tool(annotations={"title": "Delete Directory", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False})
def delete_directory(directory: _Dir) -> str:
    """Delete a directory and all contents within the MoC-DEM environment."""
    try:
        safe = jail(directory)
        for rot_path in ROOT_OF_TRUST:
            if rot_path.startswith(safe + os.sep) or rot_path == safe:
                return (
                    f"Error: Directory contains a root-of-trust file ({rot_path}) "
                    "and cannot be deleted by any agent."
                )
        _lock = _find_project_lock(safe)
        if _lock:
            return _project_lock_denial(safe, _lock)
        _cross = _find_cross_project_denial(safe)
        if _cross:
            return _cross
        shutil.rmtree(safe, onerror=_rmtree_onerror)
        return f"Directory deleted: {safe}"
    except PermissionError as e:
        return f"Error: {e}"
    except Exception as e:
        # BUG-85: If rmtree raised but the directory is gone, the delete
        # succeeded -- WinError 2 from a post-delete stat is a false error.
        if not os.path.exists(safe):
            return f"Directory deleted: {safe}"
        return f"Error: {e}"


@server.tool(annotations={"title": "Move / Rename", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False})
def move_file(
    source: Annotated[str, Field(description="Source path inside the jail.", min_length=1)],
    destination: Annotated[str, Field(description="Destination path inside the jail.", min_length=1)],
) -> str:
    """Move or rename a file or directory within the MoC-DEM environment."""
    try:
        src = jail(source)
        dst = jail(destination)
        if _is_root_of_trust(src):
            return (
                "Error: Root-of-trust files cannot be moved or renamed by any agent. "
                "Modify manually from an elevated terminal: attrib -R, edit, attrib +R."
            )
        if _is_root_of_trust(dst) or _is_jail_write(dst):
            return (
                "Error: Cannot move/rename onto a root-of-trust file (jail.json, "
                "mcp_server.py, elevated.py) or jail.json. Modify manually from an "
                "elevated terminal: attrib -R, edit, attrib +R."
            )
        _src_lock = _find_project_lock(src)
        _dst_lock = _find_project_lock(dst)
        if _src_lock:
            return _project_lock_denial(src, _src_lock)
        if _dst_lock:
            return _project_lock_denial(dst, _dst_lock)
        _cross = _find_cross_project_denial(src) or _find_cross_project_denial(dst)
        if _cross:
            return _cross
        shutil.move(src, dst)
        return f"Moved: {source} -> {destination}"
    except PermissionError as e:
        return f"Error: {e}"
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Copy", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False})
def copy_file(
    source: Annotated[str, Field(description="Source path inside the jail.", min_length=1)],
    destination: Annotated[str, Field(description="Destination path inside the jail.", min_length=1)],
) -> str:
    """Copy a file or directory within the MoC-DEM environment."""
    try:
        src, dst = jail(source), jail(destination)
        if _is_root_of_trust(dst) or _is_jail_write(dst):
            return (
                "Error: Cannot copy onto a root-of-trust file (jail.json, "
                "mcp_server.py, elevated.py) or jail.json. Modify manually from an "
                "elevated terminal: attrib -R, edit, attrib +R."
            )
        _src_lock = _find_project_lock(src)
        _dst_lock = _find_project_lock(dst)
        if _src_lock:
            return _project_lock_denial(src, _src_lock)
        if _dst_lock:
            return _project_lock_denial(dst, _dst_lock)
        _cross = _find_cross_project_denial(src) or _find_cross_project_denial(dst)
        if _cross:
            return _cross
        shutil.copytree(src, dst) if os.path.isdir(src) else shutil.copy2(src, dst)
        return f"Copied: {source} -> {destination}"
    except PermissionError as e:
        return f"Error: {e}"
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Search Files by Name", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def search_files(
    directory: _Dir,
    pattern: Annotated[str, Field(description="Filename glob, e.g. '*.py'.", min_length=1)],
    search_content: Annotated[str, Field(description="Optional substring; only return files whose content contains it (case-insensitive).")] = "",
) -> str:
    """Search for files by name pattern (e.g. '*.py') optionally filtered by content."""
    try:
        safe = jail(directory)
        skip_dirs = set(CFG.get("fs", {}).get("skip_dirs", []))
        matches = []
        for root, dirs, files in os.walk(safe):
            dirs[:] = [d for d in dirs if not d.startswith(".") and d not in skip_dirs]
            for fname in files:
                if fnmatch.fnmatch(fname, pattern):
                    full = os.path.join(root, fname)
                    if search_content:
                        try:
                            with open(full, "r", encoding="utf-8", errors="ignore") as f:
                                if search_content.lower() in f.read().lower():
                                    matches.append(full)
                        except Exception:
                            pass
                    else:
                        matches.append(full)
        return "\n".join(matches) if matches else "No files found."
    except PermissionError as e:
        return f"Error: {e}"
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Grep File Contents", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def grep(
    pattern: Annotated[str, Field(description="String or regex to search for.", min_length=1)],
    directory: Annotated[str, Field(description="Root to search under (default: MoC-DEM root).")] = BASE_DIR,
    file_pattern: Annotated[str, Field(description="Filename glob, e.g. '*.py', '*.md'.")] = "*",
    context_lines: Annotated[int, Field(description="Lines of context before and after each match.", ge=0, le=20)] = 2,
    max_matches: Annotated[int, Field(description="Stop after this many matches across all files.", ge=1, le=500)] = 50,
    case_sensitive: Annotated[bool, Field(description="Whether the match is case-sensitive.")] = False,
    use_regex: Annotated[bool, Field(description="Treat pattern as a regular expression.")] = False,
) -> str:
    """
    Search file contents for a pattern and return matching lines with context.
    Unlike search_files (which returns file paths), grep returns the actual
    matching lines, their line numbers, and surrounding context -- the same
    information you'd get from 'grep -n -C <N>' on a real terminal.

    Output format per match:
        <file>:<line_number>: <line content>
    Context lines are prefixed with '-' instead of ':'.
    A separator '---' appears between matches from different files.
    """
    import re as _re
    try:
        safe = jail(directory)
        _lock = _find_project_lock(safe)
        if _lock:
            return _project_lock_denial(safe, _lock)
        skip_dirs = set(CFG.get("fs", {}).get("skip_dirs", []))
        flags = 0 if case_sensitive else _re.IGNORECASE
        if use_regex:
            try:
                compiled = _re.compile(pattern, flags)
            except _re.error as e:
                return f"Error: invalid regex pattern: {e}"
        else:
            compiled = _re.compile(_re.escape(pattern), flags)

        results = []
        total_matches = 0
        last_file = None
        for root, dirs, files in os.walk(safe):
            dirs[:] = [d for d in dirs if not d.startswith(".") and d not in skip_dirs]
            dirs.sort()
            for fname in sorted(files):
                if not fnmatch.fnmatch(fname, file_pattern):
                    continue
                full = os.path.join(root, fname)
                try:
                    # BUG-93b: skip files over 1 MB before reading into memory.
                    # Without this guard, grep on the MoC-DEM root reads binary
                    # blobs in Tools/ (model files, DLLs, executables) which can
                    # be several GB each, causing the Python process to spike to
                    # 10-22 GB of virtual memory.
                    if os.path.getsize(full) > MAX_READ_BYTES:
                        continue
                    lines = Path(full).read_text(encoding="utf-8", errors="replace").splitlines()
                except Exception:
                    continue
                file_hits = [i for i, line in enumerate(lines) if compiled.search(line)]
                if not file_hits:
                    continue
                rel = os.path.relpath(full, BASE_DIR)
                if last_file is not None and last_file != rel:
                    results.append("---")
                last_file = rel
                reported = set()
                for hit_idx in file_hits:
                    if total_matches >= max_matches:
                        results.append(
                            f"[stopped at {max_matches} matches -- "
                            f"narrow your search or increase max_matches]"
                        )
                        return "\n".join(results)
                    ctx_start = max(0, hit_idx - context_lines)
                    ctx_end = min(len(lines) - 1, hit_idx + context_lines)
                    for j in range(ctx_start, ctx_end + 1):
                        if j in reported:
                            continue
                        reported.add(j)
                        sep = ":" if j == hit_idx else "-"
                        results.append(f"{rel}:{j + 1}{sep} {lines[j]}")
                    total_matches += 1
        if not results:
            return f"No matches for '{pattern}' in {safe}"
        return "\n".join(results)
    except PermissionError as e:
        return f"Error: {e}"
    except Exception as e:
        return f"Error: {e}"


def _resolve_tool_exe(tool_name: str) -> Optional[str]:
    """
    Resolve a bare tool name (as written in a manifest command) to the full
    registered exe path from config. Checks CFG["tools"][name]["exe"] then the
    CFG["tool_exe_keys"] alias dotted path. Returns None if unresolvable.
    """
    tool_entry = CFG.get("tools", {}).get(tool_name)
    if isinstance(tool_entry, dict):
        exe = tool_entry.get("exe")
        if exe:
            return exe
    elif isinstance(tool_entry, str):
        return tool_entry
    dotted = CFG.get("tool_exe_keys", {}).get(tool_name)
    if dotted:
        val = CFG
        for key in dotted.split("."):
            if not isinstance(val, dict):
                break
            val = val.get(key)
        if isinstance(val, str) and val:
            return val
    return None


def _run_project_check(project_path: str, check: str) -> str:
    """Synchronous core of run_project_check (no Context); reused by run_failed_tests."""
    safe = jail(project_path)
    _lock = _find_project_lock(safe)
    if _lock:
        return _project_lock_denial(safe, _lock)
    valid_checks = {"lint", "format", "test", "retest_failed"}
    if check not in valid_checks:
        return f"Error: unknown check '{check}'. Valid options: {', '.join(sorted(valid_checks))}"
    manifests_dir = Path(CFG["paths"]["root"]) / "Tools" / "manifests" / "project-types"
    if not manifests_dir.exists():
        return "Error: project-type manifests directory not found. Run 'mocdem learn <type>' first."
    detected_type = None
    detected_manifest = None
    for manifest_path in sorted(manifests_dir.glob("*.json")):
        try:
            m = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        detect_files = m.get("detect", {}).get("files", [])
        detect_dirs = m.get("detect", {}).get("dirs", [])
        if any((Path(safe) / f).exists() for f in detect_files) or \
           any((Path(safe) / d).is_dir() for d in detect_dirs):
            detected_type = m.get("name", manifest_path.stem)
            detected_manifest = m
            break
    if detected_manifest is None:
        return (
            f"Error: could not detect project type in '{project_path}'. "
            f"No manifest detect files found (e.g. pyproject.toml, package.json). "
            f"Known types: {', '.join(p.stem for p in manifests_dir.glob('*.json'))}"
        )
    checks_block = detected_manifest.get("checks")
    if not checks_block:
        return (
            f"Error: manifest for '{detected_type}' has no 'checks' block. "
            f"Add a 'checks' block with 'lint', 'format', and 'test' keys to "
            f"Tools/manifests/project-types/{detected_type}.json"
        )
    command = checks_block.get(check)
    if not command:
        return (
            f"Error: manifest for '{detected_type}' has no '{check}' check defined "
            f"(value is null or missing). Add a '{check}' key to the 'checks' block "
            f"in Tools/manifests/project-types/{detected_type}.json"
        )
    tokens = command.split()
    resolved_exe = _resolve_tool_exe(tokens[0])
    if resolved_exe:
        tokens[0] = f'"{resolved_exe}"'
        command = " ".join(tokens)
    # Test runs can take several minutes on large suites; use a generous timeout.
    # Lint/format are fast, so the default 60s is fine for those.
    check_timeout = 300 if check in ("test", "retest_failed") else 60
    return f"[{detected_type}] {check}: {command}\n\n" + _run(command, cwd=safe, timeout=check_timeout)


@server.tool(annotations={"title": "Run Project Check (lint/format/test)", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False})
async def run_project_check(
    project_path: _Proj,
    check: Annotated[str, Field(description="One of: 'lint', 'format', 'test', 'retest_failed'.")],
    ctx: Context,
) -> str:
    """
    Run a quality check (lint, format, or test) for a project using the
    command defined in its project-type manifest's 'checks' block.

    This is the agnostic replacement for run_ruff_check / run_ruff_format /
    run_tests. Those three tools hardcode Python/uv/ruff/pytest by name,
    violating MoC-DEM's Agnostic contract. This tool reads the check command
    from the manifest -- so the same call works for any project type that
    has a 'checks' block, without this file knowing anything about the
    technology involved.

    Detects the project type from manifest detect files, loads the manifest,
    reads checks[check], resolves the tool name to its registered exe path,
    and runs it via _run() with full blacklist + jail enforcement. To add
    check support for a new project type, add a 'checks' block to its manifest.
    """
    try:
        await ctx.info(f"Running {check} in {project_path}")
        return _run_project_check(project_path, check)
    except PermissionError as e:
        return f"Error: {e}"
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Re-run Failed Tests", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False})
async def run_failed_tests(project_path: _Proj, ctx: Context) -> str:
    """
    Re-run only the tests that failed last time, instead of the whole suite.
    Thin wrapper around run_project_check(..., "retest_failed") -- reads the
    retest_failed command from the project type's manifest (e.g.
    "uv run pytest --lf -vv" for Python). Returns a clear error if the
    detected project type has no retest_failed command defined.

    Use in a fix-verify loop: run a full 'test' once, then run_failed_tests
    repeatedly while iterating on just what's still broken.
    """
    try:
        await ctx.info(f"Re-running last-failed tests in {project_path}")
        return _run_project_check(project_path, "retest_failed")
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Disk Usage", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def get_disk_usage(
    directory: Annotated[str, Field(description="Directory to measure, inside the jail (default: base_dir).")] = BASE_DIR,
) -> str:
    """Get disk usage summary of a directory within the MoC-DEM environment."""
    try:
        safe = jail(directory)
        skip_dirs = set(CFG.get("fs", {}).get("skip_dirs", []))
        total, count = 0, 0
        for root, dirs, files in os.walk(safe):
            dirs[:] = [d for d in dirs if not d.startswith(".") and d not in skip_dirs]
            for f in files:
                try:
                    total += os.path.getsize(os.path.join(root, f))
                    count += 1
                except Exception:
                    pass
        return f"Directory: {safe}\nFiles: {count}\nTotal: {total / (1024*1024):.2f} MB"
    except PermissionError as e:
        return f"Error: {e}"
    except Exception as e:
        return f"Error: {e}"


def _tail_file(file_path: str, lines: int = 200) -> str:
    """Tail helper: last N lines, streaming from the end. Used by tail_file tool
    and internally by get_session_brief / view_file_range."""
    lines = _clamp(lines, 1, 5000)
    safe = jail(file_path)
    if not os.path.exists(safe):
        return f"Error: file not found: {file_path}"
    to_read = min(os.path.getsize(safe), lines * 800 + 65536)
    with open(safe, "rb") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        start = max(0, size - to_read)
        f.seek(start)
        data = f.read()
    text = data.decode("utf-8", errors="replace")
    tail = text.splitlines()[-lines:]
    prefix = "" if start == 0 else f"[... showing last {len(tail)} lines ...]\n"
    return prefix + "\n".join(tail)


@server.tool(annotations={"title": "Tail File", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def tail_file(
    file_path: _File,
    lines: Annotated[int, Field(description="Number of trailing lines to return.", ge=1, le=5000)] = 200,
) -> str:
    """
    Return the last N lines of any file within the MoC-DEM environment.

    The generic version of read_logbook -- safe on very large files because it
    streams from the end rather than loading the whole file. Use this instead
    of read_file when you only need the tail of a big log or append-only file.
    """
    try:
        safe = jail(file_path)
        _lock = _find_project_lock(safe)
        if _lock:
            return _project_lock_denial(safe, _lock)
        return _tail_file(file_path, lines)
    except PermissionError as e:
        return f"Error: {e}"
    except Exception as e:
        return f"Error: {e}"


# =============================================================================
# Terminal Tools
# =============================================================================

@server.tool(annotations={"title": "Run Command", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True})
def run_command(
    command: Annotated[str, Field(description="Shell command to run. Blacklisted commands are blocked.", min_length=1)],
    working_directory: Annotated[str, Field(description="Working directory inside the jail.")] = BASE_DIR,
) -> str:
    """
    Run a terminal command inside the MoC-DEM environment.
    Blacklisted commands are always blocked. 60s timeout.
    Use launch_app for GUI processes, or start_job to run in the background.
    """
    try:
        return _run(command, cwd=working_directory)
    except PermissionError as e:
        return f"Error: {e}"
    except subprocess.TimeoutExpired:
        return "Error: Command timed out. Use launch_app or start_job for long-running processes."
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Launch App (detached)", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True})
def launch_app(
    project_path: _Proj,
    script: Annotated[str, Field(description="Script/entrypoint to run via 'uv run <script>'.", min_length=1)],
) -> str:
    """
    Launch a GUI or long-running app in a fully detached process.
    Returns immediately. For background processes you need to monitor, prefer
    start_job (which captures output and tracks the PID).
    """
    try:
        matched = is_blacklisted(script)
        if matched:
            show_warning_popup(
                "Command Blocked - DevMCP",
                f"Blocked:\n  {script}\n\nMatched blacklisted pattern:\n  {matched}"
            )
            return f"Error: Command blocked — matched blacklisted pattern: '{matched}'"
        safe = jail(project_path)
        _lock = _find_project_lock(safe)
        if _lock:
            return _project_lock_denial(safe, _lock)
        DETACHED = 0x00000008
        NEW_GROUP = 0x00000200
        subprocess.Popen(
            f'"{UV_EXE}" run {script}',
            cwd=safe, shell=True,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=DETACHED | NEW_GROUP,
        )
        return f"Launched '{script}' in {safe} (detached)."
    except PermissionError as e:
        return f"Error: {e}"
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Get Environment Variables", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def get_env_vars() -> str:
    """Return the current MoC-DEM environment variables."""
    keys = ["MOC_DEM_ROOT", "PATH", "UV_DATA_DIR", "UV_CACHE_DIR",
            "UV_PYTHON_INSTALL_DIR", "UV_PYTHON", "TMP", "TEMP"]
    return "\n".join(f"{k}={os.environ.get(k, '(not set)')}" for k in keys)


@server.tool(annotations={"title": "Get Running Processes", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True})
def get_running_processes() -> str:
    """List running processes relevant to the MoC-DEM environment."""
    try:
        keywords = ["python", "uv", "git", "claude"]
        lines = []
        for proc in psutil.process_iter(['pid', 'name']):
            try:
                name = proc.info['name'] or ''
                pid = proc.info['pid']
                if any(kw in name.lower() for kw in keywords):
                    lines.append(f"{name:<30} PID: {pid}")
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        return "\n".join(lines) if lines else "No relevant processes found."
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Cleanup Orphaned Processes", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": True})
def cleanup_orphaned_processes(
    dry_run: Annotated[bool, Field(description="If True (default), only report what would be killed -- nothing is terminated.")] = True,
) -> str:
    """
    Find and optionally terminate orphaned python.exe/uv.exe/claude.exe
    processes (BUG-103). These accumulate when the DevMCP server or a
    spawned subprocess is killed abruptly (e.g. a hung tool call force-
    stopped from Task Manager) instead of exiting cleanly -- the child
    process is left running with no live parent, and piles up across
    sessions until the server itself starts hanging under the load of
    dozens of zombie interpreters/venvs.

    Orphan detection is conservative: a tracked-keyword process (python,
    uv, claude) whose parent PID no longer exists at all. This never
    touches a process whose parent is alive, even if that parent is
    unrelated to MoC-DEM -- it only targets processes that have already
    lost their entire parent chain. The current MCP server process and
    all of its own ancestors are always excluded, so this can never kill
    itself or the process that invoked it.

    Defaults to dry_run=True. Call again with dry_run=False to actually
    terminate the listed processes via taskkill /T /F once you've
    reviewed the candidate list.
    """
    try:
        keywords = ["python", "uv", "claude"]
        my_pid = os.getpid()
        my_ancestors = set()
        try:
            p = psutil.Process(my_pid)
            while p is not None:
                my_ancestors.add(p.pid)
                p = p.parent()
        except Exception:
            pass

        candidates = []
        for proc in psutil.process_iter(['pid', 'name', 'ppid']):
            try:
                name = (proc.info['name'] or '').lower()
                pid = proc.info['pid']
                ppid = proc.info['ppid']
                if pid in my_ancestors:
                    continue
                if not any(kw in name for kw in keywords):
                    continue
                parent_alive = bool(ppid) and psutil.pid_exists(ppid)
                if not parent_alive:
                    candidates.append((pid, proc.info['name'] or name, ppid))
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        if not candidates:
            return "No orphaned processes found."

        lines = [f"Found {len(candidates)} orphaned process(es):"]
        killed, failed = [], []
        for pid, name, ppid in candidates:
            lines.append(f"  {name:<24} PID {pid}  (parent PID {ppid} not running)")
            if not dry_run:
                result = subprocess.run(
                    ["taskkill", "/PID", str(pid), "/T", "/F"],
                    capture_output=True, text=True, timeout=10,
                    creationflags=subprocess.CREATE_NO_WINDOW,
                    encoding="utf-8", errors="replace",
                )
                if result.returncode == 0:
                    killed.append(pid)
                else:
                    failed.append((pid, result.stderr.strip() or result.stdout.strip()))

        if dry_run:
            lines.append("\nDry run -- nothing killed. Call again with dry_run=False to terminate these.")
        else:
            lines.append(f"\nKilled {len(killed)} process(es): {killed}")
            if failed:
                lines.append("Failed to kill:")
                for pid, err in failed:
                    lines.append(f"  PID {pid}: {err}")
            try:
                from datetime import datetime
                logbook = Path(CFG["paths"]["logbook"])
                ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                entry = (
                    f"\n---\n**[ACTION]** {ts}\n"
                    f"cleanup_orphaned_processes: killed {len(killed)} orphan(s) {killed}"
                    + (f", {len(failed)} failure(s)" if failed else "") + "\n"
                )
                with open(logbook, "a", encoding="utf-8") as f:
                    f.write(entry)
            except Exception:
                pass
        return "\n".join(lines)
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Screenshot", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True})
def screenshot(
    window_title: Annotated[str, Field(description="Partial window title (case-insensitive) to capture. Empty captures the full primary display.")] = "",
) -> MCPImage:
    """
    Capture a screenshot and return it as a PNG image.

    window_title: optional title (or partial title) of a specific window to
    capture. Case-insensitive partial match -- 'fedora' matches 'QEMU (Fedora)'.
    Leave empty to capture the entire primary display.

    If the requested window is not found, falls back to a full desktop capture
    and logs a note to Logbook.md rather than failing. On capture failure or
    timeout this raises, so the error surfaces to the caller.
    """
    tmp_path = Path(CFG["paths"]["temp"]) / "devmcp_screenshot.png"
    try:
        if window_title:
            found_hwnd = 0
            EnumWindowsProc = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_int, ctypes.c_int)

            def _enum_cb(hwnd, _):
                nonlocal found_hwnd
                if not ctypes.windll.user32.IsWindowVisible(hwnd):
                    return True
                length = ctypes.windll.user32.GetWindowTextLengthW(hwnd)
                if length == 0:
                    return True
                buf = ctypes.create_unicode_buffer(length + 1)
                ctypes.windll.user32.GetWindowTextW(hwnd, buf, length + 1)
                if window_title.lower() in buf.value.lower():
                    found_hwnd = hwnd
                    return False
                return True

            ctypes.windll.user32.EnumWindows(EnumWindowsProc(_enum_cb), 0)
            if found_hwnd:
                rect = ctypes.wintypes.RECT()
                ctypes.windll.user32.GetWindowRect(found_hwnd, ctypes.byref(rect))
                x, y = rect.left, rect.top
                w = rect.right - rect.left
                h = rect.bottom - rect.top
                ps_cmd = (
                    f"Add-Type -AssemblyName System.Windows.Forms; "
                    f"Add-Type -AssemblyName System.Drawing; "
                    f"$b = New-Object System.Drawing.Bitmap({w},{h}); "
                    f"$g = [System.Drawing.Graphics]::FromImage($b); "
                    f"$g.CopyFromScreen({x},{y},0,0,$b.Size); "
                    f"$b.Save('{tmp_path}'); $g.Dispose(); $b.Dispose()"
                )
                warning = ""
            else:
                w_full = ctypes.windll.user32.GetSystemMetrics(0)
                h_full = ctypes.windll.user32.GetSystemMetrics(1)
                ps_cmd = (
                    f"Add-Type -AssemblyName System.Windows.Forms; "
                    f"Add-Type -AssemblyName System.Drawing; "
                    f"$b = New-Object System.Drawing.Bitmap({w_full},{h_full}); "
                    f"$g = [System.Drawing.Graphics]::FromImage($b); "
                    f"$g.CopyFromScreen(0,0,0,0,$b.Size); "
                    f"$b.Save('{tmp_path}'); $g.Dispose(); $b.Dispose()"
                )
                warning = f"[Window '{window_title}' not found — captured full desktop instead]\n"
        else:
            w_full = ctypes.windll.user32.GetSystemMetrics(0)
            h_full = ctypes.windll.user32.GetSystemMetrics(1)
            ps_cmd = (
                f"Add-Type -AssemblyName System.Windows.Forms; "
                f"Add-Type -AssemblyName System.Drawing; "
                f"$b = New-Object System.Drawing.Bitmap({w_full},{h_full}); "
                f"$g = [System.Drawing.Graphics]::FromImage($b); "
                f"$g.CopyFromScreen(0,0,0,0,$b.Size); "
                f"$b.Save('{tmp_path}'); $g.Dispose(); $b.Dispose()"
            )
            warning = ""

        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True, text=True, timeout=15,
            creationflags=subprocess.CREATE_NO_WINDOW, 
            encoding="utf-8", errors="replace",
        )
        if result.returncode != 0:
            raise RuntimeError(f"screenshot capture failed:\n{result.stderr.strip()}")
        if not tmp_path.exists():
            raise RuntimeError("screenshot file was not created.")
        img_bytes = tmp_path.read_bytes()
        tmp_path.unlink(missing_ok=True)
        if warning:
            try:
                from datetime import datetime
                logbook = Path(CFG["paths"]["logbook"])
                ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                with open(logbook, "a", encoding="utf-8") as f:
                    f.write(f"\n---\n**[WARN]** {ts}\nscreenshot: {warning.strip()}\n")
            except Exception:
                pass
        return MCPImage(data=img_bytes, format="png")
    except subprocess.TimeoutExpired:
        raise RuntimeError("screenshot timed out.")


@server.tool(annotations={"title": "Screenshot Sequence (filmstrip)", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True})
def screenshot_sequence(
    window_title: Annotated[str, Field(description="Partial window title (case-insensitive). Empty captures the full desktop.")] = "",
    frame_count: Annotated[int, Field(description="Number of frames to capture.", ge=2, le=8)] = 4,
    interval_seconds: Annotated[float, Field(description="Seconds between captures.", ge=0.2, le=10.0)] = 1.5,
) -> MCPImage:
    """
    Capture a sequence of screenshots over time and composite them into one
    side-by-side filmstrip image, so change/motion over a few seconds is
    visible in a single call. This is a time-lapse, not a live feed: N frames
    captured at a fixed interval, then composited left-to-right with a thin
    divider between frames.

    Total wait time is roughly frame_count * interval_seconds. Falls back to a
    full-desktop capture (with a logged note) if window_title matches nothing.
    Raises on capture failure or timeout.
    """
    tmp_path = Path(CFG["paths"]["temp"]) / "devmcp_screenshot_sequence.png"
    try:
        warning = ""
        if window_title:
            found_hwnd = 0
            EnumWindowsProc = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_int, ctypes.c_int)

            def _enum_cb(hwnd, _):
                nonlocal found_hwnd
                if not ctypes.windll.user32.IsWindowVisible(hwnd):
                    return True
                length = ctypes.windll.user32.GetWindowTextLengthW(hwnd)
                if length == 0:
                    return True
                buf = ctypes.create_unicode_buffer(length + 1)
                ctypes.windll.user32.GetWindowTextW(hwnd, buf, length + 1)
                if window_title.lower() in buf.value.lower():
                    found_hwnd = hwnd
                    return False
                return True

            ctypes.windll.user32.EnumWindows(EnumWindowsProc(_enum_cb), 0)
            if found_hwnd:
                rect = ctypes.wintypes.RECT()
                ctypes.windll.user32.GetWindowRect(found_hwnd, ctypes.byref(rect))
                x, y = rect.left, rect.top
                w = rect.right - rect.left
                h = rect.bottom - rect.top
            else:
                x, y = 0, 0
                w = ctypes.windll.user32.GetSystemMetrics(0)
                h = ctypes.windll.user32.GetSystemMetrics(1)
                warning = f"[Window '{window_title}' not found -- captured full desktop instead]\n"
        else:
            x, y = 0, 0
            w = ctypes.windll.user32.GetSystemMetrics(0)
            h = ctypes.windll.user32.GetSystemMetrics(1)

        interval_ms = int(interval_seconds * 1000)
        divider = 4
        total_w = w * frame_count + divider * (frame_count - 1)
        ps_lines = [
            "Add-Type -AssemblyName System.Windows.Forms;",
            "Add-Type -AssemblyName System.Drawing;",
        ]
        for i in range(frame_count):
            ps_lines.append(f"$b{i} = New-Object System.Drawing.Bitmap({w},{h});")
            ps_lines.append(f"$g{i} = [System.Drawing.Graphics]::FromImage($b{i});")
            ps_lines.append(f"$g{i}.CopyFromScreen({x},{y},0,0,$b{i}.Size);")
            ps_lines.append(f"$g{i}.Dispose();")
            if i < frame_count - 1:
                ps_lines.append(f"Start-Sleep -Milliseconds {interval_ms};")
        ps_lines.append(f"$composite = New-Object System.Drawing.Bitmap({total_w},{h});")
        ps_lines.append("$gc = [System.Drawing.Graphics]::FromImage($composite);")
        ps_lines.append("$gc.Clear([System.Drawing.Color]::Black);")
        for i in range(frame_count):
            ps_lines.append(f"$gc.DrawImage($b{i}, {i * (w + divider)}, 0);")
        ps_lines.append(f"$composite.Save('{tmp_path}');")
        ps_lines.append("$gc.Dispose(); $composite.Dispose();")
        for i in range(frame_count):
            ps_lines.append(f"$b{i}.Dispose();")
        ps_cmd = " ".join(ps_lines)

        proc_timeout = int(frame_count * interval_seconds + 15)
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True, text=True, timeout=proc_timeout,
            creationflags=subprocess.CREATE_NO_WINDOW,
            encoding="utf-8", errors="replace",
        )
        if result.returncode != 0:
            raise RuntimeError(f"sequence capture failed:\n{result.stderr.strip()}")
        if not tmp_path.exists():
            raise RuntimeError("composite screenshot file was not created.")
        img_bytes = tmp_path.read_bytes()
        tmp_path.unlink(missing_ok=True)
        if warning:
            try:
                from datetime import datetime
                logbook = Path(CFG["paths"]["logbook"])
                ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                with open(logbook, "a", encoding="utf-8") as f:
                    f.write(f"\n---\n**[WARN]** {ts}\nscreenshot_sequence: {warning.strip()}\n")
            except Exception:
                pass
        return MCPImage(data=img_bytes, format="png")
    except subprocess.TimeoutExpired:
        raise RuntimeError("screenshot_sequence timed out.")


# =============================================================================
# Background Job Tools
# =============================================================================

def _load_jobs_registry() -> dict:
    try:
        if JOBS_REGISTRY.exists():
            return json.loads(JOBS_REGISTRY.read_text(encoding="utf-8"))
    except Exception:
        pass
    return {}


def _save_jobs_registry(registry: dict) -> None:
    JOBS_DIR.mkdir(parents=True, exist_ok=True)
    JOBS_REGISTRY.write_text(json.dumps(registry, indent=2), encoding="utf-8")


def _is_pid_running(pid: int) -> bool:
    try:
        return psutil.pid_exists(pid)
    except Exception:
        return False


def _job_output(job_id: str, tail_lines: int) -> str:
    registry = _load_jobs_registry()
    job = registry.get(job_id)
    if not job:
        return f"Error: no job found with id '{job_id}'."
    status = "RUNNING" if _is_pid_running(job["pid"]) else "EXITED"
    log_path = Path(job["log_path"])
    if log_path.exists():
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        output = "\n".join(lines[-tail_lines:]) if lines else "(no output yet)"
    else:
        output = "(no output yet)"
    return (
        f"Job: {job_id}\nStatus: {status}\nPID: {job['pid']}\n"
        f"Command: {job['command']}\nStarted: {job['started_at']}\n"
        f"--- output (last {tail_lines} lines) ---\n{output}"
    )


@server.tool(annotations={"title": "Start Background Job", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True})
def start_job(
    command: Annotated[str, Field(description="Command to run in the background. Blacklist + jail rules apply.", min_length=1)],
    working_directory: Annotated[str, Field(description="Working directory inside the jail.")] = BASE_DIR,
) -> str:
    """
    Start a long-running command in the background and return a job_id
    immediately, instead of blocking like run_command (60s timeout) or
    losing visibility like launch_app (fire-and-forget). Use for dev
    servers, build watches, VM boots, or anything you need to check on
    incrementally. Poll with get_job_output, list with list_jobs, end with
    stop_job, or block on it with wait_for_job. Blacklist and jail rules apply.
    """
    try:
        matched = is_blacklisted(command)
        if matched:
            show_warning_popup(
                "Command Blocked - DevMCP",
                f"Blocked:\n  {command}\n\nMatched blacklisted pattern:\n  {matched}"
            )
            return f"Error: Command blocked — matched blacklisted pattern: '{matched}'"
        safe_cwd = jail(working_directory)
        _lock = _find_project_lock(safe_cwd)
        if _lock:
            return _project_lock_denial(safe_cwd, _lock)
        JOBS_DIR.mkdir(parents=True, exist_ok=True)
        import uuid
        from datetime import datetime
        job_id = f"job_{datetime.now().strftime('%Y%m%d%H%M%S')}_{uuid.uuid4().hex[:6]}"
        log_path = JOBS_DIR / f"{job_id}.log"
        NEW_GROUP = 0x00000200
        with open(log_path, "w", encoding="utf-8") as logf:
            proc = subprocess.Popen(
                command, shell=True, cwd=safe_cwd,
                stdin=subprocess.DEVNULL, stdout=logf, stderr=subprocess.STDOUT,
                creationflags=subprocess.CREATE_NO_WINDOW | NEW_GROUP,
            )
        registry = _load_jobs_registry()
        registry[job_id] = {
            "command": command, "cwd": safe_cwd, "pid": proc.pid,
            "log_path": str(log_path), "started_at": datetime.now().isoformat(),
            "stopped_at": None,
        }
        _save_jobs_registry(registry)
        return f"Started '{job_id}' (PID {proc.pid}) in {safe_cwd}.\nOutput: {log_path}"
    except PermissionError as e:
        return f"Error: {e}"
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Get Job Output", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def get_job_output(
    job_id: Annotated[str, Field(description="Job id returned by start_job.", min_length=1)],
    tail_lines: Annotated[int, Field(description="Number of trailing log lines to return.", ge=1, le=5000)] = 200,
) -> str:
    """
    Return the live status and latest output of a job started with start_job.
    Safe to call repeatedly while it's still running -- it only reads the log
    file, never touches the process.
    """
    try:
        return _job_output(job_id, tail_lines)
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "List Background Jobs", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def list_jobs() -> str:
    """List all background jobs started with start_job, with live status."""
    try:
        registry = _load_jobs_registry()
        if not registry:
            return "No background jobs tracked."
        lines = []
        for job_id, job in registry.items():
            status = "RUNNING" if _is_pid_running(job["pid"]) else "EXITED"
            lines.append(
                f"{job_id}  [{status}]  PID {job['pid']}  "
                f"{job['command']}  (started {job['started_at']})"
            )
        return "\n".join(lines)
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Stop Background Job", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": True})
def stop_job(
    job_id: Annotated[str, Field(description="Job id returned by start_job.", min_length=1)],
) -> str:
    """Stop a background job started with start_job, killing its process tree."""
    try:
        registry = _load_jobs_registry()
        job = registry.get(job_id)
        if not job:
            return f"Error: no job found with id '{job_id}'."
        pid = job["pid"]
        if not _is_pid_running(pid):
            return f"Job '{job_id}' (PID {pid}) is already not running."
        result = subprocess.run(
            ["taskkill", "/PID", str(pid), "/T", "/F"],
            capture_output=True, text=True, timeout=15,
            creationflags=subprocess.CREATE_NO_WINDOW,
            encoding="utf-8", errors="replace",
        )
        from datetime import datetime
        job["stopped_at"] = datetime.now().isoformat()
        registry[job_id] = job
        _save_jobs_registry(registry)
        if result.returncode == 0:
            return f"Stopped '{job_id}' (PID {pid})."
        return f"taskkill exit {result.returncode}: {result.stdout.strip()} {result.stderr.strip()}"
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Wait for Background Job", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False})
async def wait_for_job(
    job_id: Annotated[str, Field(description="Job id returned by start_job.", min_length=1)],
    ctx: Context,
    timeout: Annotated[int, Field(description="Max seconds to wait.", ge=1, le=600)] = 60,
    poll_interval: Annotated[float, Field(description="Seconds between liveness checks.", ge=0.1, le=30.0)] = 1.0,
) -> str:
    """
    Block until a background job started with start_job finishes, or until
    timeout seconds pass -- whichever comes first. Reports progress via the
    MCP context while waiting.

    If the timeout is reached before the job finishes, says so clearly -- the
    job keeps running in the background either way; call wait_for_job or
    get_job_output again to check later.
    """
    import time
    try:
        registry = _load_jobs_registry()
        job = registry.get(job_id)
        if not job:
            return f"Error: no job found with id '{job_id}'."
        start = time.time()
        deadline = start + timeout
        finished = False
        while time.time() < deadline:
            if not _is_pid_running(job["pid"]):
                finished = True
                break
            elapsed = int(time.time() - start)
            await ctx.report_progress(
                progress=min(elapsed, timeout), total=timeout,
                message=f"waiting on {job_id} ({elapsed}s/{timeout}s)",
            )
            time.sleep(poll_interval)
        output = _job_output(job_id, 200)
        if finished:
            await ctx.info(f"{job_id} finished")
            return output
        return output + f"\n\n[wait_for_job timed out after {timeout}s -- job is still running]"
    except Exception as e:
        return f"Error: {e}"


# =============================================================================
# Git Tools
# =============================================================================

def _git(args, project_path: str) -> str:
    safe_cwd = jail(project_path)
    _lock = _find_project_lock(safe_cwd)
    if _lock:
        return _project_lock_denial(safe_cwd, _lock)
    if isinstance(args, list):
        result = subprocess.run(
            [GIT_EXE] + args,
            cwd=safe_cwd, capture_output=True, text=True, timeout=60,
            stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW,
            encoding="utf-8", errors="replace",
            env=_RUN_ENV.copy(),  # BUG-143: git subcommands (e.g. git-filter-repo)
            # are resolved via PATH by git itself -- must get the same
            # startdev-equivalent env _run()/run_command already uses.
        )
        output = result.stdout.strip()
        errors = result.stderr.strip()
        if result.returncode != 0:
            return f"Exit code {result.returncode}.\nOutput: {output}\nError: {errors}"
        return output or "Done (no output)."
    return _run(f'"{GIT_EXE}" {args}', cwd=project_path)


@server.tool(annotations={"title": "Git Status", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def git_status(project_path: _Proj) -> str:
    """Run git status in a project directory."""
    try:
        return _git("status", project_path)
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Git Log", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def git_log(
    project_path: _Proj,
    limit: Annotated[int, Field(description="Number of recent commits to show.", ge=1, le=500)] = 10,
) -> str:
    """Show the last N git commits in a project."""
    try:
        return _git(f"log --oneline -n {limit}", project_path)
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Git Diff", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def git_diff(project_path: _Proj) -> str:
    """Show uncommitted changes in a project."""
    try:
        return _git("diff", project_path)
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Git Commit", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False})
def git_commit(
    project_path: _Proj,
    message: Annotated[str, Field(description="Commit message.", min_length=1)],
) -> str:
    """Stage all changes and commit with the given message."""
    try:
        return _git("add -A", project_path) + "\n" + _git(["commit", "-m", message], project_path)
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Git Push", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True})
def git_push(project_path: _Proj) -> str:
    """Push commits to the remote repository."""
    try:
        return _git("push", project_path)
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Git Pull", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True})
def git_pull(project_path: _Proj) -> str:
    """Pull latest changes from the remote repository."""
    try:
        return _git("pull", project_path)
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Git Branch List", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def git_branch(project_path: _Proj) -> str:
    """List all branches in a project."""
    try:
        return _git("branch -a", project_path)
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Git Checkout", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False})
def git_checkout(
    project_path: _Proj,
    branch: Annotated[str, Field(description="Branch name to check out.", min_length=1)],
) -> str:
    """Checkout a branch in a project."""
    try:
        return _git(["checkout", branch], project_path)
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Git Checkpoint (safety commit)", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False})
def git_checkpoint(
    project_path: _Proj,
    label: Annotated[str, Field(description="Short label for the checkpoint commit.", min_length=1)],
) -> str:
    """
    Create a safety-net commit before a risky multi-file change, so you can
    revert cleanly with git_restore_checkpoint if it backfires. Stages
    everything (git add -A) and commits with message "CHECKPOINT: <label>".
    Returns the commit hash. If there are no changes, reports that as a no-op.
    """
    try:
        jail(project_path)
        status = _git("status --porcelain", project_path)
        if "Exit code" in status:
            return f"Error: not a git repository, or git status failed:\n{status}"
        if not status.strip() or status.strip() == "Done (no output).":
            return "Nothing to checkpoint -- working tree is already clean."
        _git("add -A", project_path)
        commit_result = _git(["commit", "-m", f"CHECKPOINT: {label}"], project_path)
        if "Exit code" in commit_result:
            return f"Error creating checkpoint:\n{commit_result}"
        hash_result = _git("rev-parse --short HEAD", project_path)
        return f"Checkpoint created: {hash_result}\nLabel: {label}\n\n{commit_result}"
    except PermissionError as e:
        return f"Error: {e}"
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Git Restore Checkpoint (hard reset)", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False})
def git_restore_checkpoint(
    project_path: _Proj,
    commit_ref: Annotated[str, Field(description="Commit hash to reset to. If empty, uses the most recent CHECKPOINT: commit.")] = "",
) -> str:
    """
    Revert the working tree to a checkpoint using 'git reset --hard <ref>'.
    This discards all uncommitted changes and any commits made after the
    checkpoint -- there is no undo beyond git's own reflog.

    If commit_ref is omitted, restores to the most recent commit whose message
    starts with "CHECKPOINT:". The resolved commit is named in the output.
    """
    try:
        jail(project_path)
        if not commit_ref:
            log_result = _git(["log", "--grep=^CHECKPOINT:", "-n", "1", "--format=%H"], project_path)
            commit_ref = log_result.strip()
            if not commit_ref or "Exit code" in commit_ref:
                return "Error: no checkpoint commits found (no commit message starts with 'CHECKPOINT:')."
        result = _git(["reset", "--hard", commit_ref], project_path)
        if "Exit code" in result:
            return f"Error restoring checkpoint:\n{result}"
        return f"Restored to checkpoint {commit_ref}.\n\n{result}"
    except PermissionError as e:
        return f"Error: {e}"
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Git Stash", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False})
def git_stash(
    project_path: _Proj,
    message: Annotated[str, Field(description="Optional label for the stash entry.")] = "",
) -> str:
    """
    Set aside uncommitted changes without committing them, leaving a clean
    working tree. The complement to git_checkpoint: checkpoint commits a
    snapshot you keep; stash tucks changes away to restore with git_stash_pop.
    """
    try:
        jail(project_path)
        status = _git("status --porcelain", project_path)
        if "Exit code" in status:
            return f"Error: not a git repository, or git status failed:\n{status}"
        if not status.strip() or status.strip() == "Done (no output).":
            return "Nothing to stash -- working tree is already clean."
        if message:
            return _git(["stash", "push", "-m", message], project_path)
        return _git(["stash", "push"], project_path)
    except PermissionError as e:
        return f"Error: {e}"
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Git Stash Pop", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False})
def git_stash_pop(project_path: _Proj) -> str:
    """
    Restore the most recently stashed changes (git stash pop) and remove them
    from the stash list. If there is nothing stashed, reports that clearly.
    A pop can conflict if the working tree changed since the stash -- git then
    leaves conflict markers in place and keeps the stash.
    """
    try:
        jail(project_path)
        stash_list = _git("stash list", project_path)
        if not stash_list.strip() or stash_list.strip() == "Done (no output).":
            return "Nothing to pop -- the stash is empty."
        return _git(["stash", "pop"], project_path)
    except PermissionError as e:
        return f"Error: {e}"
    except Exception as e:
        return f"Error: {e}"


# =============================================================================
# UV / Python Project Tools
# =============================================================================

def _uv(args: str, project_path: str, timeout: int = 120) -> str:
    return _run(f'"{UV_EXE}" {args}', cwd=project_path, timeout=timeout)


@server.tool(annotations={"title": "List Projects", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def list_projects() -> str:
    """List all active projects in the MoC-DEM environment."""
    try:
        entries = os.listdir(PROJECTS_DIR)
        return "\n".join(e for e in entries if os.path.isdir(os.path.join(PROJECTS_DIR, e)))
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Project Summary", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def get_project_summary(project_path: _Proj) -> str:
    """Return a summary of a project by reading pyproject.toml, README.md, and package.json."""
    try:
        safe = jail(project_path)
        _lock = _find_project_lock(safe)
        if _lock:
            return _project_lock_denial(safe, _lock)
        out = []
        for fname in ("pyproject.toml", "README.md", "package.json"):
            p = Path(safe) / fname
            if p.exists():
                if _too_big(str(p)):
                    out.append(f"=== {fname} ===\n[SKIPPED: file over read limit]")
                    continue
                out.append(f"=== {fname} ===\n{p.read_text(encoding='utf-8')}")
        return "\n\n".join(out) if out else "No project files found."
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "uv Add Dependency", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True})
def uv_add(
    project_path: _Proj,
    package: Annotated[str, Field(description="Package spec, e.g. 'requests' or 'numpy>=2.0'.", min_length=1)],
) -> str:
    """Add a Python dependency to a project using uv."""
    try:
        return _uv(f"add {package}", project_path)
    except subprocess.TimeoutExpired:
        return "Error: uv add timed out. Package may still be installing."
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "uv Remove Dependency", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False})
def uv_remove(
    project_path: _Proj,
    package: Annotated[str, Field(description="Package name to remove.", min_length=1)],
) -> str:
    """Remove a Python dependency from a project using uv."""
    try:
        return _uv(f"remove {package}", project_path)
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "uv Sync", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True})
async def uv_sync(project_path: _Proj, ctx: Context) -> str:
    """Sync a project's virtual environment using uv. May download packages."""
    try:
        await ctx.info(f"Syncing venv for {project_path} (may download packages)")
        return _uv("sync", project_path)
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "uv Run Script", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True})
def uv_run(
    project_path: _Proj,
    script: Annotated[str, Field(description="Script/args to run via 'uv run <script>'.", min_length=1)],
) -> str:
    """Run a short-lived script with uv run (60s timeout). Use launch_app for GUI apps."""
    try:
        return _uv(f"run {script}", project_path, timeout=60)
    except subprocess.TimeoutExpired:
        return "Error: Script timed out. Use launch_app or start_job for long-running apps."
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Run Python Inline", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False})
def run_python_inline(
    project_path: _Proj,
    code: Annotated[str, Field(description="Python source to execute.", min_length=1)],
    timeout: Annotated[int, Field(description="Max seconds to run.", ge=1, le=300)] = 30,
) -> str:
    """
    Run a Python snippet inside a project's own uv-managed environment, without
    fighting shell quoting through run_command. Writes the code to a temp file
    in the project directory, executes it with 'uv run python <file>', captures
    output, then deletes the temp file (even on timeout/error).

    The project's own package must already be installed in its venv (e.g. via
    'uv pip install -e .') for imports like 'from mocdem import x' to resolve.
    """
    try:
        safe_cwd = jail(project_path)
        import uuid
        tmp_name = f"_devmcp_inline_{uuid.uuid4().hex[:8]}.py"
        tmp_path = Path(safe_cwd) / tmp_name
        tmp_path.write_text(code, encoding="utf-8")
        try:
            result = _uv(f'run python "{tmp_name}"', project_path, timeout=timeout)
        finally:
            try:
                tmp_path.unlink(missing_ok=True)
            except Exception:
                pass
        return result
    except PermissionError as e:
        return f"Error: {e}"
    except subprocess.TimeoutExpired:
        return "Error: inline script timed out."
    except Exception as e:
        return f"Error: {e}"


# =============================================================================
# Code Quality Tools (Python-specific aliases)
# =============================================================================

@server.tool(annotations={"title": "Ruff Check (Python alias)", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def run_ruff_check(project_path: _Proj) -> str:
    """Python-specific alias. Prefer run_project_check(check='lint') for agnostic code."""
    try:
        return _uv("run ruff check .", project_path)
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Ruff Format (Python alias)", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": False})
def run_ruff_format(project_path: _Proj) -> str:
    """Python-specific alias. Prefer run_project_check(check='format') for agnostic code."""
    try:
        return _uv("run ruff format .", project_path)
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Run Tests (Python alias)", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False})
def run_tests(project_path: _Proj) -> str:
    """Python-specific alias. Prefer run_project_check(check='test') for agnostic code."""
    try:
        return _uv("run pytest", project_path, timeout=300)
    except Exception as e:
        return f"Error: {e}"


# =============================================================================
# MoC-DEM Specific Tools
# =============================================================================

@server.tool(annotations={"title": "Read Config", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def read_config() -> str:
    """Return the full MoC-DEM config.json as a formatted string."""
    try:
        return json.dumps(_load_config(), indent=2)
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Read Logbook", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def read_logbook(
    lines: Annotated[int, Field(description="Number of trailing lines to return.", ge=1, le=5000)] = 100,
) -> str:
    """Return the last N lines of Logbook.md. Streams from the end, so it stays
    cheap even when the logbook is large."""
    try:
        logbook = Path(CFG["paths"]["logbook"])
        if not logbook.exists():
            return "Logbook.md not found."
        to_read = lines * 800 + 65536
        with open(logbook, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            start = max(0, size - to_read)
            f.seek(start)
            data = f.read()
        text = data.decode("utf-8", errors="replace")
        return "\n".join(text.splitlines()[-lines:])
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Get Session Brief", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def get_session_brief(
    project: Annotated[str, Field(description="Optional project name (e.g. 'Playman'). When given, returns that project's own SESSION_BRIEF.md instead of the host's. Empty = host.")] = "",
) -> str:
    """
    Return the full contents of SESSION_BRIEF.md -- the current task, last known
    state, and next steps. Read this at the start of every session. If the file
    somehow exceeds the read limit, returns its tail instead.

    Pass `project` to read a sub-project's own SESSION_BRIEF.md instead of the
    host's -- agents working inside a sub-project should use this, not the
    host snapshot (BUG-72/BUG-73).
    """
    try:
        if project:
            proj_dir, err = _resolve_project_dir(project)
            if err:
                return f"Error: {err}"
            brief = proj_dir / "SESSION_BRIEF.md"
            if not brief.exists():
                return (
                    f"'{project}' has no project-local SESSION_BRIEF.md. "
                    f"If it predates BUG-72/BUG-65, re-run init's project-systems "
                    f"scaffold to backfill it, or create one manually."
                )
        else:
            brief = Path(CFG["paths"]["session_brief"])
            if not brief.exists():
                return "SESSION_BRIEF.md not found."
        if _too_big(str(brief)):
            return _tail_file(str(brief), 500)
        return brief.read_text(encoding="utf-8")
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Run mocdem CLI", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True})
def run_mocdem(
    args: Annotated[str, Field(description="Arguments to mocdem, e.g. 'check' or 'status'. Non-interactive commands only.", min_length=1)],
) -> str:
    """
    Run any non-interactive mocdem CLI command (e.g. 'check', 'status', 'verify').
    Prefer this over uv_run for all mocdem commands.
    """
    try:
        matched = is_blacklisted(args)
        if matched:
            return f"Error: Command blocked — matched blacklisted pattern: '{matched}'"
        # BUG-64: shlex.split() in its default posix mode treats backslash as
        # an escape character, silently eating backslashes from Windows path
        # arguments (e.g. C:\MoC-DEM\Projects\Foo -> C:MoC-DEMProjectsFoo).
        # This is a Windows-only environment -- posix=False preserves
        # backslashes literally instead of escape-interpreting them.
        result = subprocess.run(
            [MOCDEM_EXE] + shlex.split(args, posix=False),
            cwd=BASE_DIR, capture_output=True, text=True, timeout=60,
            stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW,
            encoding="utf-8", errors="replace",
            env=_RUN_ENV.copy(),  # BUG-143: mocdem CLI subprocesses (e.g.
            # project_git.py's git/git-filter-repo calls) inherit this
            # process's env with no PATH resolution of their own -- must
            # start from the startdev-equivalent env, not the bare one
            # this MCP server itself was launched with.
        )
        output = result.stdout.strip()
        errors = result.stderr.strip()
        if result.returncode != 0:
            return f"Exit code {result.returncode}.\nOutput: {output}\nError: {errors}"
        return output or "Done (no output)."
    except subprocess.TimeoutExpired:
        return "Error: mocdem command timed out."
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Install Tool (non-interactive)", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True})
def install_tool(
    tool_name: Annotated[str, Field(description="Tool name to install, e.g. 'go', 'node', 'rust'. Always non-interactive (auto-confirms).", min_length=1)],
    show_plan_only: Annotated[bool, Field(description="If True, return the install plan without downloading anything.")] = False,
) -> str:
    """
    Install a tool via mocdem install <tool> --yes (non-interactive, agent-safe).
    Pass show_plan_only=True to preview the install plan without downloading.
    Never blocks on stdin — safe to call from MCP without user present.
    Timeout is 600s to allow large downloads.
    """
    try:
        flag = "--plan" if show_plan_only else "--yes"
        result = subprocess.run(
            [MOCDEM_EXE, "install", tool_name, flag],
            cwd=BASE_DIR, capture_output=True, text=True, timeout=600,
            stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW,
            encoding="utf-8", errors="replace",
            env=_RUN_ENV.copy(),  # BUG-143: see run_mocdem's note
        )
        output = result.stdout.strip()
        errors = result.stderr.strip()
        if result.returncode != 0:
            return f"Exit code {result.returncode}.\nOutput: {output}\nError: {errors}"
        return output or "Done (no output)."
    except subprocess.TimeoutExpired:
        return "Error: install timed out (>600s). The download may still be running — check with get_running_processes."
    except Exception as e:
        return f"Error: {e}"



# =============================================================================
# Bugs Tracking Tools
# =============================================================================

def _load_bugs() -> dict:
    try:
        bugs_path = Path(CFG["paths"]["bugs"])
        if not bugs_path.exists():
            return {"schema_version": 1, "last_updated": "", "bugs": []}
        return json.loads(bugs_path.read_text(encoding="utf-8"))
    except Exception:
        return {"schema_version": 1, "last_updated": "", "bugs": []}


def _save_bugs(data: dict) -> None:
    from datetime import datetime
    data["last_updated"] = datetime.now().strftime("%Y-%m-%d")
    Path(CFG["paths"]["bugs"]).write_text(json.dumps(data, indent=2), encoding="utf-8")


def _next_bug_id(data: dict) -> str:
    max_num = -1
    for b in data.get("bugs", []):
        bid = b.get("id", "")
        if bid.startswith("BUG-"):
            try:
                max_num = max(max_num, int(bid[4:]))
            except ValueError:
                continue
    return f"BUG-{max_num + 1:02d}"


@server.tool(annotations={"title": "List Bugs", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def list_bugs(
    status: Annotated[str, Field(description="Filter: open, fixed, deferred, needs_verification. Empty = all.")] = "",
    severity: Annotated[str, Field(description="Filter: CRITICAL, MEDIUM, LOW. Empty = all.")] = "",
    area: Annotated[str, Field(description="Filter by area, e.g. export, vm, git. Empty = all.")] = "",
    project: Annotated[str, Field(description="Optional project name. When given, lists that project's own bugs instead of root Bugs.json. Empty = host.")] = "",
) -> str:
    """
    List bugs from Bugs.json, optionally filtered by status, severity, and/or area.
    Returns one line per bug: id, severity, area, status, title.
    Use get_bug(id) for the full record including fix_direction.

    Pass `project` to list a sub-project's own bugs instead of the host's
    (BUG-123) -- same convention as heartbeat(project=...).
    """
    try:
        if project:
            proj_dir, err = _resolve_project_dir(project)
            if err:
                return f"Error: {err}"
            argv, cwd, rerr = _resolve_devtools_cmd(proj_dir, "bugs")
            if argv is None:
                return f"'{project}' has no project-local devtools/bugs ({rerr})."
            cmd = argv + ["list"]
            if status:
                cmd += ["--status", status]
            if severity:
                cmd += ["--severity", severity]
            if area:
                cmd += ["--area", area]
            result = subprocess.run(
                cmd, cwd=str(cwd), capture_output=True, text=True, timeout=30,
                stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW,
                encoding="utf-8", errors="replace",
            )
            if result.returncode != 0:
                return f"Error running {project}'s bugs CLI: {result.stderr.strip() or result.stdout.strip()}"
            return result.stdout.strip()

        bugs = _load_bugs().get("bugs", [])
        if status:
            bugs = [b for b in bugs if b.get("status", "").lower() == status.lower()]
        if severity:
            bugs = [b for b in bugs if b.get("severity", "").lower() == severity.lower()]
        if area:
            bugs = [b for b in bugs if b.get("area", "").lower() == area.lower()]
        if not bugs:
            return "No bugs match the given filters."
        lines = [f"{len(bugs)} bug(s):"]
        for b in bugs:
            lines.append(
                f"  {b['id']:<8} [{b.get('severity','?'):<8}] [{b.get('area','?'):<12}] "
                f"({b.get('status','?'):<18}) {b.get('title','')}"
            )
        return "\n".join(lines)
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Get Bug", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def get_bug(
    bug_id: Annotated[str, Field(description="Bug id, e.g. 'BUG-17'.", min_length=1)],
    project: Annotated[str, Field(description="Optional project name. When given, reads from that project's own bugs instead of root Bugs.json. Empty = host.")] = "",
) -> str:
    """Return the full record for a single bug by id (e.g. 'BUG-17').

    Pass `project` to read from a sub-project's own bug tracker instead of
    the host's (BUG-123) -- same convention as heartbeat(project=...).
    """
    try:
        if project:
            proj_dir, err = _resolve_project_dir(project)
            if err:
                return f"Error: {err}"
            argv, cwd, rerr = _resolve_devtools_cmd(proj_dir, "bugs")
            if argv is None:
                return f"'{project}' has no project-local devtools/bugs ({rerr})."
            cmd = argv + ["show", bug_id]
            result = subprocess.run(
                cmd, cwd=str(cwd), capture_output=True, text=True, timeout=30,
                stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW,
                encoding="utf-8", errors="replace",
            )
            if result.returncode != 0:
                return f"Error running {project}'s bugs CLI: {result.stderr.strip() or result.stdout.strip()}"
            return result.stdout.strip()

        for b in _load_bugs().get("bugs", []):
            if b.get("id", "").lower() == bug_id.lower():
                return json.dumps(b, indent=2)
        return f"Error: no bug found with id '{bug_id}'."
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Add Bug", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False})
def add_bug(
    title: Annotated[str, Field(description="Short bug title.", min_length=1)],
    description: Annotated[str, Field(description="What's wrong and how to reproduce.", min_length=1)],
    severity: Annotated[str, Field(description="CRITICAL, MEDIUM, or LOW.")] = "MEDIUM",
    area: Annotated[str, Field(description="Free-text area, e.g. export, vm, manifests.")] = "general",
    fix_direction: Annotated[str, Field(description="Optional pointer at how to fix.")] = "",
    project: Annotated[str, Field(description="Optional project name (e.g. 'Playman'). When given, adds to that project's own bugs.json via its devtools CLI instead of root Bugs.json. Empty = host.")] = "",
) -> str:
    """Add a new bug to Bugs.json. Auto-assigns the next available BUG-NN id.

    Pass `project` to add to a sub-project's own bug tracker instead of the
    host's (BUG-123) -- same convention as heartbeat(project=...).
    """
    try:
        if project:
            proj_dir, err = _resolve_project_dir(project)
            if err:
                return f"Error: {err}"
            argv, cwd, rerr = _resolve_devtools_cmd(proj_dir, "bugs")
            if argv is None:
                return f"'{project}' has no project-local devtools/bugs ({rerr})."
            cmd = argv + ["add", title, "--desc", description, "--severity", severity.upper(), "--area", area]
            result = subprocess.run(
                cmd, cwd=str(cwd), capture_output=True, text=True, timeout=30,
                stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW,
                encoding="utf-8", errors="replace",
            )
            if result.returncode != 0:
                return f"Error running {project}'s bugs CLI: {result.stderr.strip() or result.stdout.strip()}"
            return result.stdout.strip()

        data = _load_bugs()
        new_id = _next_bug_id(data)
        entry = {
            "id": new_id, "title": title,
            "severity": severity.upper(), "tag": severity.upper(),
            "area": area, "status": "open",
            "description": description, "fix_direction": fix_direction,
            "resolve_before": None, "fixed_at": None, "fixed_note": None,
        }
        data.setdefault("bugs", []).append(entry)
        _save_bugs(data)
        return f"Added {new_id}: {title}"
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Mark Bug Fixed", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def mark_bug_fixed(
    bug_id: Annotated[str, Field(description="Bug id, e.g. 'BUG-33'.", min_length=1)],
    note: Annotated[str, Field(description="What was fixed and how it was verified.", min_length=1)],
    project: Annotated[str, Field(description="Optional project name. When given, marks fixed in that project's own bugs.json instead of root Bugs.json. Empty = host.")] = "",
) -> str:
    """
    Mark a bug as fixed, record the verification note and timestamp, and append
    a matching [VERIFY] entry to Logbook.md automatically.

    Pass `project` to mark fixed in a sub-project's own bug tracker instead
    of the host's (BUG-123) -- routes to that project's bugs CLI's
    "mark-fixed" command (unconditional, no test-marker check -- matches
    this tool's own semantics, unlike the CLI's "fix" command which
    enforces a passing @pytest.mark.bug test).
    """
    try:
        if project:
            proj_dir, err = _resolve_project_dir(project)
            if err:
                return f"Error: {err}"
            argv, cwd, rerr = _resolve_devtools_cmd(proj_dir, "bugs")
            if argv is None:
                return f"'{project}' has no project-local devtools/bugs ({rerr})."
            cmd = argv + ["mark-fixed", bug_id, "--note", note]
            result = subprocess.run(
                cmd, cwd=str(cwd), capture_output=True, text=True, timeout=30,
                stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW,
                encoding="utf-8", errors="replace",
            )
            if result.returncode != 0:
                return f"Error running {project}'s bugs CLI: {result.stderr.strip() or result.stdout.strip()}"
            return result.stdout.strip()

        from datetime import datetime
        data = _load_bugs()
        found = next((b for b in data.get("bugs", []) if b.get("id", "").lower() == bug_id.lower()), None)
        if found is None:
            return f"Error: no bug found with id '{bug_id}'. Nothing changed."
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        found["status"] = "fixed"
        found["fixed_at"] = ts
        found["fixed_note"] = note
        _save_bugs(data)
        try:
            logbook = Path(CFG["paths"]["logbook"])
            entry = (
                f"\n---\n## {ts} | bug fix\n### [ACTION]\n"
                f"{found['id']}: {found.get('title','')} -- marked fixed.\n\n"
                f"### [VERIFY]\n{note}\n"
            )
            with open(logbook, "a", encoding="utf-8") as f:
                f.write(entry)
            logged = True
        except Exception:
            logged = False
        suffix = " Logged to Logbook.md." if logged else " (Logbook.md write failed -- log manually.)"
        return f"{found['id']} marked fixed.{suffix}"
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Reopen / Re-status Bug", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def reopen_bug(
    bug_id: Annotated[str, Field(description="Bug id, e.g. 'BUG-13'.", min_length=1)],
    status: Annotated[str, Field(description="Target status: open, deferred, or needs_verification.")] = "open",
    note: Annotated[str, Field(description="Optional reason; appended to history and logged.")] = "",
    project: Annotated[str, Field(description="Optional project name. When given, reopens in that project's own bugs.json instead of root Bugs.json. Empty = host.")] = "",
) -> str:
    """
    Move a bug back to an active status without hand-editing Bugs.json. The
    counterpart to mark_bug_fixed -- catches the failure mode where a bug is
    marked fixed but the fix was never actually tested/committed.

    status must be one of: open, deferred, needs_verification. To mark a bug
    fixed, use mark_bug_fixed instead.

    Pass `project` to reopen in a sub-project's own bug tracker instead of
    the host's (BUG-123) -- same convention as heartbeat(project=...).
    """
    try:
        from datetime import datetime
        valid = {"open", "deferred", "needs_verification"}
        status = status.lower()
        if status not in valid:
            return (
                f"Error: invalid status '{status}'. Use one of: {', '.join(sorted(valid))}. "
                f"To mark a bug fixed, use mark_bug_fixed instead."
            )

        if project:
            proj_dir, err = _resolve_project_dir(project)
            if err:
                return f"Error: {err}"
            argv, cwd, rerr = _resolve_devtools_cmd(proj_dir, "bugs")
            if argv is None:
                return f"'{project}' has no project-local devtools/bugs ({rerr})."
            cmd = argv + ["reopen", bug_id, "--status", status]
            if note:
                cmd += ["--note", note]
            result = subprocess.run(
                cmd, cwd=str(cwd), capture_output=True, text=True, timeout=30,
                stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW,
                encoding="utf-8", errors="replace",
            )
            if result.returncode != 0:
                return f"Error running {project}'s bugs CLI: {result.stderr.strip() or result.stdout.strip()}"
            return result.stdout.strip()

        data = _load_bugs()
        found = next((b for b in data.get("bugs", []) if b.get("id", "").lower() == bug_id.lower()), None)
        if found is None:
            return f"Error: no bug found with id '{bug_id}'. Nothing changed."
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        prev = found.get("status", "?")
        found["status"] = status
        found["fixed_at"] = None
        if note:
            existing = found.get("fixed_note") or ""
            found["fixed_note"] = (existing + f"\n[{ts}] reopened ({prev}->{status}): {note}").strip()
        _save_bugs(data)
        try:
            logbook = Path(CFG["paths"]["logbook"])
            entry = (
                f"\n---\n## {ts} | bug reopen\n### [ACTION]\n"
                f"{found['id']}: {found.get('title','')} -- status {prev} -> {status}.\n"
                + (f"\n### [NOTE]\n{note}\n" if note else "")
            )
            with open(logbook, "a", encoding="utf-8") as f:
                f.write(entry)
            logged = True
        except Exception:
            logged = False
        suffix = " Logged to Logbook.md." if logged else " (Logbook.md write failed -- log manually.)"
        return f"{found['id']} status set to '{status}' (was '{prev}').{suffix}"
    except Exception as e:
        return f"Error: {e}"


# =============================================================================
# Session State & Interruption Recovery Tools
# =============================================================================

@server.tool(annotations={"title": "Write Session Heartbeat", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False})
def heartbeat(
    action: Annotated[str, Field(description="What was just completed.", min_length=1)],
    pending: Annotated[list[str], Field(description="Ordered list of next actions still to do.")],
    current_file: Annotated[str, Field(description="File being worked on, if any.")] = "",
    current_line: Annotated[int, Field(description="Line number in current_file, or -1 if unknown.")] = -1,
    context: Annotated[Optional[dict], Field(description="Extra key-value pairs relevant to resuming.")] = None,
    project: Annotated[str, Field(description="Optional project name (e.g. 'Playman'). When given, beats that project's own heartbeat.json via its devtools CLI instead of the host session state. Empty = host. Note: context is not supported in project mode (the project devtools CLI has no --context flag).")] = "",
) -> str:
    """
    Write a session heartbeat -- a lightweight state snapshot updated every 3-5
    meaningful actions. Enables smooth recovery if the session is interrupted.
    Call frequently during long tasks; it costs almost nothing.

    Pass `project` to beat a sub-project's own heartbeat.json (via its
    devtools CLI) instead of the host session state -- agents working inside
    a sub-project should use this (BUG-72/BUG-73).
    """
    try:
        if project:
            proj_dir, err = _resolve_project_dir(project)
            if err:
                return f"Error: {err}"
            argv, cwd, rerr = _resolve_devtools_cmd(proj_dir, "heartbeat")
            if argv is None:
                return (
                    f"'{project}' has no project-local devtools/heartbeat ({rerr}). "
                    f"If it predates BUG-65, re-run init's project-systems scaffold."
                )
            cmd = argv + ["beat", action]
            for p in pending:
                cmd += ["--pending", p]
            if current_file:
                cmd += ["--file", current_file]
            if current_line != -1:
                cmd += ["--line", str(current_line)]
            result = subprocess.run(
                cmd, cwd=str(cwd), capture_output=True, text=True, timeout=30,
                stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW,
                encoding="utf-8", errors="replace",
            )
            if result.returncode != 0:
                return f"Error running {project}'s heartbeat CLI: {result.stderr.strip() or result.stdout.strip()}"
            return result.stdout.strip()

        from datetime import datetime
        sessions_dir = Path(CFG["paths"]["sessions"])
        sessions_dir.mkdir(parents=True, exist_ok=True)
        state_path = sessions_dir / "session_state.json"
        state = {
            "status": "active",
            "updated_at": datetime.now().isoformat(),
            "last_completed_action": action,
            "pending_actions": pending,
            "current_file": current_file,
            "current_line": current_line,
            "context": context,
            "verified_state": {},
        }
        if state_path.exists():
            try:
                prev = json.loads(state_path.read_text(encoding="utf-8"))
                state["verified_state"] = prev.get("verified_state", {})
            except Exception:
                pass
        state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")
        return f"Heartbeat recorded: {action}"
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "End Session", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def session_end(
    summary: Annotated[str, Field(description="Optional one-line summary of what was accomplished.")] = "",
    project: Annotated[str, Field(description="Optional project name (e.g. 'Playman'). When given, ends that project's own heartbeat session via its devtools CLI instead of the host session state. Empty = host.")] = "",
) -> str:
    """
    Mark the session as cleanly ended. Clears the interrupted flag so the next
    session starts fresh without an interruption warning.

    Pass `project` to cleanly end a sub-project's own heartbeat (BUG-89) --
    agents working inside a sub-project should use this, not the host version,
    same convention as heartbeat(project=...) (BUG-72/BUG-73).
    """
    try:
        if project:
            proj_dir, err = _resolve_project_dir(project)
            if err:
                return f"Error: {err}"
            argv, cwd, rerr = _resolve_devtools_cmd(proj_dir, "heartbeat")
            if argv is None:
                return (
                    f"'{project}' has no project-local devtools/heartbeat ({rerr}). "
                    f"If it predates BUG-65, re-run init's project-systems scaffold."
                )
            cmd = argv + ["end"]
            if summary:
                cmd += ["--summary", summary]
            result = subprocess.run(
                cmd, cwd=str(cwd), capture_output=True, text=True, timeout=30,
                stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW,
                encoding="utf-8", errors="replace",
            )
            if result.returncode != 0:
                return f"Error ending {project}'s session: {result.stderr.strip() or result.stdout.strip()}"
            return result.stdout.strip()

        from datetime import datetime
        sessions_dir = Path(CFG["paths"]["sessions"])
        state_path = sessions_dir / "session_state.json"
        state = {
            "status": "clean",
            "ended_at": datetime.now().isoformat(),
            "summary": summary,
            "pending_actions": [],
            "last_completed_action": "",
            "current_file": "",
            "current_line": -1,
            "context": {},
            "verified_state": {},
        }
        if state_path.exists():
            try:
                prev = json.loads(state_path.read_text(encoding="utf-8"))
                state["verified_state"] = prev.get("verified_state", {})
            except Exception:
                pass
        state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")
        return f"Session ended cleanly. Summary: {summary or '(none provided)'}"
    except Exception as e:
        return f"Error: {e}"


def _get_last_session() -> str:
    sessions_dir = Path(CFG["paths"]["sessions"])
    state_path = sessions_dir / "session_state.json"
    if not state_path.exists():
        return "No session state found. This is a fresh start."
    state = json.loads(state_path.read_text(encoding="utf-8"))
    status = state.get("status", "unknown")
    if status == "clean":
        return (
            f"Last session ended cleanly at {state.get('ended_at', 'unknown time')}.\n"
            f"Summary: {state.get('summary', 'no summary')}"
        )
    if status == "active":
        updated = state.get("updated_at", "unknown time")
        last_action = state.get("last_completed_action", "unknown")
        pending = state.get("pending_actions", [])
        current_file = state.get("current_file", "")
        current_line = state.get("current_line", -1)
        context = state.get("context", {})
        verified = state.get("verified_state", {})
        lines = [
            "INTERRUPTED SESSION DETECTED",
            f"Last heartbeat : {updated}",
            f"Last action    : {last_action}",
        ]
        if current_file:
            loc = current_file + (f" line {current_line}" if current_line > 0 else "")
            lines.append(f"Was working on : {loc}")
        if pending:
            lines.append("Pending actions:")
            for i, p in enumerate(pending, 1):
                lines.append(f"  {i}. {p}")
        if context:
            lines.append("Context:")
            for k, v in context.items():
                lines.append(f"  {k}: {v}")
        check_time = verified.get("last_check_time", "")
        check_passed = verified.get("last_check_passed", False)
        trust_until = verified.get("trust_until", "")
        if check_passed and trust_until:
            from datetime import datetime
            try:
                if datetime.now().isoformat() < trust_until:
                    lines.append(
                        f"\nSKIP RE-VERIFICATION: mocdem check passed at {check_time} "
                        f"and is trusted until {trust_until}. Proceed directly to pending actions."
                    )
                else:
                    lines.append(f"\nTrust window expired (was valid until {trust_until}). Run mocdem check.")
            except Exception:
                pass
        return "\n".join(lines)
    return f"Session state status: {status}\n{json.dumps(state, indent=2)}"


@server.tool(annotations={"title": "Get Last Session", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def get_last_session(
    project: Annotated[str, Field(description="Optional project name (e.g. 'Playman'). When given, reports that project's own heartbeat status (active/interrupted vs. clean) instead of the host session state. Empty = host.")] = "",
) -> str:
    """
    Return the last session state -- interrupted or clean. Called automatically
    by orient() when an interruption is detected; call directly to inspect
    session state without a full orient.

    Pass `project` to check a sub-project's own heartbeat.json directly (BUG-89)
    instead of the host's session_state.json -- same convention as
    heartbeat(project=...) and session_end(project=...).
    """
    try:
        if project:
            proj_dir, err = _resolve_project_dir(project)
            if err:
                return f"Error: {err}"
            hb_path = proj_dir / "heartbeat.json"
            if not hb_path.exists():
                return f"No heartbeat.json found for '{project}'. This is a fresh start."
            try:
                hb = json.loads(hb_path.read_text(encoding="utf-8"))
            except Exception as e:
                return f"Error: could not parse {project}'s heartbeat.json: {e}"
            status = hb.get("status", "active")
            if status == "clean":
                return (
                    f"{project}: last session ended cleanly at {hb.get('updated_at', 'unknown time')}.\n"
                    f"Summary: {hb.get('summary', 'no summary')}"
                )
            lines = [
                f"{project}: INTERRUPTED SESSION DETECTED (or predates status tracking)",
                f"Last heartbeat : {hb.get('updated_at', 'unknown time')}",
                f"Last action    : {hb.get('action', 'unknown')}",
            ]
            current_file = hb.get("current_file", "")
            current_line = hb.get("current_line", -1)
            if current_file:
                loc = current_file + (f" line {current_line}" if current_line and current_line > 0 else "")
                lines.append(f"Was working on : {loc}")
            pending = hb.get("pending", [])
            if pending:
                lines.append("Pending actions:")
                for i, p in enumerate(pending, 1):
                    lines.append(f"  {i}. {p}")
            context = hb.get("context", {})
            if context:
                lines.append("Context:")
                for k, v in context.items():
                    lines.append(f"  {k}: {v}")
            return "\n".join(lines)

        return _get_last_session()
    except Exception as e:
        return f"Error: {e}"


# =============================================================================
# Advanced Navigation & Context Tools
# =============================================================================

@server.tool(annotations={"title": "View File Range", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def view_file_range(
    file_path: _File,
    start_line: Annotated[int, Field(description="1-based first line to read.", ge=1)],
    end_line: Annotated[int, Field(description="1-based last line (inclusive). Use -1 to read to end of file.", ge=-1)],
) -> str:
    """
    Read a specific line range from a file (1-based, inclusive).
    Use instead of read_file when working with large files. end_line=-1 reads
    to end of file. For a file over the read limit with end_line=-1, falls back
    to the file's tail rather than loading the whole thing.
    """
    try:
        safe = jail(file_path)
        _lock = _find_project_lock(safe)
        if _lock:
            return _project_lock_denial(safe, _lock)
        if _too_big(safe) and end_line == -1:
            return _tail_file(file_path, 500)
        lines = Path(safe).read_text(encoding="utf-8").splitlines()
        total = len(lines)
        start = max(0, start_line - 1)
        end = total if end_line == -1 else min(end_line, total)
        if start >= total:
            return f"Error: start_line={start_line} exceeds file length ({total} lines)."
        selected = lines[start:end]
        numbered = [f"{start + i + 1}\t{line}" for i, line in enumerate(selected)]
        return "\n".join(numbered)
    except PermissionError as e:
        return f"Error: {e}"
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Append to File", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False})
def append_to_file(
    file_path: _File,
    content: Annotated[str, Field(description="Content to append. A trailing newline is added if missing.")],
) -> str:
    """
    Append content to the end of a file without reading or rewriting it.
    Safer than write_file for logs, journals, and append-only files like Logbook.md.
    """
    try:
        safe = jail(file_path)
        if _is_jail_write(safe):
            _log_jail_write_attempt(file_path)
            return (
                "Error: Writes to jail.json are unconditionally blocked. "
                "Edit jail.json manually: attrib -R, edit, attrib +R."
            )
        if _is_root_of_trust(safe):
            return (
                "Error: Root-of-trust files cannot be written by any agent. "
                "Modify manually from an elevated terminal: attrib -R, edit, attrib +R."
            )
        _lock = _find_project_lock(safe)
        if _lock:
            return _project_lock_denial(safe, _lock)
        _cross = _find_cross_project_denial(safe)
        if _cross:
            return _cross
        if not content.endswith("\n"):
            content += "\n"
        with open(safe, "a", encoding="utf-8") as f:
            f.write(content)
        return f"Appended to {safe} successfully."
    except PermissionError as e:
        return f"Error: {e}"
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Reload Config", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def reload_config() -> str:
    """
    Reload config.json from disk and return key values. Note: module-level
    constants (BASE_DIR, GIT_EXE, etc.) are set at startup and won't change --
    only tools that call _load_config() directly will see updates.
    """
    try:
        cfg = _load_config()
        projects = cfg.get("projects", {}).get("active", [])
        return (
            f"Config reloaded.\n"
            f"Root: {cfg['paths']['root']}\n"
            f"Version: {cfg['meta']['version']}\n"
            f"Active projects: {', '.join(projects) if projects else 'none'}"
        )
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Get Directory Tree", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def get_tree() -> str:
    """
    Return the current contents of TREE.md -- the live directory map maintained
    by the filesystem watcher. Never read or write TREE.md directly -- use this
    tool or run 'mocdem map' to refresh. Refuses an over-limit TREE.md (a sign
    it has bloated; check fs.skip_contents config).
    """
    try:
        tree_path = Path(CFG["paths"]["tree"])
        if not tree_path.exists():
            return "TREE.md not found. Run 'mocdem map' to generate it."
        if _too_big(str(tree_path)):
            return (
                f"Error: TREE.md is over the {MAX_READ_BYTES/1_000_000:.0f} MB read limit. "
                f"It may have bloated -- check fs.skip_contents config and run 'mocdem map'. "
                f"Use tail_file to peek."
            )
        return tree_path.read_text(encoding="utf-8")
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Context Pack (multi-file read)", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def context_pack(
    file_paths: Annotated[list[str], Field(description="List of file paths (absolute, or relative to base_dir) to read together.")],
) -> str:
    """
    Read multiple files in one call and return them concatenated with headers.
    Use at session start or before a coding task instead of multiple read_file
    calls. Skips unreadable or over-limit files with a note rather than failing.
    """
    try:
        sections = []
        for path in file_paths:
            try:
                safe = jail(path)
                _lock = _find_project_lock(safe)
                if _lock:
                    return _project_lock_denial(safe, _lock)
                if _too_big(safe):
                    sections.append(f"=== {path} ===\n[SKIPPED: file over read limit -- use tail_file]")
                    continue
                content = Path(safe).read_text(encoding="utf-8")
                sections.append(f"=== {path} ({len(content.splitlines())} lines) ===\n{content}")
            except PermissionError:
                sections.append(f"=== {path} ===\n[SKIPPED: permission denied]")
            except FileNotFoundError:
                sections.append(f"=== {path} ===\n[SKIPPED: file not found]")
            except Exception as e:
                sections.append(f"=== {path} ===\n[SKIPPED: {e}]")
        return "\n\n".join(sections) if sections else "No files read."
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Patch File (atomic multi-edit)", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False})
def patch_file(
    file_path: _File,
    patches: Annotated[list[dict], Field(description="List of {'old_str': ..., 'new_str': ...} patches. Each old_str must be unique in the file.")],
) -> str:
    """
    Apply multiple str_replace patches to a file atomically in one call.
    All patches are validated before any are applied -- if any fail, none are.
    Use instead of multiple sequential str_replace calls for complex edits.
    """
    try:
        safe = jail(file_path)
        if _is_jail_write(safe):
            _log_jail_write_attempt(file_path)
            return "Error: Writes to jail.json are unconditionally blocked."
        if _is_root_of_trust(safe):
            return "Error: Root-of-trust files cannot be written by any agent."
        _lock = _find_project_lock(safe)
        if _lock:
            return _project_lock_denial(safe, _lock)
        _cross = _find_cross_project_denial(safe)
        if _cross:
            return _cross
        content = Path(safe).read_text(encoding="utf-8")
        errors = []
        for i, patch in enumerate(patches):
            old_str = patch.get("old_str", "")
            count = content.count(old_str)
            if count == 0:
                errors.append(f"Patch {i+1}: old_str not found.")
            elif count > 1:
                errors.append(f"Patch {i+1}: old_str found {count} times — must be unique.")
        if errors:
            return "Validation failed — no changes applied:\n" + "\n".join(errors)
        results = []
        for i, patch in enumerate(patches):
            old_str = patch.get("old_str", "")
            new_str = patch.get("new_str", "")
            content = content.replace(old_str, new_str, 1)
            results.append(f"Patch {i+1}: -{len(old_str.splitlines())} lines +{len(new_str.splitlines())} lines")
        Path(safe).write_text(content, encoding="utf-8")
        return f"Applied {len(patches)} patch(es) to {safe}:\n" + "\n".join(results)
    except PermissionError as e:
        return f"Error: {e}"
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Search and Replace (env-wide)", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False})
def search_and_replace(
    directory: _Dir,
    file_pattern: Annotated[str, Field(description="Filename glob, e.g. '*.py'.", min_length=1)],
    old_str: Annotated[str, Field(description="Text to find. Files where it appears more than once are skipped.", min_length=1)],
    new_str: Annotated[str, Field(description="Replacement text.")] = "",
) -> str:
    """
    Find all files matching a pattern in a directory and replace old_str with
    new_str in each. Use for env-wide fixes like hardcoded paths or renamed
    symbols. Skips files where old_str is absent, ambiguous, or protected.
    """
    try:
        safe = jail(directory)
        _lock = _find_project_lock(safe)
        if _lock:
            return _project_lock_denial(safe, _lock)
        _cross = _find_cross_project_denial(safe)
        if _cross:
            return _cross
        skip_dirs = set(CFG.get("fs", {}).get("skip_dirs", []))
        results = []
        changed = skipped = 0
        for root, dirs, files in os.walk(safe):
            dirs[:] = [d for d in dirs if not d.startswith(".") and d not in skip_dirs]
            for fname in files:
                if not fnmatch.fnmatch(fname, file_pattern):
                    continue
                full = os.path.join(root, fname)
                if _is_root_of_trust(full) or _is_jail_write(full):
                    results.append(f"SKIP (protected): {full}")
                    skipped += 1
                    continue
                try:
                    content = Path(full).read_text(encoding="utf-8", errors="ignore")
                    count = content.count(old_str)
                    if count == 0:
                        continue
                    if count > 1:
                        results.append(f"SKIP (ambiguous, {count} matches): {full}")
                        skipped += 1
                        continue
                    Path(full).write_text(content.replace(old_str, new_str, 1), encoding="utf-8")
                    results.append(f"CHANGED: {full}")
                    changed += 1
                except Exception as e:
                    results.append(f"ERROR ({e}): {full}")
                    skipped += 1
        summary = f"Changed: {changed} file(s). Skipped: {skipped} file(s)."
        return summary + "\n" + "\n".join(results) if results else summary
    except PermissionError as e:
        return f"Error: {e}"
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Diff Two Files", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def diff_files(
    file_a: Annotated[str, Field(description="First file path, inside the jail.", min_length=1)],
    file_b: Annotated[str, Field(description="Second file path, inside the jail.", min_length=1)],
) -> str:
    """
    Compare two files and return a unified diff. Cheaper than reading both files
    in full when you only need to see what changed.
    """
    try:
        import difflib
        safe_a = jail(file_a)
        safe_b = jail(file_b)
        _lock_a = _find_project_lock(safe_a)
        _lock_b = _find_project_lock(safe_b)
        if _lock_a:
            return _project_lock_denial(safe_a, _lock_a)
        if _lock_b:
            return _project_lock_denial(safe_b, _lock_b)
        lines_a = Path(safe_a).read_text(encoding="utf-8").splitlines(keepends=True)
        lines_b = Path(safe_b).read_text(encoding="utf-8").splitlines(keepends=True)
        diff = list(difflib.unified_diff(lines_a, lines_b, fromfile=file_a, tofile=file_b, lineterm=""))
        if not diff:
            return "Files are identical."
        return "\n".join(diff)
    except PermissionError as e:
        return f"Error: {e}"
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Summarize Logbook", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
def summarize_logbook(
    since_date: Annotated[str, Field(description="Optional YYYY-MM-DD filter, e.g. '2026-06-15'.")] = "",
) -> str:
    """
    Return a compressed digest of Logbook.md grouped by entry type. Returns
    counts and the last 3 entries per tag ([ACTION], [WARN], [ELEVATED],
    [LEARN], [CONCEPT], [NEXT]). Much cheaper than read_logbook for an overview.
    """
    try:
        logbook = Path(CFG["paths"]["logbook"])
        if not logbook.exists():
            return "Logbook.md not found."
        content = logbook.read_text(encoding="utf-8")
        sections = content.split("---")
        from collections import defaultdict
        buckets: dict[str, list[str]] = defaultdict(list)
        for section in sections:
            section = section.strip()
            if not section:
                continue
            if since_date and since_date not in section:
                import re
                dates = re.findall(r"\d{4}-\d{2}-\d{2}", section)
                if not dates or max(dates) < since_date:
                    continue
            for tag in ["ACTION", "WARN", "ELEVATED", "LEARN", "CONCEPT", "NEXT"]:
                if f"[{tag}]" in section:
                    buckets[tag].append(section)
                    break
            else:
                buckets["OTHER"].append(section)
        lines = []
        for tag, entries in buckets.items():
            last3 = entries[-3:]
            lines.append(f"[{tag}] — {len(entries)} entries. Last {len(last3)}:")
            for e in last3:
                summary = next((l.strip() for l in e.splitlines() if l.strip() and not l.startswith("#")), "")
                lines.append(f"  • {summary[:120]}")
        return "\n".join(lines) if lines else "No matching logbook entries."
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Run Roadmap Step", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True})
async def run_step(
    step_file_path: Annotated[str, Field(description="Path to the roadmap step file, inside the jail.", min_length=1)],
    ctx: Context,
    dry_run: Annotated[bool, Field(description="If true, show what would run without executing.")] = False,
) -> str:
    """
    Parse and execute a roadmap step file. Extracts unchecked items (- [ ]),
    runs each that is a mocdem command, and reports pass/fail per item. Ticks
    passing items in the file automatically. dry_run shows what would run.
    Non-mocdem checklist items are reported as MANUAL rather than skipped.
    """
    try:
        safe = jail(step_file_path)
        _lock = _find_project_lock(safe)
        if _lock:
            return _project_lock_denial(safe, _lock)
        content = Path(safe).read_text(encoding="utf-8")
        lines = content.splitlines()
        import re
        todo_pattern = re.compile(r"^(\s*)-\s*\[\s*\]\s*`?([^`\n]+)`?")
        results = []
        updated_lines = list(lines)
        todo_items = [(i, m) for i, line in enumerate(lines) if (m := todo_pattern.match(line))]
        for n, (i, match) in enumerate(todo_items):
            indent = match.group(1)
            item = match.group(2).strip()
            await ctx.report_progress(progress=n, total=len(todo_items), message=item[:60])
            if not item.startswith("mocdem "):
                results.append(f"MANUAL (tick when done): {item}")
                continue
            args = item[len("mocdem "):].strip()
            if dry_run:
                results.append(f"WOULD RUN: {item}")
                continue
            try:
                # BUG-64: see note in run_mocdem -- posix=False preserves
                # backslashes in Windows path arguments.
                result = subprocess.run(
                    [MOCDEM_EXE] + shlex.split(args, posix=False),
                    cwd=BASE_DIR, capture_output=True, text=True, timeout=60,
                    stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW,
                    encoding="utf-8", errors="replace",
                    env=_RUN_ENV.copy(),  # BUG-143: see run_mocdem's note
                )
                if result.returncode == 0:
                    updated_lines[i] = f"{indent}- [x] {item}"
                    results.append(f"PASS: {item}")
                else:
                    results.append(f"FAIL (exit {result.returncode}): {item}\n  {result.stderr.strip()[:200]}")
            except subprocess.TimeoutExpired:
                results.append(f"TIMEOUT: {item}")
            except Exception as e:
                results.append(f"ERROR: {item} — {e}")
        if not dry_run and any("PASS" in r for r in results):
            Path(safe).write_text("\n".join(updated_lines), encoding="utf-8")
        summary = f"Step: {step_file_path}\n"
        summary += f"{'DRY RUN — ' if dry_run else ''}Items processed: {len(results)}\n"
        summary += "\n".join(results)
        return summary
    except PermissionError as e:
        return f"Error: {e}"
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "Orient (session start snapshot)", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True})
async def orient(
    ctx: Context,
    sections: Annotated[Optional[list[str]], Field(description="Optional subset: identity, rules, brief, health, projects, tree, paths. Empty = everything.")] = None,
    project: Annotated[str, Field(description="Optional project name (e.g. 'Playman'). When given, returns that project's own orientation snapshot (its SESSION_BRIEF.md + heartbeat.json + devtools status) instead of the host snapshot. Empty = host. `sections` is ignored in project mode.")] = "",
) -> str:
    """
    Full orientation snapshot for session start. Call this FIRST every session.
    Returns: what MoC-DEM is, agent rules, current state, health, layout, and
    key paths. Pass `sections` to request only specific parts.

    Pass `project` instead to orient to a sub-project's own state (BUG-73) --
    use this when you are about to work inside a sub-project, so you read and
    later update that project's SESSION_BRIEF.md/heartbeat.json, not the host's.
    """
    try:
        if project:
            proj_dir, err = _resolve_project_dir(project)
            if err:
                return f"Error: {err}"

            parts = [f"=== PROJECT ORIENTATION: {project} ===\nPath: {proj_dir}"]

            brief_path = proj_dir / "SESSION_BRIEF.md"
            if brief_path.exists():
                brief_text = brief_path.read_text(encoding="utf-8") if not _too_big(str(brief_path)) else _tail_file(str(brief_path), 500)
                parts.append(f"=== SESSION BRIEF ({project}) ===\n{brief_text}")
            else:
                parts.append(f"=== SESSION BRIEF ({project}) ===\nNo project-local SESSION_BRIEF.md found.")

            hb_path = proj_dir / "heartbeat.json"
            if hb_path.exists():
                try:
                    hb = json.loads(hb_path.read_text(encoding="utf-8"))
                    # BUG-89: status is new -- projects scaffolded before this
                    # field existed have no "status" key. Treat that as "active"
                    # (i.e. unknown/possibly-interrupted) rather than silently
                    # assuming clean, since silently assuming clean is the
                    # unsafe direction for an interruption-detection feature.
                    hb_status = hb.get("status", "active")
                    if hb_status == "clean":
                        status_line = "CLEAN (last session ended properly)"
                    else:
                        status_line = (
                            "ACTIVE -- no clean session_end recorded since this beat; "
                            "INTERRUPTED SESSION DETECTED (or this project predates "
                            "status tracking)"
                        )
                    parts.append(
                        f"=== HEARTBEAT ({project}) ===\n"
                        f"Last beat : {hb.get('updated_at', 'unknown')}\n"
                        f"Status    : {status_line}\n"
                        f"Action    : {hb.get('action', '')}\n"
                        f"Pending   : {hb.get('pending', [])}"
                    )
                except Exception:
                    parts.append(f"=== HEARTBEAT ({project}) ===\n[could not parse heartbeat.json]")
            else:
                parts.append(f"=== HEARTBEAT ({project}) ===\nNo heartbeat.json found.")

            # BUG-80: devtools may be scaffolded in Python (cli.py) or JS/TS
            # (cli.js) depending on the project's language -- check both so
            # JS/TS projects aren't misreported as missing devtools.
            has_bugs = (
                (proj_dir / "src" / "devtools" / "bugs" / "cli.py").exists()
                or (proj_dir / "src" / "devtools" / "bugs" / "cli.js").exists()
            )
            has_heartbeat_cli = (
                (proj_dir / "src" / "devtools" / "heartbeat" / "cli.py").exists()
                or (proj_dir / "src" / "devtools" / "heartbeat" / "cli.js").exists()
            )
            bugs_json = proj_dir / "bugs.json"
            parts.append(
                f"=== DEVTOOLS ({project}) ===\n"
                f"Bug tracker code present : {'yes' if has_bugs else 'NO -- predates BUG-65 scaffold'}\n"
                f"Heartbeat code present   : {'yes' if has_heartbeat_cli else 'NO -- predates BUG-65 scaffold'}\n"
                f"bugs.json present        : {'yes' if bugs_json.exists() else 'NO'}\n"
                f"\nUse get_session_brief(project=\"{project}\") / heartbeat(project=\"{project}\") "
                f"for live reads/writes to this project from here on -- not the host versions."
            )
            return "\n\n".join(parts)

        cfg = _load_config()
        ai_ctx = cfg.get("ai_context", {})
        want = set(sections) if sections else {
            "identity", "rules", "brief", "health", "projects", "tree", "paths"
        }
        parts = []
        try:
            state_path = Path(cfg["paths"]["sessions"]) / "session_state.json"
            if state_path.exists():
                state = json.loads(state_path.read_text(encoding="utf-8"))
                if state.get("status") == "active":
                    parts.insert(0, f"=== INTERRUPTED SESSION ===\n{_get_last_session()}")
        except Exception:
            pass

        if "identity" in want:
            parts.append(
                f"=== ENVIRONMENT IDENTITY ===\n"
                f"{ai_ctx.get('description', 'MoC-DEM development environment.')}\n\n"
                f"Root     : {cfg['paths']['root']}\n"
                f"Version  : {cfg['meta']['version']}\n"
                f"Jail     : {cfg['jail']['path']}\n"
                f"CLI      : {cfg['paths']['cli']}\n\n"
                f"Architecture:\n"
                f"- Fully portable — all paths resolve from MOC_DEM_ROOT via config.json\n"
                f"- Agnostic — no hardcoded tool knowledge; everything learned via manifests\n"
                f"- Jailed — all file/terminal access restricted to base_dir in jail.json\n"
                f"- Config-driven — config.json is the single source of truth for all paths and rules\n"
                f"- LLM-assisted — mocdem learn generates manifests; mocdem teach explains commands"
            )

        if "rules" in want:
            rules = ai_ctx.get("agent_rules", [])
            seq = ai_ctx.get("orientation_sequence", [])
            rule_text = "\n".join(f"  {i+1}. {r}" for i, r in enumerate(rules))
            seq_text = "\n".join(f"  {i+1}. {s}" for i, s in enumerate(seq))
            parts.append(f"=== AGENT RULES ===\n{rule_text}\n\n=== ORIENTATION SEQUENCE ===\n{seq_text}")

        if "brief" in want:
            brief_path = Path(cfg["paths"]["session_brief"])
            if brief_path.exists():
                parts.append("=== SESSION BRIEF ===\n" + brief_path.read_text(encoding="utf-8"))
            else:
                parts.append("=== SESSION BRIEF ===\nNot found.")

        if "health" in want:
            await ctx.info("Running mocdem check")
            try:
                from datetime import datetime, timedelta
                result = subprocess.run(
                    [MOCDEM_EXE, "check"], cwd=BASE_DIR,
                    capture_output=True, text=True, timeout=30,
                    stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW,
                    encoding="utf-8", errors="replace",
                    env=_RUN_ENV.copy(),  # BUG-143: see run_mocdem's note
                )
                check_output = result.stdout.strip() or result.stderr.strip() or "No output."
                check_passed = result.returncode == 0
                parts.append("=== HEALTH CHECK ===\n" + check_output)
                state_path = Path(cfg["paths"]["sessions"]) / "session_state.json"
                if state_path.exists():
                    try:
                        state = json.loads(state_path.read_text(encoding="utf-8"))
                        now = datetime.now()
                        state["verified_state"] = {
                            "last_check_passed": check_passed,
                            "last_check_time": now.isoformat(),
                            "trust_until": (now + timedelta(hours=8)).isoformat(),
                        }
                        state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")
                    except Exception:
                        pass
            except Exception as e:
                parts.append(f"=== HEALTH CHECK ===\nFailed: {e}")

        if "projects" in want:
            active = cfg.get("projects", {}).get("active", [])
            user = cfg.get("projects", {}).get("user", [])
            archived = cfg.get("projects", {}).get("archived", [])
            missing_devtools = []
            for name in active:
                proj_dir = Path(PROJECTS_DIR) / name
                if not proj_dir.is_dir():
                    continue
                has_brief = (proj_dir / "SESSION_BRIEF.md").exists()
                has_heartbeat = (proj_dir / "heartbeat.json").exists()
                if not (has_brief and has_heartbeat):
                    missing_devtools.append(name)
            projects_text = (
                f"=== PROJECTS ===\n"
                f"Active (scaffold): {', '.join(active) if active else 'none'}\n"
                f"User: {', '.join(user) if user else 'none'}\n"
                f"Archived: {len(archived)} zip(s)"
            )
            if missing_devtools:
                projects_text += (
                    f"\nMissing SESSION_BRIEF.md/heartbeat.json: {', '.join(missing_devtools)} "
                    f"(predate BUG-72 scaffold automation -- backfill or accept as host-tracked)"
                )
            parts.append(projects_text)

        if "tree" in want:
            tree_path = Path(cfg["paths"]["tree"])
            if tree_path.exists():
                if _too_big(str(tree_path)):
                    parts.append("=== DIRECTORY TREE ===\n[SKIPPED: TREE.md over read limit -- run 'mocdem map' / check fs.skip_contents]")
                else:
                    parts.append("=== DIRECTORY TREE ===\n" + tree_path.read_text(encoding="utf-8"))

        if "paths" in want:
            paths = cfg.get("paths", {})
            key_paths = ["root", "tools", "projects", "cli", "secrets",
                         "logs", "logbook", "session_brief", "tree", "temp"]
            parts.append("=== KEY PATHS ===\n" + "\n".join(f"  {k}: {paths[k]}" for k in key_paths if k in paths))

        return "\n\n".join(parts) if parts else "No sections selected."
    except Exception as e:
        return f"Error: {e}"


# =============================================================================
# GUI Automation Tools
# =============================================================================
#
# Thin wrappers over `mocdem gui ...`. The CLI (gui.py) owns all of the
# automation logic, the jail check (a window's backing exe must live inside
# the jail root), and Logbook logging. These tools shell out to it so there
# is one source of truth -- the MCP layer is a pure adapter and never imports
# pywinauto itself.
#
# Agnostic: these primitives know nothing about any specific application.
# focus/click/type/set-field/find-window are generic. For a specific app's
# multi-step setup, an agent composes these; no per-app tool ships here. For
# visual verification after an action, use the existing `screenshot` tool.

def _run_gui(subargs: list[str]) -> str:
    """Run `mocdem gui <subargs>` and return combined output."""
    try:
        result = subprocess.run(
            [MOCDEM_EXE, "gui"] + subargs,
            cwd=BASE_DIR, capture_output=True, text=True, timeout=60,
            stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW,
            encoding="utf-8", errors="replace",
            env=_RUN_ENV.copy(),  # BUG-143: see run_mocdem's note
        )
        output = result.stdout.strip()
        errors = result.stderr.strip()
        if result.returncode != 0:
            return f"Exit code {result.returncode}.\nOutput: {output}\nError: {errors}"
        return output or "Done (no output)."
    except subprocess.TimeoutExpired:
        return "Error: gui command timed out."
    except Exception as e:
        return f"Error: {e}"


@server.tool(annotations={"title": "GUI Find Window", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True})
def gui_find_window(
    title: Annotated[str, Field(description="Partial window title (case-insensitive) to search for.", min_length=1)],
) -> str:
    """
    Report whether a window matching the title is open, and its backing
    executable plus whether that exe is inside the MoC-DEM jail. Read-only;
    does not interact with the window.
    """
    return _run_gui(["find-window", title])


@server.tool(annotations={"title": "GUI Focus", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True})
def gui_focus(
    window_title: Annotated[str, Field(description="Partial title of the window to bring to the foreground.", min_length=1)],
) -> str:
    """
    Bring a window to the foreground. The window's backing executable must
    be inside the jail root, or the action is refused.
    """
    return _run_gui(["focus", window_title])


@server.tool(annotations={"title": "GUI Click", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True})
def gui_click(
    window_title: Annotated[str, Field(description="Partial title of the target window.", min_length=1)],
    element: Annotated[str, Field(description="Accessible name/label of the element to click.", min_length=1)],
) -> str:
    """
    Click a named UI element inside a window using the accessibility tree.
    Jail-enforced (window exe must be inside the jail root).
    """
    return _run_gui(["click", window_title, element])


@server.tool(annotations={"title": "GUI Type", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True})
def gui_type(
    window_title: Annotated[str, Field(description="Partial title of the target window.", min_length=1)],
    text: Annotated[str, Field(description="Text to type into the focused element.", min_length=1)],
) -> str:
    """
    Type text into the focused element of a window. Jail-enforced.
    """
    return _run_gui(["type", window_title, text])


@server.tool(annotations={"title": "GUI Set Field", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True})
def gui_set(
    window_title: Annotated[str, Field(description="Partial title of the target window.", min_length=1)],
    field: Annotated[str, Field(description="Accessible name of the field to set.", min_length=1)],
    value: Annotated[str, Field(description="Value to place in the field.", min_length=1)],
) -> str:
    """
    Set a named field's value in a window. Jail-enforced.
    """
    return _run_gui(["set-field", window_title, field, value])


# =============================================================================
# Start migrated to src/main.py
# =============================================================================