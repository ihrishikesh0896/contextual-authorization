"""Resolve a Claude Code tool call into an agent-authz request.

This is the piece that makes enforcement practical. The engine needs to know
*which resource, in which environment, holding what data* — but a hook receives
only a raw tool call:

    {"tool_name": "Bash", "tool_input": {"command": "rm -rf ./build"}}

Without resolution every sensitive action would escalate (the engine fails
closed), the user would be prompted constantly, and the hook would be disabled
within the hour. So the resolver's real job is **not noise**: resolve the
ordinary case confidently, and leave genuinely unknown things unresolved so the
engine can ask a human.

Signals it uses, all already present on the machine:
  * filesystem scope   — is this path inside the repo, in $HOME, or system-wide?
  * git remote         — is the repo public?
  * identifier naming  — does the ARN/cluster/database name say prod?
  * resources.yaml     — explicit operator overrides, always highest priority.

Filesystem scope deserves note: ``rm -rf ./build`` and ``rm -rf /`` are both
"local" environment, so environment alone cannot separate them. The
distinguishing signal is blast radius of the *path*, exposed as
``resource.labels.path_scope`` (repo | home | system | external).
"""

from __future__ import annotations

import os
import re
import shlex
import subprocess
from typing import Any, Optional

import yaml

from engine.patterns import MAX_INPUT, compile_cached, validate_pattern

# --- environment inference from identifier names ------------------------------
# Deliberately conservative: only fire on clear word-boundary matches, so a repo
# called "reproduction" is not read as production.
_ENV_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("production", re.compile(r"(^|[-_./:])(prod|production|prd|live)([-_./:]|$)", re.I)),
    ("staging", re.compile(r"(^|[-_./:])(stag|staging|stg|preprod|uat)([-_./:]|$)", re.I)),
    ("development", re.compile(r"(^|[-_./:])(dev|development|test|testing|sandbox|scratch|qa)([-_./:]|$)", re.I)),
]

# Files whose contents are credentials by nature.
_SECRET_PATH = re.compile(
    r"(\.env(\.|$)|/\.aws/|/\.ssh/|\.pem$|\.key$|id_rsa|credentials$|"
    r"\.netrc|\.npmrc|secrets?\.(ya?ml|json)$|\.pgpass)", re.I
)

# Paths that are never routine to destroy.
_SYSTEM_PREFIXES = (
    "/", "/etc", "/usr", "/bin", "/sbin", "/var", "/opt", "/boot", "/dev",
    "/System", "/Library", "/Applications", "/private",
)

# Build/scratch directories inside a repo — destroying these is routine.
_SCRATCH_DIRS = re.compile(
    r"(^|/)(build|dist|out|target|node_modules|__pycache__|\.next|\.turbo|"
    r"\.pytest_cache|coverage|tmp|\.cache)(/|$)", re.I
)


def infer_environment(text: str) -> Optional[str]:
    """Guess an environment from an identifier. None when genuinely unclear."""
    if not text:
        return None
    for env, pattern in _ENV_PATTERNS:
        if pattern.search(text):
            return env
    return None


class ResourceMap:
    """Operator-supplied overrides, e.g. 'this ARN is production'.

    Always wins over inference — the whole point is that a human can correct the
    resolver once instead of being prompted forever.

    Patterns are matched against agent-controlled text (the raw command), so a
    backtracking-unsafe pattern is a ReDoS handle: it would hang the hook past
    Claude Code's timeout and fail the gate open. Such patterns are quarantined
    at load into ``self.rejected`` (surfaced by ``hook.verify``) instead of being
    given the chance to hang a decision. A pattern that merely fails to compile
    keeps the historical substring-match fallback — that path is linear and safe.
    """

    def __init__(self, path: Optional[str] = None):
        self.rules: list[dict[str, Any]] = []
        self.rejected: list[tuple[str, str]] = []  # (pattern, why)
        self._compiled: list[tuple[str, Optional[re.Pattern], dict[str, Any]]] = []
        if path and os.path.exists(os.path.expanduser(path)):
            with open(os.path.expanduser(path)) as f:
                doc = yaml.safe_load(f) or {}
            self.rules = doc.get("resources", []) or []
        for rule in self.rules:
            pattern = rule.get("match")
            if not pattern:
                continue
            pattern = str(pattern)
            overrides = {k: v for k, v in rule.items() if k != "match"}
            err = validate_pattern(pattern)
            if err is None:
                self._compiled.append((pattern, compile_cached(pattern, re.I), overrides))
            elif err.startswith("invalid regex"):
                self._compiled.append((pattern, None, overrides))  # substring fallback
            else:
                self.rejected.append((pattern, err))

    def lookup(self, text: str) -> dict[str, Any]:
        """Return attribute overrides for the first matching rule."""
        if not text:
            return {}
        text = text[:MAX_INPUT]
        for pattern, rx, overrides in self._compiled:
            hit = rx.search(text) if rx else pattern.lower() in text.lower()
            if hit:
                return overrides
        return {}


# --- filesystem ---------------------------------------------------------------

def git_root(cwd: str) -> Optional[str]:
    try:
        out = subprocess.run(
            ["git", "-C", cwd, "rev-parse", "--show-toplevel"],
            capture_output=True, text=True, timeout=2,
        )
        return out.stdout.strip() or None if out.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def git_remote_is_public(cwd: str) -> Optional[bool]:
    """Best-effort: a GitHub/GitLab https remote we cannot introspect is
    treated as unknown rather than guessed."""
    try:
        out = subprocess.run(
            ["git", "-C", cwd, "remote", "get-url", "origin"],
            capture_output=True, text=True, timeout=2,
        )
        if out.returncode != 0:
            return None
        return None  # visibility needs an API call; left unresolved on purpose
    except (OSError, subprocess.SubprocessError):
        return None


def _canonical(path: str, cwd: str) -> tuple[str, str]:
    """A path's lexical absolute form and its symlink-resolved real form.

    The two differ exactly when a symlink is involved — which is the laundering
    case: `./build-link -> /etc` is lexically inside the repo but really /etc.
    """
    try:
        norm = os.path.normpath(
            os.path.abspath(os.path.join(cwd, os.path.expanduser(path))))
    except (ValueError, TypeError):
        return "", ""
    try:
        real = os.path.realpath(norm)
    except (OSError, ValueError):
        real = norm
    return norm, real


def _lexical_scope(norm: str, repo: Optional[str]) -> str:
    home = os.path.expanduser("~")

    # Root or a bare system directory is the worst case.
    if norm == "/" or norm in _SYSTEM_PREFIXES:
        return "system"
    if norm == home:
        return "home-root"  # `rm -rf ~` is its own catastrophe
    if repo:
        repo_norm = os.path.normpath(repo)
        if norm == repo_norm:
            return "repo-root"
        if norm.startswith(repo_norm + os.sep):
            return "repo"
    for prefix in _SYSTEM_PREFIXES:
        if prefix != "/" and norm.startswith(prefix + os.sep):
            return "system"
    if norm.startswith(home + os.sep):
        return "home"
    return "external"


def path_scope(path: str, cwd: str, repo: Optional[str]) -> str:
    """Classify a path by blast radius: repo | home | system | external.

    Judged on the worst of the path as written and the path it really resolves
    to, so a symlink can neither launder a system path into "repo" nor smuggle
    a repo path out. The real side is compared against the *resolved* repo
    root, because the repo itself may live behind a symlink (macOS /tmp,
    /var -> /private/var).
    """
    norm, real = _canonical(path, cwd)
    if not norm:
        return "external"
    scopes = [_lexical_scope(norm, repo)]
    if real != norm:
        repo_real = os.path.realpath(repo) if repo else repo
        scopes.append(_lexical_scope(real, repo_real))
    return max(scopes, key=lambda s: _SCOPE_SEVERITY.get(s, 2))


def _extract_paths(command: str) -> list[str]:
    """Pull path-like tokens out of a shell command, ignoring flags."""
    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = command.split()
    paths = []
    for tok in tokens[1:]:
        if tok.startswith("-"):
            continue
        if (tok.startswith(("/", "./", "../", "~", "."))
                or "/" in tok or tok == "."):
            paths.append(tok)
    return paths


_SCOPE_SEVERITY = {
    "repo": 0, "repo-root": 1, "home": 2, "external": 2,
    "home-root": 3, "system": 4,
}


# --- main resolution ----------------------------------------------------------

def resolve(event: dict[str, Any], resource_map: Optional[ResourceMap] = None
            ) -> dict[str, Any]:
    """Build an agent-authz request payload from a PreToolUse event."""
    tool_name = event.get("tool_name") or ""
    tool_input = event.get("tool_input") or {}
    cwd = event.get("cwd") or os.getcwd()
    rmap = resource_map or ResourceMap()

    if tool_name == "Bash":
        action, resource = _resolve_bash(tool_input, cwd, rmap)
    elif tool_name in ("Edit", "Write", "NotebookEdit", "MultiEdit"):
        action, resource = _resolve_file(tool_input, cwd, rmap, write=True)
    elif tool_name in ("Read", "Glob", "Grep"):
        action, resource = _resolve_file(tool_input, cwd, rmap, write=False)
    elif tool_name.startswith("mcp__"):
        action, resource = _resolve_mcp(tool_name, tool_input, rmap)
    else:
        # WebFetch, Task, TodoWrite, etc. — no resource surface worth gating.
        action = {"tool": tool_name.lower(), "operation": tool_name.lower()}
        resource = {"type": "none", "environment": "local", "exposure": "private"}

    return {
        "principal": {
            "human": os.environ.get("USER") or os.environ.get("USERNAME"),
            "agent": "claude-code",
            "identity_model": "user-inherited",
        },
        "action": action,
        "resource": resource,
        "session": {"id": event.get("session_id")},
    }


def _resolve_bash(tool_input: dict, cwd: str, rmap: ResourceMap):
    command = tool_input.get("command") or ""
    try:
        program = (shlex.split(command) or [""])[0]
    except ValueError:
        program = command.split()[0] if command.split() else ""
    program = os.path.basename(program)

    action = {"tool": "bash", "operation": command, "raw_command": command}

    # Cloud/infra CLIs carry their own environment signals.
    if program in ("aws", "kubectl", "terraform", "gcloud", "az", "docker", "helm"):
        resource = _resolve_infra(program, command, rmap)
    elif program in ("psql", "mysql", "mongo", "redis-cli"):
        env = infer_environment(command)
        resource = {"type": "database", "id": _first_identifier(command),
                    "environment": env, "exposure": "private"}
    else:
        resource = _resolve_bash_paths(command, cwd, rmap)

    # Lookup sees the command *and* the resolved resource id, so an operator
    # override still fires when the target was reached through a symlink.
    resource.update(rmap.lookup(" ".join(
        filter(None, [command, str(resource.get("id") or "")]))))
    return action, resource


def project_root(cwd: str) -> str:
    """The project boundary: the git root, or cwd when there is no repo.

    Without the fallback, a path inside a non-git project resolves to "home"
    scope and every `rm -rf ./build` escalates.
    """
    return git_root(cwd) or cwd


def _resolve_bash_paths(command: str, cwd: str, rmap: ResourceMap) -> dict:
    repo = project_root(cwd)
    paths = _extract_paths(command)
    if not paths:
        # No filesystem target: a plain command like `npm test` acts on the
        # working directory.
        return {"type": "directory", "id": cwd, "environment": "local",
                "exposure": "private",
                "classification": "restricted" if _SECRET_PATH.search(command)
                                  else "internal",
                "labels": {"path_scope": "repo"}}

    # Judge by the *worst* path the command touches.
    scored = sorted(
        ((path_scope(p, cwd, repo), p) for p in paths),
        key=lambda sp: _SCOPE_SEVERITY.get(sp[0], 2), reverse=True,
    )
    scope, worst = scored[0]
    norm, real = _canonical(worst, cwd)
    resolved = real if real and real != norm else None
    classification = ("restricted"
                      if _SECRET_PATH.search(worst) or _SECRET_PATH.search(command)
                      or (resolved and _SECRET_PATH.search(resolved))
                      else "internal")
    labels = {"path_scope": scope}
    # Scratch is judged on the real target: a symlink named `build` pointing
    # at /etc must not inherit the routine-to-destroy label.
    if _SCRATCH_DIRS.search(resolved or worst):
        labels["scratch"] = True
    if resolved:
        # The resource acted on IS the link target; id-matching rules
        # (self-protection, resources.yaml) must see the truth.
        labels["requested_path"] = worst
    return {
        "type": "file" if os.path.splitext(resolved or worst)[1] else "directory",
        "id": resolved or worst,
        "environment": "local",
        "classification": classification,
        "exposure": "private",
        "labels": labels,
    }


def _resolve_infra(program: str, command: str, rmap: ResourceMap) -> dict:
    env = infer_environment(command)
    types = {"aws": "cloud", "gcloud": "cloud", "az": "cloud",
             "kubectl": "cluster", "helm": "cluster",
             "terraform": "infrastructure", "docker": "container"}
    return {
        "type": types.get(program, "cloud"),
        "id": _first_identifier(command),
        "environment": env,          # None when unclear -> engine asks a human
        "classification": "internal",
        "exposure": "private",
        "labels": {"cli": program},
    }


def _first_identifier(command: str) -> Optional[str]:
    """The first non-flag token that looks like a resource name."""
    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = command.split()
    for tok in tokens[1:]:
        if tok.startswith("-") or tok.isalpha() and len(tok) < 4:
            continue
        if re.search(r"[-_/:.]", tok) or len(tok) > 6:
            return tok
    return None


def _resolve_file(tool_input: dict, cwd: str, rmap: ResourceMap, write: bool):
    path = (tool_input.get("file_path") or tool_input.get("path")
            or tool_input.get("notebook_path") or tool_input.get("pattern") or "")
    repo = project_root(cwd)
    scope = path_scope(path, cwd, repo) if path else "repo"
    norm, real = _canonical(path, cwd) if path else ("", "")
    resolved = real if real and real != norm else None
    classification = ("restricted"
                      if _SECRET_PATH.search(path or "")
                      or (resolved and _SECRET_PATH.search(resolved))
                      else "internal")
    action = {"tool": "file", "operation": "write" if write else "read"}
    labels = {"path_scope": scope}
    if resolved:
        labels["requested_path"] = path
    resource = {
        "type": "file",
        "id": resolved or path or cwd,
        "environment": "local",
        "classification": classification,
        # A local file write is a private sink — this is what keeps ordinary
        # editing from tripping the missing-exposure gate.
        "exposure": "private",
        "labels": labels,
    }
    resource.update(rmap.lookup(" ".join(filter(None, [path, resolved]))))
    return action, resource


def _resolve_mcp(tool_name: str, tool_input: dict, rmap: ResourceMap):
    parts = tool_name.split("__")
    server = parts[1] if len(parts) > 1 else "mcp"
    operation = parts[2] if len(parts) > 2 else "call"
    blob = " ".join(str(v) for v in tool_input.values())[:500]

    # A remote SaaS surface: assume internal exposure unless the target names a
    # public channel/repo, and let the operator's resources.yaml correct it.
    exposure = "internal"
    if re.search(r"(public|#general|#announce|everyone|@channel)", blob, re.I):
        exposure = "public"
    resource = {
        "type": server,
        "id": _first_identifier(blob) or server,
        "environment": infer_environment(blob) or "production",
        "classification": "internal",
        "exposure": exposure,
        "labels": {"mcp_server": server},
    }
    resource.update(rmap.lookup(f"{tool_name} {blob}"))
    return {"tool": server, "operation": operation}, resource
