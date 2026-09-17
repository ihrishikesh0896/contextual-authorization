"""PDP runtime — the warm, surface-neutral core that answers authorization.

This is the "PDP runtime" box in the architecture: it owns a *loaded* policy, the
PDP-owned session state, the resource map, and the PDR writer. It does **not**
own the policy plane (the YAML files are the policy plane; the runtime just loads
them) and it does **not** know about any particular enforcement surface's wire
format — a surface adapter hands it a resolved event and it returns a decision.

Two consumers share this module:

  * ``hook/daemon.py`` constructs one long-lived ``PDPRuntime`` so the policy
    parse, engine import and session load happen once, not per tool call.
  * ``hook/claude_code.py`` falls back to ``decide_once`` in-process when the
    daemon is not running, so the gate still works (slower) with nothing running.

Because both go through the same ``authorize`` function, a decision is identical
whether it came from the daemon or the fallback — an equivalence the tests pin.

Heavy imports (engine, yaml, the resolver) live *here*, never in the hook entry
module, so the fast path (daemon up) never pays for importing them.
"""

from __future__ import annotations

import os
import threading
import time
from typing import Optional

import yaml

from engine import (
    SessionStore,
    Trust,
    build_pdr,
    evaluate,
    load_policy,
    load_request,
)
from engine.auditlog import append_signed  # noqa: E402
from engine.integrity import config_fingerprint  # noqa: E402
from hook.claude_code import to_hook_output  # light: no engine import
from hook.resolver import ResourceMap, resolve

ENFORCEMENT_POINT = "claude-code-hook"


def audit(record: dict, path: Optional[str]) -> None:
    """Append one Policy Decision Record to the audit log. Best-effort.

    Hash-chained (engine.auditlog) so a same-uid edit or deletion of a past
    record is detectable, not just theoretically forbidden by file
    permissions the agent inherits anyway.
    """
    if not path:
        return
    append_signed(path, record)


def authorize(
    event: dict,
    *,
    policy,
    store: SessionStore,
    rmap: ResourceMap,
    dry_run: bool,
    audit_path: Optional[str],
    fingerprint: Optional[str] = None,
) -> tuple:
    """The single decision path. Resolve → evaluate → record → PDR → hook output.

    ``dry_run`` is a *surface* concern (whether to act on the decision), not a
    policy concern: the engine always computes the real decision in enforcement
    trust, and only the emitted hook output and the PDR's ``mode`` label reflect
    dry-run. That is why the client, not the daemon, owns arm/disarm.

    Returns ``(decision, pdr, hook_output)``.
    """
    payload = resolve(event, rmap)
    payload["timestamp"] = time.time()
    request = load_request(payload)

    session_id = request.session_id
    if session_id:
        # The PDP has watched this session from its first action, so there is no
        # unrecorded history — register it so the first sensitive action is not
        # flagged unverified.
        store.ensure(session_id)

    # The hook observes the real tool call, but we still let the engine derive
    # the action category itself rather than attesting it — cheap hygiene.
    decision = evaluate(request, policy, trust=Trust.enforcement(), store=store)

    if session_id:
        store.append(session_id, request, decision)

    pdr = build_pdr(
        decision,
        mode="dry-run" if dry_run else "enforce",
        enforcement_point=ENFORCEMENT_POINT,
        session_id=session_id,
        policy_version=policy.version,
        config_fingerprint=fingerprint,
    )
    audit(pdr, audit_path)

    return decision, pdr, to_hook_output(decision, dry_run)


def decide_once(
    event: dict,
    policy_path: str,
    sessions_path: str,
    resources_path: str,
    *,
    dry_run: bool = True,
    audit_path: Optional[str] = None,
) -> tuple:
    """In-process decision: load everything fresh, decide once, return.

    This is the cold path — every call re-reads the policy and session log. It is
    the fallback used when the daemon is not running, and the entry point the
    tests exercise. Same ``authorize`` core as the daemon, so same decisions.
    """
    with open(policy_path) as f:
        policy = load_policy(yaml.safe_load(f))
    store = SessionStore(sessions_path)
    rmap = ResourceMap(resources_path)
    return authorize(
        event,
        policy=policy,
        store=store,
        rmap=rmap,
        dry_run=dry_run,
        audit_path=audit_path,
        fingerprint=config_fingerprint([policy_path, resources_path]),
    )


class PDPRuntime:
    """A warm PDP: policy, session state, resource map and PDR writer held across
    decisions so per-call cost is just resolve + evaluate, not import + parse.

    Surface-neutral: ``authorize_claude_event`` is the Claude adapter, but the
    heavy lifting is the surface-agnostic ``authorize`` above. An MCP gateway or
    eBPF sensor would add its own adapter and reuse the same runtime.

    Policy and resource files are re-read when their mtime changes, so tuning the
    policy takes effect without restarting the daemon.
    """

    def __init__(
        self,
        policy_path: str,
        sessions_path: str,
        resources_path: str,
        audit_path: Optional[str] = None,
    ):
        self.policy_path = os.path.expanduser(policy_path)
        self.resources_path = os.path.expanduser(resources_path)
        self.audit_path = os.path.expanduser(audit_path) if audit_path else None
        self._lock = threading.Lock()
        self.store = SessionStore(sessions_path)
        self._policy = None
        self._policy_mtime: Optional[float] = None
        self._rmap: Optional[ResourceMap] = None
        self._resources_mtime: Optional[float] = None
        self._fingerprint = ""
        self._load_policy()
        self._load_rmap()
        self._refresh_fingerprint()

    # --- hot-reload of the policy plane ---------------------------------------
    def _mtime(self, path: str) -> Optional[float]:
        try:
            return os.path.getmtime(path)
        except OSError:
            return None

    def _load_policy(self) -> None:
        with open(self.policy_path) as f:
            self._policy = load_policy(yaml.safe_load(f))
        self._policy_mtime = self._mtime(self.policy_path)

    def _load_rmap(self) -> None:
        self._rmap = ResourceMap(self.resources_path)
        self._resources_mtime = self._mtime(self.resources_path)

    def _refresh_fingerprint(self) -> None:
        self._fingerprint = config_fingerprint([self.policy_path, self.resources_path])

    def _maybe_reload(self) -> None:
        changed = False
        if self._mtime(self.policy_path) != self._policy_mtime:
            self._load_policy(); changed = True
        if self._mtime(self.resources_path) != self._resources_mtime:
            self._load_rmap(); changed = True
        if changed:
            self._refresh_fingerprint()

    # --- Claude Code surface adapter ------------------------------------------
    def authorize_claude_event(self, event: dict, dry_run: bool) -> tuple:
        """Decide a Claude Code PreToolUse event. Serialized so same-session
        state stays consistent; decisions are sub-millisecond, so a single lock
        is simpler and safer than fine-grained locking."""
        with self._lock:
            self._maybe_reload()
            return authorize(
                event,
                policy=self._policy,
                store=self.store,
                rmap=self._rmap,
                dry_run=dry_run,
                audit_path=self.audit_path,
                fingerprint=self._fingerprint,
            )

    @property
    def policy_version(self) -> int:
        return self._policy.version
