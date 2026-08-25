"""PDP-owned, append-only session state.

Session-aware authorization is only as trustworthy as the session record. If
the agent hands us its own history it can simply omit the credential read that
would have made the next action a kill chain. So the decision point keeps the
record itself, keyed by a session id the enforcement point authenticates.

The store is append-only by construction: there is no update or delete, and the
JSONL backing file is opened in append mode. Replaying it rebuilds state.

Usage from an enforcement point:

    store = SessionStore("~/.agent-authz/sessions.jsonl")
    decision = evaluate(request, policy, trust=Trust.enforcement(), store=store)
    store.append(session_id, request, decision)   # record the attempt

Both allowed *and* refused attempts are recorded — a denied credential read is
exactly the context that should make the next action suspicious.
"""

from __future__ import annotations

import json
import os
import threading
from typing import Any, Optional


class SessionStore:
    """Append-only history keyed by session id.

    In-memory by default; pass ``path`` to persist to JSONL. Thread-safe, since
    the webapp and most gateways are threaded.
    """

    def __init__(self, path: Optional[str] = None):
        self.path = os.path.expanduser(path) if path else None
        self._lock = threading.Lock()
        self._sessions: dict[str, list[dict[str, Any]]] = {}
        if self.path and os.path.exists(self.path):
            self._load()

    def _load(self) -> None:
        with open(self.path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue  # tolerate a torn final write
                sid = rec.get("session_id")
                if sid:
                    self._sessions.setdefault(sid, []).append(rec["entry"])

    def history(self, session_id: str) -> list[dict[str, Any]]:
        """Return a copy of the recorded history for a session."""
        with self._lock:
            return [dict(e) for e in self._sessions.get(session_id, [])]

    def append(self, session_id: str, request, decision=None) -> None:
        """Record an attempted action. Never mutates or removes prior entries.

        When a decision is supplied we record *what was actually evaluated* —
        the decision carries the sanitized action, so a caller-declared
        ``category: read`` on a delete never makes it into the record and
        cannot poison later session-aware decisions.
        """
        action = decision.action if decision is not None and decision.action else request.action
        resource = decision.resource if decision is not None and decision.resource else request.resource
        entry: dict[str, Any] = {
            "action": {
                "tool": action.tool,
                "operation": action.operation,
                # The derived category, never a caller-declared one.
                "category": action.category.value if action.category else None,
            },
            "resource": {
                "type": resource.type,
                "id": resource.id,
                "environment": resource.environment,
                "classification": resource.classification,
                "exposure": resource.exposure,
            },
            "data": {
                "classification": request.data.classification,
                "produces": request.data.produces,
                "consumes": request.data.consumes,
            },
            "timestamp": request.timestamp,
        }
        if decision is not None:
            entry["decision"] = decision.decision.value
        with self._lock:
            self._sessions.setdefault(session_id, []).append(entry)
            if self.path:
                os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
                with open(self.path, "a") as f:
                    f.write(json.dumps({"session_id": session_id, "entry": entry}) + "\n")

    def known(self, session_id: str) -> bool:
        with self._lock:
            return session_id in self._sessions

    def ensure(self, session_id: str) -> None:
        """Register a session the PDP is watching from its very first action.

        Without this, the first sensitive action of every session would be
        flagged `context.unverified_session`. That flag means "there may be
        history I never saw" — but when the enforcement point has been attached
        since the session began, there is genuinely nothing unrecorded.
        """
        with self._lock:
            self._sessions.setdefault(session_id, [])
