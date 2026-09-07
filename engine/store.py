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
import time
from typing import Any, Optional

from .session import parse_ts

# How long high-value context follows a principal across session resets.
# Long enough that "open a new session" is not a way to shed a kill chain,
# short enough that yesterday's credential read doesn't taint today's work.
CARRYOVER_TTL_S = 1800.0

# Only these classifications are worth carrying across sessions; carrying
# ordinary internal reads would make every new session escalate (noise).
_CARRY_RANK = {"confidential": 0, "restricted": 1}


class SessionStore:
    """Append-only history keyed by session id.

    In-memory by default; pass ``path`` to persist to JSONL. Thread-safe, since
    the webapp and most gateways are threaded.

    Alongside per-session history the store keeps a small per-PRINCIPAL ledger
    of high-value context — credential access, confidential+ reads — with a
    TTL. Session context is only as durable as the session id, and the caller
    chooses the id: without this ledger, a fresh session id sheds an
    in-progress kill chain (proven bypass). ``carryover()`` replays that
    context as synthetic history entries, so kill-chain and data-flow rules
    work across resets without any policy change.
    """

    def __init__(self, path: Optional[str] = None,
                 carryover_ttl: float = CARRYOVER_TTL_S):
        self.path = os.path.expanduser(path) if path else None
        self.carryover_ttl = carryover_ttl
        self._lock = threading.Lock()
        self._sessions: dict[str, list[dict[str, Any]]] = {}
        self._principals: dict[str, dict[str, Any]] = {}
        self._ppath = self.path + ".principals.json" if self.path else None
        if self.path and os.path.exists(self.path):
            self._load()
        if self._ppath and os.path.exists(self._ppath):
            try:
                with open(self._ppath) as f:
                    self._principals = json.load(f) or {}
            except (OSError, json.JSONDecodeError):
                self._principals = {}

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

    @staticmethod
    def _principal_key(principal) -> Optional[str]:
        """A stable key for carrying context across that principal's sessions.

        ``human`` and ``agent`` are set once by the enforcement point (the OS
        user on the hook surface, a constructor argument on the SDK/gateway
        surface) — never from per-call tool arguments — so this key is not
        something a single tool call can pick. Both absent means there is
        nothing to anchor a ledger entry to.
        """
        if principal is None:
            return None
        human, agent = getattr(principal, "human", None), getattr(principal, "agent", None)
        if not human and not agent:
            return None
        return f"{human or '?'}|{agent or '?'}"

    def carryover(self, principal, now_ts: Optional[float]) -> list[dict[str, Any]]:
        """Synthetic history entries replaying that principal's still-fresh
        high-value context (credential access, confidential+ reads) into a
        brand-new session.

        Without this, resetting the session id sheds an in-progress kill chain
        for free — the record lives per-session, and the caller picks the
        session id. Returned entries are shaped exactly like real history
        entries, so ``session.analyse`` folds them in with no special case.
        """
        key = self._principal_key(principal)
        if key is None:
            return []
        now = now_ts if now_ts is not None else time.time()
        with self._lock:
            ledger = self._principals.get(key)
            if not ledger or now - ledger["ts"] > self.carryover_ttl:
                return []
            category = "credential" if ledger.get("accessed_credentials") else "read"
            return [{
                "action": {"tool": "carryover", "operation": "prior-session-context",
                          "category": category},
                "resource": {"type": None, "id": None, "environment": None,
                            "classification": ledger.get("read_max_classification"),
                            "exposure": None},
                "data": {"classification": ledger.get("read_max_classification"),
                         "produces": None, "consumes": None},
                "timestamp": ledger["ts"],
            }]

    def _update_principal_ledger(self, principal, category: Optional[str],
                                  classification: Optional[str],
                                  ts: Optional[float]) -> None:
        """Called with the lock already held, from append()."""
        key = self._principal_key(principal)
        if key is None:
            return
        cred = category == "credential"
        carry_worthy = cred or (classification in _CARRY_RANK)
        # Prune expired entries opportunistically so the ledger (and its file)
        # never accumulates principals nobody has touched in a long time.
        now = ts if ts is not None else time.time()
        self._principals = {
            k: v for k, v in self._principals.items()
            if k == key or now - v["ts"] <= self.carryover_ttl
        }
        if not carry_worthy:
            return
        existing = self._principals.get(key)
        prior_rank = _CARRY_RANK.get((existing or {}).get("read_max_classification"), -1)
        this_rank = _CARRY_RANK.get(classification, -1)
        self._principals[key] = {
            "ts": now,
            "accessed_credentials": cred or bool((existing or {}).get("accessed_credentials")),
            "read_max_classification": classification if this_rank > prior_rank
                                       else (existing or {}).get("read_max_classification"),
        }
        if self._ppath:
            try:
                os.makedirs(os.path.dirname(self._ppath) or ".", exist_ok=True)
                with open(self._ppath, "w") as f:
                    json.dump(self._principals, f)
            except OSError:
                pass  # best-effort, same posture as the JSONL append below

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
        cat = entry["action"]["category"]
        # Mirror session.analyse's read tracking: prefer an explicit data
        # classification, fall back to the resource's.
        cls = entry["data"]["classification"] or entry["resource"]["classification"]
        principal = getattr(decision, "principal", None) or request.principal
        with self._lock:
            self._sessions.setdefault(session_id, []).append(entry)
            if self.path:
                os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
                with open(self.path, "a") as f:
                    f.write(json.dumps({"session_id": session_id, "entry": entry}) + "\n")
            if cat in ("read", "credential"):
                self._update_principal_ledger(principal, cat, cls, parse_ts(request.timestamp))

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
