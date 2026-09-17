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

from .session import analyse, parse_ts

# How long high-value context follows a principal across session resets.
# Long enough that "open a new session" is not a way to shed a kill chain,
# short enough that yesterday's credential read doesn't taint today's work.
CARRYOVER_TTL_S = 1800.0

# Only these classifications are worth carrying across sessions; carrying
# ordinary internal reads would make every new session escalate (noise).
_CARRY_RANK = {"confidential": 0, "restricted": 1}

# A session untouched this long is almost certainly abandoned; evicting it
# from memory is fail-safe, not fail-open — a resumed stale session simply
# re-verifies (context.unverified_session) rather than silently keeping ancient
# state around forever in a long-lived daemon process.
SESSION_TTL_S = 86400.0  # 24h

# Beyond this many entries a single session's history is compacted (see
# _compact_session) rather than kept raw, so one marathon session cannot make
# every subsequent decision in it pay an ever-growing O(n) history cost.
MAX_SESSION_ENTRIES = 500
_COMPACT_KEEP_RECENT = 200

# How many stale-session evictions accumulate before the on-disk log is
# rewritten to match memory. Throttled so the (fresh-store-per-call) in-process
# fallback path essentially never pays a rewrite — only a long-lived daemon,
# which is also the only place unbounded on-disk growth actually happens.
_COMPACT_EVICTIONS_THRESHOLD = 20


def _compact_session(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Bound one session's history without losing kill-chain signal.

    Beyond MAX_SESSION_ENTRIES the oldest entries are folded into one
    synthetic entry per DISTINCT category seen in them, in first-seen order,
    rather than kept raw. Kill-chain pattern matching
    (session.category_sequence, e.g. [credential, privilege]) only needs each
    category to appear in order — not every occurrence — so this preserves
    every pattern the raw history would have matched. The running high-water
    marks (read_max_classification, write_max_exposure, touched_production)
    are folded onto those synthetic entries too, so exfil/data-flow facts
    don't regress. Velocity facts (destructive_last_60s) are unaffected: by
    construction the dropped entries are never within 60s of "now".
    """
    if len(entries) <= MAX_SESSION_ENTRIES:
        return entries
    to_drop, to_keep = entries[:-_COMPACT_KEEP_RECENT], entries[-_COMPACT_KEEP_RECENT:]
    facts = analyse(to_drop)
    seen: list[str] = []
    for e in to_drop:
        cat = (e.get("action") or {}).get("category")
        if cat and cat not in seen:
            seen.append(cat)
    summary = []
    for i, cat in enumerate(seen):
        is_read_like = cat in ("read", "credential")
        is_write_like = cat in ("write", "network-egress", "destructive")
        summary.append({
            "action": {"tool": "compacted", "operation": "prior-session-summary",
                      "category": cat},
            "resource": {"type": None, "id": None,
                        "environment": "production" if facts.touched_production else None,
                        "classification": facts.read_max_classification if is_read_like else None,
                        "exposure": facts.write_max_exposure if is_write_like else None},
            "data": {"classification": facts.read_max_classification if is_read_like else None,
                     "produces": None, "consumes": None},
            # The true session start rides on the first synthetic entry so
            # session.duration_seconds stays roughly accurate; the rest carry
            # no timestamp (they never represent one real moment).
            "timestamp": to_drop[0].get("timestamp") if i == 0 else None,
        })
    return summary + to_keep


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
                 carryover_ttl: float = CARRYOVER_TTL_S,
                 session_ttl: float = SESSION_TTL_S):
        self.path = os.path.expanduser(path) if path else None
        self.carryover_ttl = carryover_ttl
        self.session_ttl = session_ttl
        self._lock = threading.Lock()
        self._sessions: dict[str, list[dict[str, Any]]] = {}
        self._touched: dict[str, float] = {}
        self._evictions_since_compact = 0
        self._principals: dict[str, dict[str, Any]] = {}
        self._ppath = self.path + ".principals.json" if self.path else None
        # Byte offset into `path` this store has already read — what lets
        # sync() tell "another process appended since we last looked" from
        # "nothing changed" with one cheap stat, instead of re-reading the
        # whole file every time.
        self._file_offset = 0
        self._ppath_mtime: Optional[float] = None
        if self.path and os.path.exists(self.path):
            self._load()
            self._file_offset = os.path.getsize(self.path)
        if self._ppath and os.path.exists(self._ppath):
            self._load_principals()

    def _load_principals(self) -> None:
        try:
            with open(self._ppath) as f:
                self._principals = json.load(f) or {}
            self._ppath_mtime = os.path.getmtime(self._ppath)
        except (OSError, json.JSONDecodeError):
            self._principals = {}

    def _load(self) -> None:
        now = time.time()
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
                if not sid:
                    continue
                entry = rec["entry"]
                self._sessions.setdefault(sid, []).append(entry)
                ts = parse_ts(entry.get("timestamp"))
                if ts is not None:
                    self._touched[sid] = max(self._touched.get(sid, ts), ts)
        # A session with no usable timestamps at all is kept (can't judge
        # staleness); everything else ages out exactly as it would have if
        # append()'s opportunistic eviction had been running the whole time —
        # a daemon restart must not resurrect what a live daemon would have
        # long since forgotten.
        stale = [sid for sid, ts in self._touched.items() if now - ts > self.session_ttl]
        for sid in stale:
            self._sessions.pop(sid, None)
            self._touched.pop(sid, None)
        for sid in list(self._sessions):
            self._sessions[sid] = _compact_session(self._sessions[sid])

    def history(self, session_id: str) -> list[dict[str, Any]]:
        """Return a copy of the recorded history for a session.

        Syncs with disk first — see ``_sync_locked``. This is the read path
        ``sanitize()`` calls right before building facts, so syncing here
        (rather than requiring every caller to remember to) is what actually
        closes the multi-process divergence: whichever surface decides next
        sees what any other surface already recorded, not a stale snapshot
        from whenever this store was constructed.
        """
        with self._lock:
            self._sync_locked()
            return [dict(e) for e in self._sessions.get(session_id, [])]

    def sync(self) -> None:
        """Public entry point to catch up with disk without deciding anything."""
        with self._lock:
            self._sync_locked()

    def _sync_locked(self) -> None:
        """Fold in session records another process appended since we last
        looked, and reload the principal ledger if another process rewrote
        it. Lock must be held.

        Cheap when nothing changed — one ``stat`` for the log, one for the
        ledger. Only when the log has grown beyond what THIS store itself
        wrote does it read (and parse) the delta; only when the ledger's
        mtime moved does it reload. Without this, a long-lived SessionStore
        (the daemon, an SDK Authorizer, a gateway) can silently diverge from
        disk truth whenever another process — the in-process fallback while
        the daemon was briefly down, a second gateway process — appended
        entries this store never saw: an action recorded by one enforcement
        point, invisible to another deciding the very next call.
        """
        if self.path:
            try:
                size = os.path.getsize(self.path)
            except OSError:
                size = self._file_offset
            if size > self._file_offset:
                try:
                    with open(self.path) as f:
                        f.seek(self._file_offset)
                        new_data = f.read()
                except OSError:
                    new_data = ""
                for line in new_data.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        continue  # tolerate a torn concurrent write
                    sid = rec.get("session_id")
                    if not sid:
                        continue
                    self._sessions.setdefault(sid, []).append(rec["entry"])
                    self._sessions[sid] = _compact_session(self._sessions[sid])
                    ts = parse_ts(rec["entry"].get("timestamp"))
                    if ts is not None:
                        self._touched[sid] = max(self._touched.get(sid, ts), ts)
                self._file_offset = size
            elif size < self._file_offset:
                # The file is smaller than what we've read — someone else
                # compacted it. Our in-memory state is still valid (compaction
                # never removes anything a live TTL/entry cap wouldn't also
                # have dropped from THIS store eventually); just stop tracking
                # bytes that no longer exist.
                self._file_offset = size
        if self._ppath:
            try:
                mtime = os.path.getmtime(self._ppath)
            except OSError:
                mtime = None
            if mtime is not None and mtime != self._ppath_mtime:
                self._load_principals()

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

        Syncs with disk first, independent of whether ``history()`` was
        called first — a caller must not have to know the right call order to
        get a correct answer.
        """
        key = self._principal_key(principal)
        if key is None:
            return []
        now = now_ts if now_ts is not None else time.time()
        with self._lock:
            self._sync_locked()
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
                # We just wrote it ourselves — record our own mtime so
                # _sync_locked() doesn't immediately re-read what we wrote.
                self._ppath_mtime = os.path.getmtime(self._ppath)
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
        now = parse_ts(request.timestamp) or time.time()
        with self._lock:
            # Catch up on anything another process wrote first, so we append
            # to (and evict/compact against) a current view, not a stale one.
            self._sync_locked()
            self._sessions.setdefault(session_id, []).append(entry)
            self._sessions[session_id] = _compact_session(self._sessions[session_id])
            self._touched[session_id] = now
            if self.path:
                os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
                with open(self.path, "a") as f:
                    f.write(json.dumps({"session_id": session_id, "entry": entry}) + "\n")
                # Re-stat rather than add byte counts: this is the true
                # absolute end of file, which is what a later seek() needs —
                # arithmetic on a possibly-stale offset would seek to the
                # wrong position if another process wrote in between.
                try:
                    self._file_offset = os.path.getsize(self.path)
                except OSError:
                    pass
            if cat in ("read", "credential"):
                self._update_principal_ledger(principal, cat, cls, now)
            self._evict_stale_sessions(now)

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
            self._touched.setdefault(session_id, time.time())

    # --- GC: bound memory (and, throttled, disk) over a long daemon lifetime --

    def _evict_stale_sessions(self, now: float) -> None:
        """Drop sessions untouched for session_ttl. Called with the lock held.

        This is what actually bounds a long-lived daemon's memory: the
        per-session entry cap (_compact_session) bounds any ONE session, but
        without this a daemon that lives for weeks accumulates one dict entry
        per distinct session_id it has ever seen, forever. Eviction is
        fail-safe: a resumed stale session just re-verifies
        (context.unverified_session) rather than silently keeping ancient
        state around.
        """
        stale = [sid for sid, ts in self._touched.items() if now - ts > self.session_ttl]
        for sid in stale:
            self._sessions.pop(sid, None)
            self._touched.pop(sid, None)
        if stale:
            self._evictions_since_compact += len(stale)
            if (self.path and
                    self._evictions_since_compact >= _COMPACT_EVICTIONS_THRESHOLD):
                self._compact_locked()

    def _compact_locked(self) -> None:
        """Rewrite the on-disk log to match current in-memory state. Lock held.

        The JSONL file is append-only in the hot path by design (durability
        without read-modify-write on every decision), so eviction alone never
        shrinks it. Throttled to fire only after enough stale sessions have
        accumulated, so the (fresh-store-per-call) in-process fallback path —
        which rarely evicts more than one session per call — essentially never
        pays for a rewrite; only a long-lived daemon does, which is also the
        only place the file actually grows without bound.
        """
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w") as f:
                for sid, entries in self._sessions.items():
                    for entry in entries:
                        f.write(json.dumps({"session_id": sid, "entry": entry}) + "\n")
            os.replace(tmp, self.path)
            self._file_offset = os.path.getsize(self.path)
        except OSError:
            pass  # best-effort — the uncompacted file is still correct, just larger
        self._evictions_since_compact = 0

    def compact(self) -> None:
        """Rewrite the on-disk log to match current in-memory state now.

        Exposed for callers that want to reclaim disk on their own schedule
        (e.g. a cron alongside ``hook.verify``) rather than waiting for the
        eviction threshold.
        """
        with self._lock:
            if self.path:
                self._compact_locked()
