"""Derive session-level facts from an agent's action history.

This is the module that turns the interview's most important technical claim —
"authorization must become session-aware" (sections 12-13) — into concrete,
matchable facts. Two individually-harmless actions can compose into a
data-flow violation:

    read(private DB)  ->  write(public Notion page)

so the engine cannot decide on the final action alone.

Three session models coexist here, from blunt to precise:

* **High-water marks** — the most sensitive classification read and the widest
  exposure written, anywhere in the session. Conservative fallback: one
  confidential read taints everything after it.
* **Taint lineage** — steps may label outputs (``data.produces``) and inputs
  (``data.consumes``). The taint map tracks the max classification flowing into
  each labelled item, so a public-derived summary can be published even after
  the session read confidential data elsewhere.
* **Velocity** — when steps carry timestamps, the analyser derives rate facts
  (duration, actions/minute, destructive actions in the last 60s). Machine
  speed is half the threat model; these facts let policy see it.

Plus the ordered ``category_sequence``, which the match DSL can test for
kill-chain subsequences like ``[credential, privilege]``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from .classifier import classify
from .model import Action, ActionCategory, Resource, rank


def parse_ts(value: Any) -> Optional[float]:
    """Parse an epoch number or ISO 8601 string into epoch seconds."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            return None
    return None


@dataclass
class SessionFacts:
    length: int = 0
    categories: set[str] = field(default_factory=set)
    category_sequence: list[str] = field(default_factory=list)
    accessed_credentials: bool = False
    touched_production: bool = False
    performed_privilege_escalation: bool = False
    # high-water mark of the classification of any data the agent has *read*.
    read_max_classification: str | None = None
    read_max_classification_rank: int = -1
    # the widest exposure the agent has *written* to so far.
    write_max_exposure: str | None = None
    # taint lineage: labelled item -> max classification rank flowing into it.
    taints: dict[str, int] = field(default_factory=dict)
    # velocity (None/0 when timestamps are absent).
    duration_seconds: float | None = None
    actions_per_minute: float | None = None
    destructive_last_60s: int = 0

    def as_namespace(self) -> dict[str, Any]:
        """Flatten into the ``session.*`` fact namespace used by matching."""
        return {
            "session.length": self.length,
            "session.categories": sorted(self.categories),
            "session.category_sequence": list(self.category_sequence),
            "session.accessed_credentials": self.accessed_credentials,
            "session.touched_production": self.touched_production,
            "session.performed_privilege_escalation": self.performed_privilege_escalation,
            "session.read_max_classification": self.read_max_classification,
            "session.write_max_exposure": self.write_max_exposure,
            "session.duration_seconds": self.duration_seconds,
            "session.actions_per_minute": self.actions_per_minute,
            "session.destructive_last_60s": self.destructive_last_60s,
        }


_READ_LIKE = {ActionCategory.READ, ActionCategory.CREDENTIAL}
_WRITE_LIKE = {
    ActionCategory.WRITE,
    ActionCategory.NETWORK_EGRESS,
    ActionCategory.DESTRUCTIVE,
}

_VELOCITY_WINDOW_S = 60.0


def analyse(history: list[dict[str, Any]], now_ts: float | None = None) -> SessionFacts:
    """Fold a list of prior action dicts into SessionFacts.

    ``now_ts`` is the current request's timestamp (epoch seconds); velocity
    windows are measured back from it. Without it, the latest history timestamp
    stands in.
    """
    facts = SessionFacts(length=len(history))
    timestamps: list[tuple[float | None, ActionCategory]] = []

    for entry in history:
        action = Action.from_dict(entry.get("action", {}) or {})
        resource = Resource.from_dict(entry.get("resource", {}) or {})
        data = entry.get("data", {}) or {}
        category = classify(action)
        facts.categories.add(category.value)
        facts.category_sequence.append(category.value)
        timestamps.append((parse_ts(entry.get("timestamp")), category))

        if category is ActionCategory.CREDENTIAL:
            facts.accessed_credentials = True
        if category is ActionCategory.PRIVILEGE:
            facts.performed_privilege_escalation = True
        if resource.environment == "production":
            facts.touched_production = True

        # Track the most sensitive data the agent has read. Prefer an explicit
        # data classification, fall back to the resource classification.
        cls = data.get("classification") or resource.classification
        cls_rank = rank("classification", cls) if cls else -1
        if category in _READ_LIKE and cls_rank > facts.read_max_classification_rank:
            facts.read_max_classification_rank = cls_rank
            facts.read_max_classification = cls

        # Taint lineage: the output of this step carries the max of its own
        # classification and the taint of everything it declared as input.
        produces = data.get("produces")
        consumes = data.get("consumes")
        if produces:
            inflow = max(
                (facts.taints.get(c, -1) for c in (consumes or [])), default=-1
            )
            facts.taints[produces] = max(cls_rank, inflow)

        # Track the widest sink the agent has written to.
        if category in _WRITE_LIKE and resource.exposure:
            cur = rank("exposure", facts.write_max_exposure) if facts.write_max_exposure else -1
            if rank("exposure", resource.exposure) > cur:
                facts.write_max_exposure = resource.exposure

    # --- velocity ---------------------------------------------------------
    known = [t for t, _ in timestamps if t is not None]
    if known:
        now = now_ts if now_ts is not None else max(known)
        duration = max(0.0, now - min(known))
        facts.duration_seconds = round(duration, 3)
        if duration > 0:
            # clamp to a 1s floor so a burst in the same second isn't infinite
            facts.actions_per_minute = round(
                len(history) * 60.0 / max(duration, 1.0), 1
            )
        facts.destructive_last_60s = sum(
            1 for t, cat in timestamps
            if t is not None
            and cat is ActionCategory.DESTRUCTIVE
            and 0 <= now - t <= _VELOCITY_WINDOW_S
        )

    return facts
