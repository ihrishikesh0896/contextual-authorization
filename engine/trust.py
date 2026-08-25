"""The trust boundary for authorization requests.

An authorization request describes *the very agent being authorized*. That agent
may be adversarial, prompt-injected, or simply buggy, so fields it supplies
about itself cannot be treated as authoritative. Three fields are dangerous to
accept at face value:

  ``action.category``  — declaring ``category: read`` on ``delete_db_instance``
                         bypasses every category-based rule in the policy.
  ``session.history``  — omitting the prior credential read defeats kill-chain
                         and data-flow detection.
  ``data.consumes``    — declaring ``consumes: []`` suppresses taint and makes
                         an exfiltration look clean.

So the engine distinguishes who is speaking:

* **Enforcement mode** (the default) — the request comes from, or is influenced
  by, the subject. Self-declared dangerous fields are dropped unless the
  enforcement point explicitly attests them, and missing context fails *closed*.
* **Analysis mode** — an operator is exploring policy behaviour offline (CLI
  replay, the what-if matrix, the webapp playground). The human author of the
  file is the source of truth, so declared fields are honoured. Analysis mode
  must never sit in a live enforcement path.

An enforcement point that genuinely authenticates a field lists it in the
request's ``attested`` array. A PEP that resolves a resource ARN to a real
environment tag, for example, may attest ``resource.environment``; an MCP
gateway that observes the actual tool call may attest ``action.category``.
Attestation is a claim by the PEP, not by the agent — only include fields your
enforcement point actually derived itself.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Iterable

# Fields an agent could lie about to weaken its own authorization. Each must be
# attested by the enforcement point to be honoured in enforcement mode.
ACTION_CATEGORY = "action.category"
SESSION_HISTORY = "session.history"
DATA_LINEAGE = "data.lineage"
RESOURCE_ENVIRONMENT = "resource.environment"
RESOURCE_CLASSIFICATION = "resource.classification"
RESOURCE_EXPOSURE = "resource.exposure"

SELF_ATTESTABLE: frozenset[str] = frozenset(
    {ACTION_CATEGORY, SESSION_HISTORY, DATA_LINEAGE}
)

ATTESTABLE: frozenset[str] = SELF_ATTESTABLE | frozenset(
    {RESOURCE_ENVIRONMENT, RESOURCE_CLASSIFICATION, RESOURCE_EXPOSURE}
)


class Mode(str, Enum):
    ENFORCEMENT = "enforcement"
    ANALYSIS = "analysis"


@dataclass(frozen=True)
class Trust:
    """What the caller vouches for.

    Defaults to enforcement with nothing attested — the safe posture. Callers
    must opt *into* trusting input, never out of it.
    """

    mode: Mode = Mode.ENFORCEMENT
    attested: frozenset[str] = field(default_factory=frozenset)

    @classmethod
    def enforcement(cls, attested: Iterable[str] = ()) -> "Trust":
        return cls(Mode.ENFORCEMENT, frozenset(attested))

    @classmethod
    def analysis(cls) -> "Trust":
        """Offline exploration: the file's author is the source of truth."""
        return cls(Mode.ANALYSIS, frozenset(ATTESTABLE))

    @classmethod
    def from_request(cls, data: dict, mode: "Mode | str" = Mode.ENFORCEMENT) -> "Trust":
        """Build a Trust from a request's own ``attested`` list.

        Only meaningful when the *transport* is trusted (the PEP builds the
        request). If an agent can forge the request body it can also forge
        ``attested``, which is why enforcement points should construct Trust
        themselves rather than reading it off the wire.
        """
        mode = Mode(mode)
        claimed = data.get("attested") or []
        unknown = [f for f in claimed if f not in ATTESTABLE]
        if unknown:
            raise ValueError(f"unknown attested field(s): {unknown}")
        return cls(mode, frozenset(claimed))

    def trusts(self, field_name: str) -> bool:
        if self.mode is Mode.ANALYSIS:
            return True
        return field_name in self.attested

    @property
    def is_enforcement(self) -> bool:
        return self.mode is Mode.ENFORCEMENT


# Convenient module-level singletons.
ENFORCEMENT = Trust()
ANALYSIS = Trust.analysis()
