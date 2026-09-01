"""Integrity of the control plane — is the policy that's running the one you wrote?

A policy engine that an agent can quietly edit is theatre. There are two halves to
defending it, and only one is fully enforceable on a single-user machine:

  1. **Prevention** — the enforcement point refuses tool calls that write to its
     own configuration (see the ``self-protection`` rules in the policies). This
     is real: the agent's writes go through the gate like any other action.
  2. **Detection** — a manifest of SHA-256 hashes over the control-plane files,
     verified at load and by ``python -m hook.verify``. Every decision record can
     carry a short config fingerprint, so drift is visible in the audit trail.

**Honest limitation:** when the agent runs as the same OS user as the PDP, no
same-uid mechanism is tamper-*proof* — a determined process can rewrite the
manifest along with the policy. This is tamper-*evident*, which is the right
guarantee for a laptop. Real isolation needs a different uid, a root-owned
manifest, or a remote PDP; the shape of this module is designed so that moving
the manifest out of reach is the only change required.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

MANIFEST_VERSION = 1


def file_hash(path: str) -> Optional[str]:
    """SHA-256 of a file, or None if it does not exist."""
    path = os.path.expanduser(path)
    if not os.path.isfile(path):
        return None
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def config_fingerprint(paths: Iterable[str]) -> str:
    """A short, order-independent fingerprint of the active control plane.

    Stamped into Policy Decision Records so a decision can be tied to the exact
    configuration that produced it — and so a change of configuration between two
    decisions is visible after the fact.
    """
    parts = []
    for p in sorted(set(os.path.expanduser(x) for x in paths if x)):
        parts.append(f"{os.path.basename(p)}:{file_hash(p) or 'absent'}")
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]


@dataclass
class Manifest:
    """Recorded hashes of the control-plane files."""

    files: dict[str, Optional[str]] = field(default_factory=dict)
    version: int = MANIFEST_VERSION

    @classmethod
    def capture(cls, paths: Iterable[str]) -> "Manifest":
        return cls(files={os.path.expanduser(p): file_hash(p)
                          for p in paths if p})

    def save(self, path: str) -> None:
        path = os.path.expanduser(path)
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w") as f:
            json.dump({"version": self.version, "files": self.files}, f, indent=2)
        try:
            os.chmod(path, 0o400)  # read-only; a rewrite has to be deliberate
        except OSError:
            pass

    @classmethod
    def load(cls, path: str) -> Optional["Manifest"]:
        path = os.path.expanduser(path)
        if not os.path.isfile(path):
            return None
        try:
            with open(path) as f:
                d = json.load(f)
        except (OSError, json.JSONDecodeError):
            return None
        return cls(files=d.get("files") or {}, version=d.get("version", 1))

    def verify(self) -> list[dict[str, Any]]:
        """Return one entry per file whose hash no longer matches (empty = clean)."""
        drift: list[dict[str, Any]] = []
        for path, expected in self.files.items():
            actual = file_hash(path)
            if actual != expected:
                drift.append({
                    "path": path,
                    "expected": expected,
                    "actual": actual,
                    "status": ("deleted" if actual is None else
                               "created" if expected is None else "modified"),
                })
        return drift
