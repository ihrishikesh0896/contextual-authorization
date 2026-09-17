"""Hash-chained audit log — tamper-evidence over the PDR trail.

The audit log (``audit.jsonl``) is the record enforcement decisions are judged
by after the fact: "did the gate actually deny this?", "what did it see?".
Append-only-by-convention is not the same as tamper-evident: the agent runs as
the same user that owns the file, so nothing stopped ``: > audit.jsonl`` or a
surgical edit of one line from rewriting history (the self-protection rule
blocks the FIRST of those; nothing previously caught the second).

Each record here commits to the hash of the one before it — the same
construction a blockchain or a Merkle-ish append log uses:

    hash[n] = SHA-256(prev_hash[n-1] + canonical_json(record[n]))

Editing, deleting, or reordering any record changes the hash the *next*
record committed to, so ``verify_chain`` finds the exact point the chain
breaks. This is tamper-*evident*, not tamper-*proof*: a same-uid attacker who
edits a record can also recompute the chain from that point forward — see
``../references/trust-model.md`` for the same honest limitation the integrity
manifest already documents. What this defeats is casual/partial tampering
(fix one line, forget the trailing chain) and, combined with
``engine.integrity``'s config-fingerprint-per-record, makes a full rewrite
detectable by anyone who kept an independent copy of the tail.
"""

from __future__ import annotations

import hashlib
import json
import os
from typing import Any, Optional

_TAIL_CHUNK = 4096


def _canonical(record: dict[str, Any]) -> str:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), default=str)


def _record_hash(record: dict[str, Any], prev_hash: Optional[str]) -> str:
    h = hashlib.sha256()
    h.update((prev_hash or "").encode())
    h.update(_canonical(record).encode())
    return h.hexdigest()


def _tail_line(path: str) -> Optional[str]:
    """The last non-empty line of a file, read backward in chunks.

    Every append needs only the immediately prior record's hash, and audit
    logs grow without bound — reading the whole file per append would make
    logging cost scale with the log's lifetime instead of staying constant.
    """
    try:
        size = os.path.getsize(path)
    except OSError:
        return None
    if size == 0:
        return None
    with open(path, "rb") as f:
        buf = b""
        pos = size
        while pos > 0:
            step = min(_TAIL_CHUNK, pos)
            pos -= step
            f.seek(pos)
            buf = f.read(step) + buf
            if buf.rstrip(b"\n").count(b"\n") >= 1 or pos == 0:
                break
        for raw in reversed(buf.rstrip(b"\n").split(b"\n")):
            raw = raw.strip()
            if raw:
                return raw.decode()
    return None


def append_signed(path: str, record: dict[str, Any]) -> dict[str, Any]:
    """Append ``record`` to ``path`` chained to the prior line's hash.

    Returns the record as written (with its ``chain`` block attached).
    Best-effort, matching the existing posture of every audit write in this
    codebase: a logging failure must never crash the enforcement point, so
    I/O errors here are swallowed rather than raised.
    """
    prev_hash = None
    prev_seq = -1
    last = _tail_line(path) if os.path.exists(path) else None
    if last:
        try:
            prev = json.loads(last)
            chain = prev.get("chain") or {}
            prev_hash = chain.get("hash")
            prev_seq = chain.get("seq", -1)
        except json.JSONDecodeError:
            pass  # a torn last write — chain from here; verify_chain flags the gap
    base = dict(record)
    base.pop("chain", None)
    seq = (prev_seq if isinstance(prev_seq, int) else -1) + 1
    signed = {**base, "chain": {"seq": seq, "prev": prev_hash,
                                "hash": _record_hash(base, prev_hash)}}
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "a") as f:
            f.write(json.dumps(signed) + "\n")
    except OSError:
        pass
    return signed


def verify_chain(path: str, window: Optional[int] = None) -> dict[str, Any]:
    """Recompute the hash chain over ``path`` and report the first break.

    ``window`` limits the scan to the last N records — a cheap, frequent spot
    check (what ``hook.verify`` runs by default): the first record in the
    window seeds trust from its own claimed hash rather than verifying it
    against a true predecessor, so this catches tampering *within* the
    window but not a full rewrite that starts before it. Pass ``window=None``
    for a full, genesis-anchored audit that catches everything, at the cost
    of reading the whole file.

    Records written before this feature existed (no ``chain`` key) are not a
    tamper signal — they just restart the chain from that point, exactly as
    ``append_signed`` does when it finds no prior chained record.

    Returns ``{"records": N, "broken_at": seq|None, "reason": str|None}``.
    """
    if not os.path.exists(path):
        return {"records": 0, "broken_at": None, "reason": None}
    try:
        with open(path) as f:
            lines = f.readlines()
    except OSError:
        return {"records": 0, "broken_at": None, "reason": "unreadable"}
    if window:
        lines = lines[-window:]

    prev_hash = None
    seeded = window is None  # full scan starts from genesis (prev_hash=None)
    count = 0
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            return {"records": count, "broken_at": None, "reason": "unparseable record"}
        chain = rec.get("chain")
        count += 1
        if not chain:
            prev_hash = None
            seeded = True
            continue
        if not seeded:
            # Windowed mode: trust the first record's own committed hash as
            # the seed — its true predecessor is outside the window.
            prev_hash = chain.get("hash")
            seeded = True
            continue
        base = {k: v for k, v in rec.items() if k != "chain"}
        if chain.get("prev") != prev_hash:
            return {"records": count, "broken_at": chain.get("seq"),
                    "reason": "prev-hash mismatch — a record was removed or reordered"}
        expected = _record_hash(base, prev_hash)
        if chain.get("hash") != expected:
            return {"records": count, "broken_at": chain.get("seq"),
                    "reason": "hash mismatch — record modified after being written"}
        prev_hash = chain["hash"]
    return {"records": count, "broken_at": None, "reason": None}
