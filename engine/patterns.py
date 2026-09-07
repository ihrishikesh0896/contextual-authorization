"""Backtracking-safe handling of operator-supplied regexes.

The engine matches operator-written patterns — policy ``~regex`` conditions,
``resources.yaml`` match rules — against *agent-controlled* strings: commands,
paths, tool arguments. That pairing is a ReDoS vector: a pathological pattern
like ``(a+)+$`` needs only ~26 attacker-chosen characters to hang ``re.search``
for seconds, and a hung hook hits Claude Code's timeout and **fails open**. So
catastrophic backtracking converts one policy typo into a bypass of the whole
gate — the input is the attacker's even though the pattern is yours.

Defence in layers, all stdlib:

  1. **load-time rejection** — a pattern whose parse tree nests an unbounded
     quantifier inside another repeated group (the classic ReDoS shape, e.g.
     ``(\\w+\\.)+``) is refused when the policy or resource file loads, with an
     error naming the pattern. The operator learns at edit time, never at
     decision time.
  2. **input cap** — matched text is truncated to ``MAX_INPUT`` (4096: longer
     than any real path or ARN), so even a merely-polynomial pattern stays
     bounded at decision time.
  3. **compile + validation caches** — each pattern is parsed and compiled
     once, not once per decision.

``safe_search`` additionally refuses to match a pattern that fails validation:
if an unsafe pattern somehow reaches decision time, it never matches rather
than never returning. Load-time rejection is the real control; this is the
backstop that keeps the failure bounded.
"""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Optional

try:  # Python 3.11+ moved sre_parse; both expose parse() and MAXREPEAT
    from re import _parser as _sre  # type: ignore[attr-defined]
except ImportError:  # pragma: no cover
    import sre_parse as _sre  # type: ignore[no-redef]

MAX_INPUT = 4096
# A bounded repeat this large backtracks like an unbounded one.
_EFFECTIVELY_UNBOUNDED = 32


def _subpatterns(av):
    """Yield every sre SubPattern nested anywhere inside an argument tuple."""
    stack = [av]
    while stack:
        x = stack.pop()
        if isinstance(x, (tuple, list)):
            stack.extend(x)
        elif hasattr(x, "data"):  # sre_parse.SubPattern
            yield x


def _nests_quantifiers(parsed, inside_repeat: bool = False) -> bool:
    for op, av in parsed:
        if str(op) in ("MAX_REPEAT", "MIN_REPEAT"):
            _mn, mx, sub = av
            unbounded = mx == _sre.MAXREPEAT or mx >= _EFFECTIVELY_UNBOUNDED
            if unbounded and inside_repeat:
                return True
            if _nests_quantifiers(sub, inside_repeat or unbounded):
                return True
        else:
            for sub in _subpatterns(av):
                if _nests_quantifiers(sub, inside_repeat):
                    return True
    return False


@lru_cache(maxsize=512)
def validate_pattern(pattern: str) -> Optional[str]:
    """Why this pattern must not be matched against untrusted input, or None."""
    try:
        parsed = _sre.parse(pattern)
    except (re.error, ValueError, OverflowError) as e:
        return f"invalid regex: {e}"
    if _nests_quantifiers(parsed):
        return ("unsafe regex: an unbounded quantifier inside a repeated group "
                "backtracks catastrophically on adversarial input; flatten the "
                "repetition (e.g. `(\\w+\\.)+` -> `[\\w.]+`)")
    return None


@lru_cache(maxsize=512)
def compile_cached(pattern: str, flags: int = 0) -> Optional[re.Pattern]:
    """Compiled pattern, or None when it does not compile."""
    try:
        return re.compile(pattern, flags)
    except re.error:
        return None


def safe_search(pattern: str, text: str, flags: int = 0) -> bool:
    """``re.search`` bounded for untrusted input: validated pattern, cached
    compile, text capped at MAX_INPUT. Unsafe or invalid patterns never match."""
    if validate_pattern(pattern) is not None:
        return False
    rx = compile_cached(pattern, flags)
    return bool(rx and rx.search(text[:MAX_INPUT]))
