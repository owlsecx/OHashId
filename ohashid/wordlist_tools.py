from __future__ import annotations

import string
from typing import Any, Dict, List

from .crack_engine import iter_wordlist

# ═══════════════════════════════════════════════════════════════
# WORDLIST TOOLS
# ═══════════════════════════════════════════════════════════════

def wl_from_pattern(pattern: str, limit: int = 100000) -> List[str]:
    """Expand a simple pattern. ?d digit, ?l lower, ?u upper, ?s symbol.
    Literal text is kept. Bounded by `limit`."""
    charsets = {
        "d": string.digits,
        "l": string.ascii_lowercase,
        "u": string.ascii_uppercase,
        "s": "!@#$%&*?",
        "a": string.ascii_letters + string.digits,
    }
    # tokenise
    tokens: List[Any] = []
    i = 0
    while i < len(pattern):
        if pattern[i] == "?" and i + 1 < len(pattern):
            cs = charsets.get(pattern[i+1])
            if cs is not None:
                tokens.append(cs)
                i += 2
                continue
        tokens.append(pattern[i])
        i += 1
    # estimate size
    size = 1
    for t in tokens:
        size *= len(t) if isinstance(t, str) and len(t) > 1 else 1
    results: List[str] = []
    def rec(prefix: str, pos: int) -> None:
        if len(results) >= limit:
            return
        if pos == len(tokens):
            results.append(prefix)
            return
        t = tokens[pos]
        if isinstance(t, str) and len(t) == 1:
            rec(prefix + t, pos + 1)
        else:
            for ch in t:
                if len(results) >= limit:
                    return
                rec(prefix + ch, pos + 1)
    rec("", 0)
    return results

def wl_combine(paths: List[str]) -> List[str]:
    out: List[str] = []
    for p in paths:
        out.extend(iter_wordlist(p))
    return out

def wl_dedupe(words: List[str]) -> List[str]:
    seen: Dict[str, None] = {}
    for w in words:
        if w not in seen:
            seen[w] = None
    return list(seen)

def wl_stats(words: List[str]) -> Dict[str, Any]:
    if not words:
        return {"count": 0}
    lengths = [len(w) for w in words]
    uniq = len(set(words))
    return {
        "count":    len(words),
        "unique":   uniq,
        "dupes":    len(words) - uniq,
        "min_len":  min(lengths),
        "max_len":  max(lengths),
        "avg_len":  round(sum(lengths) / len(lengths), 2),
        "has_digit": sum(1 for w in words if any(c.isdigit() for c in w)),
        "has_upper": sum(1 for w in words if any(c.isupper() for c in w)),
        "has_symbol": sum(1 for w in words if any(not c.isalnum() for c in w)),
    }
