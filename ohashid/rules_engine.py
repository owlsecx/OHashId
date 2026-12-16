from __future__ import annotations

from typing import Dict, List

# ═══════════════════════════════════════════════════════════════
# RULES / MANGLING ENGINE
# ═══════════════════════════════════════════════════════════════

_LEET_MAP = {
    "a": "4", "e": "3", "i": "1", "o": "0",
    "s": "5", "t": "7", "l": "1", "b": "8", "g": "9",
}

_COMMON_SUFFIX_DIGITS = ["1", "12", "123", "1234", "12345", "123456",
                         "0", "00", "007", "01", "69", "99", "11", "22", "77", "321"]
_COMMON_SYMBOLS = ["!", "@", "#", "$", "?", ".", "*", "_", "123!", "!@#"]

def _year_range(start: int = 1970, end: int = 2027) -> List[str]:
    return [str(y) for y in range(end, start - 1, -1)]

def _leet_variants(word: str, cap: int = 8) -> List[str]:
    """Produce a bounded set of leet substitutions for a word."""
    out = {word}
    simple = "".join(_LEET_MAP.get(c.lower(), c) for c in word)
    out.add(simple)
    # one-substitution-at-a-time variants
    for i, ch in enumerate(word):
        repl = _LEET_MAP.get(ch.lower())
        if repl:
            out.add(word[:i] + repl + word[i+1:])
            if len(out) >= cap:
                break
    return list(out)[:cap]

def parse_rules(spec: str) -> List[str]:
    valid = {"none", "case", "leet", "digits", "years", "symbols",
             "prepend", "reverse", "capitalize", "all"}
    rules = [r.strip().lower() for r in (spec or "").split(",") if r.strip()]
    rules = [r for r in rules if r in valid]
    if "all" in rules:
        return ["case", "capitalize", "leet", "digits", "years", "symbols",
                "prepend", "reverse"]
    return rules or ["none"]

def mangle(word: str, rules: List[str], cap: int) -> List[str]:
    """Generate candidate passwords from a base word, bounded by cap."""
    seen: Dict[str, None] = {}
    def add(w: str) -> bool:
        if w and w not in seen:
            seen[w] = None
        return len(seen) < cap

    base = [word]
    if "case" in rules:
        base += [word.lower(), word.upper()]
    if "capitalize" in rules and word:
        base += [word.capitalize(), word[0].lower() + word[1:] if len(word) > 1 else word]
    if "reverse" in rules:
        base += [word[::-1]]
    if "leet" in rules:
        extra = []
        for b in base:
            extra += _leet_variants(b, cap=6)
        base += extra

    # dedupe base while preserving order
    bseen: Dict[str, None] = {}
    nbase = []
    for b in base:
        if b not in bseen:
            bseen[b] = None
            nbase.append(b)
    base = nbase

    for b in base:
        if not add(b):
            return list(seen)
    # suffix / prefix mutations layered on the base forms
    suffixes: List[str] = []
    if "digits" in rules:
        suffixes += _COMMON_SUFFIX_DIGITS
    if "years" in rules:
        suffixes += _year_range()
    if "symbols" in rules:
        suffixes += _COMMON_SYMBOLS
    for b in base:
        for suf in suffixes:
            if not add(b + suf):
                return list(seen)
        if "prepend" in rules:
            for suf in (_COMMON_SUFFIX_DIGITS + _COMMON_SYMBOLS):
                if not add(suf + b):
                    return list(seen)
    return list(seen)
