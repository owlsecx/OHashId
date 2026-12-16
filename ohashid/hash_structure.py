from __future__ import annotations

from typing import Any, Dict

from .colour_design_system import C, color
from .hash_identifier import _is_hex, _looks_base64
from .ui_primitives import section

# ═══════════════════════════════════════════════════════════════
# HASH STRUCTURE ANALYSIS
# ═══════════════════════════════════════════════════════════════

def analyze_structure(h: str) -> Dict[str, Any]:
    """Describe the surface features of a hash string (no cracking)."""
    s = h.strip()
    charset = set(s)
    is_hex = _is_hex(s)
    has_upper = any(c.isupper() for c in s)
    has_lower = any(c.islower() for c in s)
    has_digit = any(c.isdigit() for c in s)
    has_dollar = "$" in s
    has_colon = ":" in s
    has_brace = s.startswith("{") and "}" in s
    kind = "unknown"
    if has_dollar and s.startswith("$"):
        kind = "crypt/PHC ($scheme$...)"
    elif has_brace:
        kind = "LDAP scheme ({SCHEME}...)"
    elif s.startswith("*"):
        kind = "prefixed hex (MySQL 4.1+)"
    elif is_hex:
        kind = "pure hexadecimal"
    elif _looks_base64(s):
        kind = "base64-like"
    return {
        "length":    len(s),
        "charset":   "".join(sorted(charset)),
        "charset_n": len(charset),
        "is_hex":    is_hex,
        "has_upper": has_upper,
        "has_lower": has_lower,
        "has_digit": has_digit,
        "has_symbols": any(not c.isalnum() for c in s),
        "structure": kind,
    }

def render_structure(h: str) -> None:
    st = analyze_structure(h)
    section("Structure")
    print(f"  │ Length     : {color(str(st['length']), C.CYAN)} chars")
    print(f"  │ Structure  : {color(st['structure'], C.CYAN)}")
    print(f"  │ Hex only   : {color(str(st['is_hex']), C.CYAN)}")
    print(f"  │ Charset    : {color(str(st['charset_n']), C.CYAN)} distinct "
          f"({'upper ' if st['has_upper'] else ''}"
          f"{'lower ' if st['has_lower'] else ''}"
          f"{'digit ' if st['has_digit'] else ''}"
          f"{'sym' if st['has_symbols'] else ''})".rstrip())
