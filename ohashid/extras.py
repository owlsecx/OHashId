from __future__ import annotations

import itertools
import math
import string
import time
from typing import Dict, List, Optional

from .colour_design_system import C, color
from .crack_engine import CrackResult, best_crack_algo, crack_hash, iter_wordlist
from .crack_verifiers import SALT_NONE, make_verifier
from .hash_identifier import identify
from .ui_primitives import ask, info, print_header

# ═══════════════════════════════════════════════════════════════
# MASK ATTACK  (hashcat-style) — v2.0
# ═══════════════════════════════════════════════════════════════

_MASK_SETS = {
    "?l": string.ascii_lowercase,
    "?u": string.ascii_uppercase,
    "?d": string.digits,
    "?s": string.punctuation,
    "?a": string.ascii_letters + string.digits + string.punctuation,
    "?h": "0123456789abcdef",
    "?H": "0123456789ABCDEF",
}


def parse_mask(mask: str) -> List[str]:
    """Parse a mask into a list of per-position charset strings."""
    out: List[str] = []
    i = 0
    while i < len(mask):
        if mask[i] == "?" and i + 1 < len(mask) and mask[i:i + 2] in _MASK_SETS:
            out.append(_MASK_SETS[mask[i:i + 2]])
            i += 2
        else:
            out.append(mask[i])
            i += 1
    return out


def mask_space(mask: str) -> int:
    n = 1
    for cs in parse_mask(mask):
        n *= len(cs)
    return n


def brute_force_mask(target: str, algo: str, mask: str,
                     salt: str = "", salt_mode: str = SALT_NONE,
                     max_candidates: int = 5_000_000) -> CrackResult:
    """Try every candidate matching a hashcat-style mask (bounded)."""
    res = CrackResult(target, algo)
    sets = parse_mask(mask)
    total = 1
    for cs in sets:
        total *= len(cs)
    if total > max_candidates:
        res.status = "exhausted"
        return res
    verifier = make_verifier(algo, target, salt, salt_mode)
    if verifier is None:
        res.status = "unsupported"
        return res
    t0 = time.time()
    tried = 0
    for combo in itertools.product(*sets):
        tried += 1
        cand = "".join(combo)
        try:
            if verifier(cand):
                res.password = cand
                res.status = "cracked"
                res.tried = tried
                res.seconds = time.time() - t0
                return res
        except Exception:
            continue
    res.tried = tried
    res.seconds = time.time() - t0
    res.status = "uncracked"
    return res


# ═══════════════════════════════════════════════════════════════
# STRENGTH ASSESSMENT — v2.0
# ═══════════════════════════════════════════════════════════════

_STRENGTH_RATE = 1e10  # guesses/sec — offline GPU ballpark


def _human_time(seconds: float) -> str:
    if seconds < 1:
        return "instant"
    units = [("year", 31536000), ("day", 86400), ("hour", 3600),
             ("minute", 60), ("second", 1)]
    for name, size in units:
        if seconds >= size:
            v = seconds / size
            if v >= 1e9:
                return f"{v/1e9:.1f} billion {name}s"
            if v >= 1e6:
                return f"{v/1e6:.1f} million {name}s"
            return f"{v:.0f} {name}{'s' if v >= 2 else ''}"
    return "instant"


def assess_strength(pw: str) -> Dict:
    pool = 0
    if any(c.islower() for c in pw): pool += 26
    if any(c.isupper() for c in pw): pool += 26
    if any(c.isdigit() for c in pw): pool += 10
    if any(not c.isalnum() for c in pw): pool += 33
    pool = pool or 1
    bits = len(pw) * math.log2(pool)
    guesses = 2 ** bits
    crack = guesses / 2 / _STRENGTH_RATE
    if bits < 28:   rating = "VERY WEAK"
    elif bits < 36: rating = "WEAK"
    elif bits < 60: rating = "MODERATE"
    elif bits < 80: rating = "STRONG"
    else:           rating = "VERY STRONG"
    return {"entropy_bits": round(bits, 1), "pool": pool,
            "rating": rating, "crack_time": _human_time(crack)}


_STRENGTH_COLOR = {"VERY WEAK": C.RED, "WEAK": C.RED, "MODERATE": C.YELLOW,
                   "STRONG": C.GREEN, "VERY STRONG": C.GREEN}


def render_strength(pw: str) -> None:
    a = assess_strength(pw)
    print_header("Password Strength")
    clr = _STRENGTH_COLOR.get(a["rating"], C.WHITE)
    print(f"  Rating   : {color(a['rating'], clr)}")
    print(f"  Entropy  : {a['entropy_bits']} bits  (pool {a['pool']})")
    print(f"  Crack    : {a['crack_time']}  (offline, 1e10/s)")


# ═══════════════════════════════════════════════════════════════
# AUTO  —  identify + crack + rate every hash in a file — v2.0
# ═══════════════════════════════════════════════════════════════

def auto_process(path: str, words: List[str], rules: List[str],
                 salt: str = "", salt_mode: str = SALT_NONE) -> List[Dict]:
    rows: List[Dict] = []
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            lines = [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]
    except OSError:
        return rows
    for h in lines:
        cands = identify(h)
        algo = cands[0].algo if cands else None
        row = {"hash": h, "algo": algo, "password": None,
               "status": "unidentified" if not algo else "uncracked", "strength": None}
        if algo:
            r = crack_hash(h, algo, words, rules, salt, salt_mode)
            row["status"] = r.status
            if r.password:
                row["password"] = r.password
                row["strength"] = assess_strength(r.password)["rating"]
        rows.append(row)
    return rows


def render_auto(rows: List[Dict]) -> None:
    from .algo_registry import algo_label
    print_header("Auto-Process")
    cracked = 0
    for r in rows:
        algo = algo_label(r["algo"]) if r["algo"] else "?"
        if r["password"]:
            cracked += 1
            print(f"  {color('[✔]', C.GREEN)} {r['hash'][:40]:<42} "
                  f"{color(algo, C.CYAN):<18} → {color(r['password'], C.GREEN)} "
                  f"[{r['strength']}]")
        else:
            print(f"  {color('[✘]', C.RED)} {r['hash'][:40]:<42} "
                  f"{color(algo, C.DIM)} ({r['status']})")
    info(f"Cracked {cracked}/{len(rows)}")


# ── interactive wrappers (menu) ─────────────────────────────────
def module_auto() -> None:
    from .rules_engine import parse_rules
    print_header("Auto-Process")
    path = ask("Hash file")
    if not path:
        return
    wl = ask("Wordlist (blank = built-in)") or None
    words = iter_wordlist(wl)
    render_auto(auto_process(path, words, parse_rules("all")))


def module_strength() -> None:
    print_header("Password Strength")
    pw = ask("Password to assess")
    if pw == "":
        return
    render_strength(pw)
