from __future__ import annotations

import string
import sys
import time
from typing import List

from .colour_design_system import C, color
from .config import CONFIG
from .crack_engine import CrackResult, best_crack_algo
from .crack_verifiers import SALT_CRYPT, SALT_NONE, make_verifier
from .render_helpers import render_crack_result
from .save_clipboard import offer_clipboard
from .ui_primitives import ask, confirm, info, print_header, warn

# ═══════════════════════════════════════════════════════════════
# BRUTE-FORCE (bounded)  &  COMBINATOR
# ───────────────────────────────────────────────────────────────
# OHashId is a dictionary tool first; this is a small, explicitly
# bounded incremental mode for very short passwords only.
# ═══════════════════════════════════════════════════════════════

import itertools as _itertools

_BRUTE_SETS = {
    "digits":  string.digits,
    "lower":   string.ascii_lowercase,
    "upper":   string.ascii_uppercase,
    "alpha":   string.ascii_letters,
    "alnum":   string.ascii_letters + string.digits,
    "all":     string.ascii_letters + string.digits + "!@#$%^&*",
}

def brute_force(target: str, algo: str, charset: str, max_len: int,
                salt: str = "", salt_mode: str = SALT_NONE,
                max_candidates: int = 5_000_000,
                progress: bool = False) -> CrackResult:
    """Try every string up to max_len over charset. Strictly bounded."""
    res = CrackResult(target, algo)
    verifier = make_verifier(algo, target, salt, salt_mode)
    t0 = time.time()
    if verifier is None:
        res.status = "unsupported"
        return res
    tried = 0
    for length in range(1, max_len + 1):
        for combo in _itertools.product(charset, repeat=length):
            tried += 1
            if tried > max_candidates:
                res.status = "exhausted"
                res.tried = tried
                res.seconds = time.time() - t0
                return res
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
        if progress:
            sys.stdout.write(f"\r  {color('[*]', C.YELLOW)} length {length}/{max_len} "
                             f"— {tried:,} tried")
            sys.stdout.flush()
    if progress:
        sys.stdout.write("\r" + " " * 70 + "\r")
    res.tried = tried
    res.seconds = time.time() - t0
    res.status = "uncracked"
    return res

def combinator(words_a: List[str], words_b: List[str], sep: str = "",
               limit: int = 1_000_000) -> List[str]:
    """Produce word_a + sep + word_b combinations, bounded by limit."""
    out: List[str] = []
    for a in words_a:
        for b in words_b:
            out.append(a + sep + b)
            if len(out) >= limit:
                return out
    return out

def module_brute() -> None:
    from .interactive_modules import _choose_algo, _choose_salt
    print_header("Bounded Brute-Force")
    warn("Brute-force grows exponentially — keep lengths tiny (≤5).")
    h = ask("Hash to crack")
    if not h:
        return
    default = best_crack_algo(h)
    algo = _choose_algo(default)
    if not algo:
        return
    print()
    print(color("  ┌─ Character set", C.YELLOW + C.BOLD))
    for i, (name, cs) in enumerate(_BRUTE_SETS.items(), 1):
        print(f"  {color(f'[{i}]', C.GREEN)} {name:<8} ({len(cs)} chars)")
    ch = ask("Choose [1]") or "1"
    names = list(_BRUTE_SETS)
    cs = _BRUTE_SETS[names[int(ch)-1]] if ch.isdigit() and 1 <= int(ch) <= len(names) \
        else _BRUTE_SETS["digits"]
    ml = ask("Max length", "4")
    try:
        max_len = max(1, min(6, int(ml)))
    except ValueError:
        max_len = 4
    if algo in ("md5crypt", "sha256crypt", "sha512crypt"):
        salt, salt_mode = "", SALT_CRYPT
    else:
        salt, salt_mode = _choose_salt()
    space = sum(len(cs) ** n for n in range(1, max_len + 1))
    info(f"Search space ≈ {space:,} candidates.")
    if space > 50_000_000 and not confirm("That is large — continue?", False):
        return
    print()
    info("Brute-forcing… (Ctrl-C to stop)")
    try:
        r = brute_force(h, algo, cs, max_len, salt, salt_mode,
                        int(CONFIG.get("max_candidates", 5_000_000)),
                        progress=CONFIG.get("show_progress", True))
    except KeyboardInterrupt:
        warn("Brute-force cancelled."); return
    render_crack_result(r)
    if r.password:
        offer_clipboard(r.password)
