from __future__ import annotations

import sys
import time
from pathlib import Path
from typing import List, Optional

from .algo_registry import ALGOS
from .crack_verifiers import SALT_NONE, make_verifier
from .hash_identifier import identify
from .rules_engine import mangle
from .ui_primitives import err, progress_bar
from .wordlist_builtin import builtin_wordlist

# ═══════════════════════════════════════════════════════════════
# CRACK ENGINE
# ═══════════════════════════════════════════════════════════════

class CrackResult:
    __slots__ = ("hash", "algo", "password", "tried", "seconds", "status")

    def __init__(self, hsh: str, algo: str) -> None:
        self.hash     = hsh
        self.algo     = algo
        self.password = None   # type: Optional[str]
        self.tried    = 0
        self.seconds  = 0.0
        self.status   = "uncracked"

def iter_wordlist(path: Optional[str]) -> List[str]:
    """Load candidate words from a file, or the built-in list if path is None."""
    if not path:
        return builtin_wordlist()
    p = Path(path).expanduser()
    words: List[str] = []
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                w = line.rstrip("\r\n")
                if w:
                    words.append(w)
    except OSError as e:
        err(f"Cannot read wordlist: {e}")
    return words

def crack_hash(target: str, algo: str, words: List[str], rules: List[str],
               salt: str = "", salt_mode: str = SALT_NONE,
               cap: int = 64, max_candidates: int = 5_000_000,
               progress: bool = False) -> CrackResult:
    """Attempt to recover a password for a single hash."""
    res = CrackResult(target, algo)
    verifier = make_verifier(algo, target, salt, salt_mode)
    t0 = time.time()
    if verifier is None:
        res.status = "unsupported"
        res.seconds = 0.0
        return res

    tried = 0
    total = len(words)
    last_draw = 0.0
    for idx, base in enumerate(words):
        for cand in mangle(base, rules, cap):
            tried += 1
            if tried > max_candidates:
                res.status = "exhausted"
                res.tried = tried
                res.seconds = time.time() - t0
                return res
            try:
                if verifier(cand):
                    res.password = cand
                    res.status = "cracked"
                    res.tried = tried
                    res.seconds = time.time() - t0
                    return res
            except Exception:
                continue
        if progress and total and (time.time() - last_draw) > 0.2:
            sys.stdout.write("\r" + progress_bar(idx + 1, total,
                             label=f"{tried:,} tried"))
            sys.stdout.flush()
            last_draw = time.time()
    if progress:
        sys.stdout.write("\r" + " " * 70 + "\r")
        sys.stdout.flush()
    res.tried = tried
    res.seconds = time.time() - t0
    res.status = "uncracked"
    return res

def best_crack_algo(target: str) -> Optional[str]:
    """Pick the most likely *crackable* algorithm for a hash."""
    for cand in identify(target):
        a = ALGOS.get(cand.algo)
        if a and a.crackable:
            return cand.algo
    return None
