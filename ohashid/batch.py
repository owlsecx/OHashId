from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .crack_engine import best_crack_algo, crack_hash
from .crack_verifiers import SALT_NONE
from .ui_primitives import err, progress_bar

# ═══════════════════════════════════════════════════════════════
# BATCH
# ═══════════════════════════════════════════════════════════════

def parse_batch_line(line: str) -> Optional[Tuple[str, str]]:
    """Parse a batch line → (user, hash). Accepts 'hash' or 'user:hash'."""
    s = line.strip()
    if not s or s.startswith("#"):
        return None
    # user:hash — but beware crypt hashes containing ':' is rare; split once.
    if ":" in s and not s.startswith("$") and not s.startswith("*"):
        user, _, rest = s.partition(":")
        rest = rest.strip()
        if rest:
            return user.strip(), rest
    return "", s

def crack_batch(path: str, words: List[str], rules: List[str],
                salt: str = "", salt_mode: str = SALT_NONE,
                forced_algo: Optional[str] = None, cap: int = 64,
                max_candidates: int = 5_000_000,
                progress: bool = False) -> List[Dict[str, Any]]:
    """Crack every hash in a file; return per-hash result dicts."""
    out: List[Dict[str, Any]] = []
    try:
        lines = Path(path).expanduser().read_text(
            encoding="utf-8", errors="replace").splitlines()
    except OSError as e:
        err(f"Cannot read batch file: {e}")
        return out
    entries = [p for p in (parse_batch_line(l) for l in lines) if p]
    total = len(entries)
    for idx, (user, hsh) in enumerate(entries, 1):
        algo = forced_algo or best_crack_algo(hsh)
        row: Dict[str, Any] = {
            "user": user, "hash": hsh, "algo": algo or "unknown",
            "password": None, "status": "unsupported",
        }
        if algo:
            r = crack_hash(hsh, algo, words, rules, salt, salt_mode,
                           cap, max_candidates)
            row["password"] = r.password
            row["status"] = r.status
            row["algo"] = r.algo
        out.append(row)
        if progress:
            sys.stdout.write("\r" + progress_bar(idx, total,
                             label=f"{idx}/{total} hashes"))
            sys.stdout.flush()
    if progress:
        sys.stdout.write("\r" + " " * 70 + "\r")
        sys.stdout.flush()
    return out
