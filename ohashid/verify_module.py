from __future__ import annotations

from typing import Optional, Tuple

from .algo_registry import algo_label
from .crack_engine import best_crack_algo
from .crack_verifiers import SALT_CRYPT, SALT_NONE, make_verifier
from .interactive_modules import _choose_algo, _choose_salt
from .ui_primitives import ask, err, info, ok, print_header, warn

# ═══════════════════════════════════════════════════════════════
# VERIFY MODULE  (check a password against a hash)
# ═══════════════════════════════════════════════════════════════

def verify_password(password: str, target: str, algo: Optional[str] = None,
                    salt: str = "", salt_mode: str = SALT_NONE) -> Tuple[bool, str]:
    """Return (matches, algo_used). Auto-detects the algorithm if not given."""
    algo = algo or best_crack_algo(target)
    if not algo:
        return False, "unknown"
    v = make_verifier(algo, target, salt, salt_mode)
    if v is None:
        return False, algo
    try:
        return bool(v(password)), algo
    except Exception:
        return False, algo

def module_verify() -> None:
    print_header("Verify Password Against Hash")
    h = ask("Hash")
    if not h:
        warn("Nothing entered."); return
    pw = ask("Candidate password")
    default = best_crack_algo(h)
    if default:
        info(f"Detected algorithm: {algo_label(default)}")
    algo = _choose_algo(default)
    if not algo:
        return
    if algo in ("md5crypt", "sha256crypt", "sha512crypt"):
        salt, salt_mode = "", SALT_CRYPT
    else:
        salt, salt_mode = _choose_salt()
    match, used = verify_password(pw, h, algo, salt, salt_mode)
    print()
    if match:
        ok(f"MATCH — the password is correct for this {algo_label(used)} hash.")
    else:
        err(f"NO MATCH — the password does not produce this {algo_label(used)} hash.")
