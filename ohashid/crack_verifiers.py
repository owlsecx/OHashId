from __future__ import annotations

import hashlib
from typing import Callable, Optional

from .algo_registry import ALGOS
from .crypt_families import _parse_crypt_hash, crypt_verify
from .deps import _MD4_AVAILABLE
from .fast_hash import h_crc32, h_hashlib, h_mysql_new, h_mysql_old, h_ntlm

# ═══════════════════════════════════════════════════════════════
# CRACK VERIFIERS
# ───────────────────────────────────────────────────────────────
# A verifier maps (candidate_password, target_hash, salt, salt_mode)
# → bool.  Fast hashes compare hexdigests; crypt families delegate
# to their structural verifiers.
# ═══════════════════════════════════════════════════════════════

SALT_NONE      = "none"
SALT_PREFIX    = "salt+pass"    # H(salt + pass)
SALT_SUFFIX    = "pass+salt"    # H(pass + salt)
SALT_CRYPT     = "crypt"        # salt comes from the hash itself

def _apply_salt(password: str, salt: str, mode: str) -> bytes:
    if mode == SALT_PREFIX:
        return (salt + password).encode("utf-8")
    if mode == SALT_SUFFIX:
        return (password + salt).encode("utf-8")
    return password.encode("utf-8")

def make_verifier(algo: str, target: str, salt: str = "",
                  salt_mode: str = SALT_NONE) -> Optional[Callable[[str], bool]]:
    """Build a fast verifier closure for the given algorithm, or None if
    the algorithm cannot be cracked by OHashId on this platform."""
    a = ALGOS.get(algo)
    if a is None or not a.crackable:
        return None
    tgt = target.strip()

    # ── crypt(3) families: salt & rounds come from the stored hash ──
    if algo in ("md5crypt", "sha256crypt", "sha512crypt"):
        parsed = _parse_crypt_hash(tgt)
        if not parsed:
            return None
        return lambda pw: crypt_verify(pw, tgt)

    # ── MySQL ──
    if algo == "mysql_old":
        t = tgt.lower()
        return lambda pw: h_mysql_old(pw) == t
    if algo == "mysql_new":
        t = tgt if tgt.startswith("*") else "*" + tgt.upper()
        t = t.upper()
        return lambda pw: h_mysql_new(pw).upper() == t

    # ── NTLM (MD4) ──
    if algo == "ntlm":
        if not _MD4_AVAILABLE:
            return None
        t = tgt.lower()
        return lambda pw: (h_ntlm(pw) or "") == t

    # ── CRC-32 ──
    if algo == "crc32":
        t = tgt.lower().zfill(8)
        return lambda pw: h_crc32(_apply_salt(pw, salt, salt_mode)) == t

    # ── double MD5 : md5(md5(pw).hexdigest()) ──
    if algo == "double_md5":
        t = tgt.lower()
        return lambda pw: hashlib.md5(
            hashlib.md5(_apply_salt(pw, salt, salt_mode)).hexdigest().encode()
        ).hexdigest() == t

    # ── Raw hashlib fast hashes (md5/sha*/sha3*/blake2/ripemd/sm3/…) ──
    _HASHLIB_KEYS = {
        "md5", "sha1", "sha224", "sha256", "sha384", "sha512",
        "sha3_224", "sha3_256", "sha3_384", "sha3_512",
        "sha512_224", "sha512_256", "ripemd160", "blake2b", "blake2s", "sm3",
    }
    if algo in _HASHLIB_KEYS:
        t = tgt.lower()
        return lambda pw: h_hashlib(algo, _apply_salt(pw, salt, salt_mode)) == t

    return None
