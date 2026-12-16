from __future__ import annotations

import hashlib
import re
from typing import Optional, Tuple

# ═══════════════════════════════════════════════════════════════
# PURE-PYTHON CRYPT(3) FAMILIES  (md5crypt / sha256crypt / sha512crypt)
# ───────────────────────────────────────────────────────────────
# Implemented from the published algorithms so OHashId can both
# generate and crack these hashes without the stdlib `crypt`
# module (removed in Python 3.13) and on platforms whose libc
# lacks a given method.
# ═══════════════════════════════════════════════════════════════

# Non-standard base64 alphabet used by the crypt(3) hashes.
_CRYPT_B64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

def _crypt_b64_from_24bit(b2: int, b1: int, b0: int, n: int) -> str:
    """Encode up to three bytes into n base64 chars, crypt-style (little groups)."""
    w = (b2 << 16) | (b1 << 8) | b0
    out = []
    for _ in range(n):
        out.append(_CRYPT_B64[w & 0x3F])
        w >>= 6
    return "".join(out)

def md5crypt(password: bytes, salt: str, magic: str = "$1$") -> str:
    """Compute the classic FreeBSD md5crypt ($1$) hash."""
    salt_b = salt.encode("utf-8")[:8]
    m = hashlib.md5()
    m.update(password + magic.encode("ascii") + salt_b)

    m2 = hashlib.md5()
    m2.update(password + salt_b + password)
    alt = m2.digest()

    plen = len(password)
    i = plen
    while i > 0:
        m.update(alt[:16] if i > 16 else alt[:i])
        i -= 16

    i = plen
    while i:
        m.update(b"\x00" if (i & 1) else password[:1])
        i >>= 1

    final = m.digest()

    for i in range(1000):
        c = hashlib.md5()
        c.update(password if (i & 1) else final)
        if i % 3:
            c.update(salt_b)
        if i % 7:
            c.update(password)
        c.update(final if (i & 1) else password)
        final = c.digest()

    # Rearranged output ordering specific to md5crypt.
    out = ""
    out += _crypt_b64_from_24bit(final[0], final[6], final[12], 4)
    out += _crypt_b64_from_24bit(final[1], final[7], final[13], 4)
    out += _crypt_b64_from_24bit(final[2], final[8], final[14], 4)
    out += _crypt_b64_from_24bit(final[3], final[9], final[15], 4)
    out += _crypt_b64_from_24bit(final[4], final[10], final[5], 4)
    out += _crypt_b64_from_24bit(0, 0, final[11], 2)
    return f"{magic}{salt}${out}"

def _shacrypt(password: bytes, salt: str, rounds: int, is512: bool) -> str:
    """Core of sha256crypt ($5$) and sha512crypt ($6$)."""
    hfun = hashlib.sha512 if is512 else hashlib.sha256
    dsize = 64 if is512 else 32
    salt_b = salt.encode("utf-8")[:16]
    plen = len(password)

    # Digest A
    a = hfun()
    a.update(password + salt_b)
    b = hfun()
    b.update(password + salt_b + password)
    alt = b.digest()

    i = plen
    while i > 0:
        a.update(alt[:dsize] if i > dsize else alt[:i])
        i -= dsize

    i = plen
    while i:
        a.update(alt if (i & 1) else password)
        i >>= 1
    dig_a = a.digest()

    # DP
    dp = hfun()
    for _ in range(plen):
        dp.update(password)
    dp_b = dp.digest()
    p_seq = (dp_b * (plen // dsize + 1))[:plen]

    # DS
    ds = hfun()
    for _ in range(16 + dig_a[0]):
        ds.update(salt_b)
    ds_b = ds.digest()
    s_seq = (ds_b * (len(salt_b) // dsize + 1))[:len(salt_b)]

    cur = dig_a
    for i in range(rounds):
        c = hfun()
        c.update(p_seq if (i & 1) else cur)
        if i % 3:
            c.update(s_seq)
        if i % 7:
            c.update(p_seq)
        c.update(cur if (i & 1) else p_seq)
        cur = c.digest()

    # Output permutation
    if is512:
        groups = [
            (0, 21, 42), (22, 43, 1), (44, 2, 23), (3, 24, 45),
            (25, 46, 4), (47, 5, 26), (6, 27, 48), (28, 49, 7),
            (50, 8, 29), (9, 30, 51), (31, 52, 10), (53, 11, 32),
            (12, 33, 54), (34, 55, 13), (56, 14, 35), (15, 36, 57),
            (37, 58, 16), (59, 17, 38), (18, 39, 60), (40, 61, 19),
            (62, 20, 41),
        ]
        out = "".join(_crypt_b64_from_24bit(cur[x], cur[y], cur[z], 4) for x, y, z in groups)
        out += _crypt_b64_from_24bit(0, 0, cur[63], 2)
        magic = "$6$"
    else:
        groups = [
            (0, 10, 20), (21, 1, 11), (12, 22, 2), (3, 13, 23),
            (24, 4, 14), (15, 25, 5), (6, 16, 26), (27, 7, 17),
            (18, 28, 8), (9, 19, 29),
        ]
        out = "".join(_crypt_b64_from_24bit(cur[x], cur[y], cur[z], 4) for x, y, z in groups)
        out += _crypt_b64_from_24bit(0, cur[31], cur[30], 3)
        magic = "$5$"

    if rounds != 5000:
        return f"{magic}rounds={rounds}${salt}${out}"
    return f"{magic}{salt}${out}"

def sha256crypt(password: bytes, salt: str, rounds: int = 5000) -> str:
    return _shacrypt(password, salt, rounds, is512=False)

def sha512crypt(password: bytes, salt: str, rounds: int = 5000) -> str:
    return _shacrypt(password, salt, rounds, is512=True)

def _parse_crypt_hash(h: str) -> Optional[Tuple[str, str, int]]:
    """Return (scheme, salt, rounds) for a $1$/$5$/$6$ crypt hash, else None."""
    m = re.match(r"^\$(1|5|6|apr1)\$(?:rounds=(\d+)\$)?([^$]{1,16})\$", h)
    if not m:
        return None
    scheme = {"1": "md5crypt", "apr1": "apr1", "5": "sha256crypt", "6": "sha512crypt"}[m.group(1)]
    rounds = int(m.group(2)) if m.group(2) else 5000
    salt = m.group(3)
    return scheme, salt, rounds

def crypt_verify(password: str, stored: str) -> bool:
    """Verify a password against a $1$/$5$/$6$ crypt hash."""
    parsed = _parse_crypt_hash(stored)
    if not parsed:
        return False
    scheme, salt, rounds = parsed
    pw = password.encode("utf-8")
    try:
        if scheme == "md5crypt":
            return md5crypt(pw, salt) == stored
        if scheme == "sha256crypt":
            return sha256crypt(pw, salt, rounds) == stored
        if scheme == "sha512crypt":
            return sha512crypt(pw, salt, rounds) == stored
    except Exception:
        return False
    return False
