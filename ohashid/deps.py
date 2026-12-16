from __future__ import annotations

import hashlib

# ── Optional stdlib crypt (removed in Python 3.13) ──────────
try:
    import crypt as _crypt  # type: ignore
    _CRYPT_AVAILABLE = True
except Exception:
    _crypt = None  # type: ignore
    _CRYPT_AVAILABLE = False

# ── MD4 / NTLM availability probe ───────────────────────────
def _md4_available() -> bool:
    try:
        hashlib.new("md4", b"")
        return True
    except Exception:
        return False

_MD4_AVAILABLE = _md4_available()
