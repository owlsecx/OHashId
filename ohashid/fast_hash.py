from __future__ import annotations

import hashlib
import zlib
from typing import Optional

from .deps import _MD4_AVAILABLE

# ═══════════════════════════════════════════════════════════════
# FAST HASH PRIMITIVES
# ═══════════════════════════════════════════════════════════════

def h_hashlib(name: str, data: bytes) -> str:
    return hashlib.new(name, data).hexdigest()

def h_crc32(data: bytes) -> str:
    return format(zlib.crc32(data) & 0xFFFFFFFF, "08x")

def h_ntlm(password: str) -> Optional[str]:
    """NTLM = MD4 of the UTF-16-LE password. None if MD4 unavailable."""
    if not _MD4_AVAILABLE:
        return None
    try:
        return hashlib.new("md4", password.encode("utf-16-le")).hexdigest()
    except Exception:
        return None

def h_mysql_old(password: str) -> str:
    """Pre-4.1 MySQL OLD_PASSWORD() hash (16 hex chars)."""
    nr = 1345345333
    add = 7
    nr2 = 0x12345671
    for ch in password:
        if ch in (" ", "\t"):
            continue
        b = ord(ch)
        nr ^= (((nr & 63) + add) * b) + ((nr << 8) & 0xFFFFFFFF)
        nr &= 0xFFFFFFFF
        nr2 = (nr2 + ((nr2 << 8) ^ nr)) & 0xFFFFFFFF
        add += b
    result1 = nr & 0x7FFFFFFF
    result2 = nr2 & 0x7FFFFFFF
    return f"{result1:08x}{result2:08x}"

def h_mysql_new(password: str) -> str:
    """MySQL 4.1+ PASSWORD() = SHA1(SHA1(password)), prefixed with '*' in DB."""
    inner = hashlib.sha1(password.encode("utf-8")).digest()
    return "*" + hashlib.sha1(inner).hexdigest().upper()

def h_lm(password: str) -> Optional[str]:
    """LM hash (DES-based). Implemented in pure Python; upper-cased, ≤14 chars."""
    try:
        return _lm_hash(password)
    except Exception:
        return None

# --- LM hash (DES) pure-python implementation -------------------
_LM_IP = [58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,
          62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,
          57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,
          61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7]
_LM_FP = [40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,
          38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,
          36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,
          34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25]
_LM_E = [32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,
         16,17,18,19,20,21,20,21,22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1]
_LM_P = [16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,
         2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25]
_LM_PC1 = [57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,
           19,11,3,60,52,44,36,63,55,47,39,31,23,15,7,62,54,46,38,30,22,
           14,6,61,53,45,37,29,21,13,5,28,20,12,4]
_LM_PC2 = [14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,
           41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32]
_LM_SHIFT = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1]
_LM_SBOX = [
 [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7,0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,
  4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0,15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13],
 [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10,3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5,
  0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15,13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9],
 [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8,13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1,
  13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7,1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12],
 [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15,13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9,
  10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4,3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14],
 [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9,14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6,
  4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14,11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3],
 [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11,10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8,
  9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6,4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13],
 [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1,13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6,
  1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2,6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12],
 [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7,1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2,
  7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8,2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11],
]

def _lm_permute(block, table):
    return [block[x - 1] for x in table]

def _lm_des_encrypt(block_bits, key_bits):
    key = _lm_permute(key_bits, _LM_PC1)
    cc = key[:28]; dd = key[28:]
    subkeys = []
    for s in _LM_SHIFT:
        cc = cc[s:] + cc[:s]
        dd = dd[s:] + dd[:s]
        subkeys.append(_lm_permute(cc + dd, _LM_PC2))
    block = _lm_permute(block_bits, _LM_IP)
    ll = block[:32]; rr = block[32:]
    for sk in subkeys:
        er = _lm_permute(rr, _LM_E)
        xored = [a ^ b for a, b in zip(er, sk)]
        out = []
        for i in range(8):
            chunk = xored[i*6:(i+1)*6]
            row = (chunk[0] << 1) | chunk[5]
            col = (chunk[1] << 3) | (chunk[2] << 2) | (chunk[3] << 1) | chunk[4]
            val = _LM_SBOX[i][row * 16 + col]
            out += [(val >> 3) & 1, (val >> 2) & 1, (val >> 1) & 1, val & 1]
        out = _lm_permute(out, _LM_P)
        new_r = [a ^ b for a, b in zip(ll, out)]
        ll = rr; rr = new_r
    return _lm_permute(rr + ll, _LM_FP)

def _lm_str_to_key(s7: bytes):
    """Expand 7 bytes to 8 bytes (adding parity placeholder) as a bit list."""
    b = list(s7)
    key = [0] * 8
    key[0] = b[0] >> 1
    key[1] = ((b[0] & 0x01) << 6) | (b[1] >> 2)
    key[2] = ((b[1] & 0x03) << 5) | (b[2] >> 3)
    key[3] = ((b[2] & 0x07) << 4) | (b[3] >> 4)
    key[4] = ((b[3] & 0x0F) << 3) | (b[4] >> 5)
    key[5] = ((b[4] & 0x1F) << 2) | (b[5] >> 6)
    key[6] = ((b[5] & 0x3F) << 1) | (b[6] >> 7)
    key[7] = b[6] & 0x7F
    bits = []
    for byte in key:
        byte = (byte << 1) & 0xFF
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)
    return bits

def _lm_hash(password: str) -> str:
    pw = password.upper().encode("latin-1", errors="replace")[:14]
    pw = pw + b"\x00" * (14 - len(pw))
    magic = b"KGS!@#$%"
    magic_bits = []
    for byte in magic:
        for i in range(7, -1, -1):
            magic_bits.append((byte >> i) & 1)
    out = b""
    for half in (pw[:7], pw[7:14]):
        key_bits = _lm_str_to_key(half)
        enc_bits = _lm_des_encrypt(magic_bits, key_bits)
        by = bytearray()
        for i in range(0, 64, 8):
            v = 0
            for b in enc_bits[i:i+8]:
                v = (v << 1) | b
            by.append(v)
        out += bytes(by)
    return out.hex()
