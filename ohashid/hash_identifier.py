from __future__ import annotations

import re
from typing import Dict, List, Tuple

# ═══════════════════════════════════════════════════════════════
# HASH IDENTIFIER
# ═══════════════════════════════════════════════════════════════

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")

def _is_hex(s: str) -> bool:
    return bool(s) and bool(_HEX_RE.match(s))

def _looks_base64(s: str) -> bool:
    return bool(re.match(r"^[A-Za-z0-9+/]+={0,2}$", s))

def normalize_hash(raw: str) -> Tuple[str, str]:
    """Strip whitespace and a leading 'user:' prefix. Returns (user, hash)."""
    s = (raw or "").strip()
    user = ""
    if ":" in s and not s.startswith(("$", "*", "{")):
        head, _, rest = s.partition(":")
        if rest.strip():
            user, s = head.strip(), rest.strip()
    return user, s


class Candidate:
    __slots__ = ("algo", "confidence", "reason")

    def __init__(self, algo: str, confidence: int, reason: str) -> None:
        self.algo       = algo
        self.confidence = confidence
        self.reason     = reason

def identify(h: str) -> List[Candidate]:
    """Return a ranked list of likely algorithms for a hash string."""
    cands: List[Candidate] = []
    s = h.strip()
    if not s:
        return cands

    # ── Extended structural types (v2.0) ───────────────────────
    if re.match(r"^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$", s):
        cands.append(Candidate("jwt", 98, "JWT: three base64url segments, header starts 'eyJ'"))
        return cands
    if s.startswith("$scrypt$") or s.upper().startswith("SCRYPT:"):
        cands.append(Candidate("scrypt", 97, "scrypt KDF payload"))
        return cands
    if re.match(r"^0x0200[0-9A-Fa-f]{136}$", s):
        cands.append(Candidate("mssql2012", 97, "SQL Server 2012+ 0x0200 salted SHA-512"))
        return cands
    if re.match(r"^0x0100[0-9A-Fa-f]{88}$", s):
        cands.append(Candidate("mssql2000", 96, "SQL Server 2000 0x0100 (upper+mixed SHA-1)"))
        return cands
    if re.match(r"^0x0100[0-9A-Fa-f]{48}$", s):
        cands.append(Candidate("mssql2005", 96, "SQL Server 2005 0x0100 salted SHA-1"))
        return cands
    if re.match(r"^S:[0-9A-Fa-f]{60}$", s):
        cands.append(Candidate("oracle11", 96, "Oracle 11g 'S:' SHA-1(pass+salt)+salt"))
        return cands

    # ── Structural (prefix) formats first — highest confidence ──
    if re.match(r"^\$2[abxy]\$\d\d\$[./A-Za-z0-9]{53}$", s):
        cands.append(Candidate("bcrypt", 99, "bcrypt $2*$ structure, 53-char payload"))
        return cands
    if s.startswith("$argon2"):
        cands.append(Candidate("argon2", 99, "Argon2 PHC string ($argon2id/i/d$)"))
        return cands
    if s.startswith("$6$"):
        cands.append(Candidate("sha512crypt", 98, "crypt(3) $6$ magic prefix"))
        return cands
    if s.startswith("$5$"):
        cands.append(Candidate("sha256crypt", 98, "crypt(3) $5$ magic prefix"))
        return cands
    if s.startswith("$apr1$"):
        cands.append(Candidate("apr1", 97, "Apache apr1 $apr1$ prefix"))
        return cands
    if s.startswith("$1$"):
        cands.append(Candidate("md5crypt", 97, "crypt(3) $1$ magic prefix"))
        return cands
    if re.match(r"^(pbkdf2_sha256|pbkdf2_sha1)\$\d+\$", s):
        cands.append(Candidate("pbkdf2_sha256", 97, "Django PBKDF2 algo$iter$salt$hash"))
        return cands

    # ── phpass / WordPress / phpBB portable ($P$ / $H$) ──
    if re.match(r"^\$[PH]\$[./0-9A-Za-z]{31}$", s):
        algo = "wordpress" if s[1] == "P" else "phpass"
        cands.append(Candidate(algo, 96, "phpass portable hash ($P$/$H$ + 31 chars)"))
        return cands

    # ── Drupal 7 ($S$) ──
    if re.match(r"^\$S\$[./0-9A-Za-z]{52}$", s):
        cands.append(Candidate("drupal7", 96, "Drupal 7 $S$ hash"))
        return cands

    # ── LDAP schemes ──
    m = re.match(r"^\{(SSHA|SHA|MD5|SMD5)\}(.+)$", s, re.IGNORECASE)
    if m:
        scheme = m.group(1).upper()
        key = {"SSHA": "ssha", "SHA": "sha_ldap", "MD5": "md5_ldap",
               "SMD5": "md5_ldap"}.get(scheme, "sha_ldap")
        cands.append(Candidate(key, 95, f"LDAP {{{scheme}}} base64 scheme"))
        return cands

    # ── PostgreSQL md5 ──
    if re.match(r"^md5[0-9a-fA-F]{32}$", s):
        cands.append(Candidate("postgres_md5", 90, "PostgreSQL 'md5' + 32 hex"))
        cands.append(Candidate("md5", 20, "could also be literal text 'md5'+hex"))
        return cands

    # ── Cisco type 7 (two-digit salt index + even hex payload) ──
    if re.match(r"^0[0-9]([0-9A-Fa-f]{2})+$", s) and 4 <= len(s) <= 100:
        cands.append(Candidate("cisco_type7", 60,
                     "Cisco type-7 shape (NN + hex pairs) — reversible, not a hash"))
        return cands

    # ── Juniper $9$ ──
    if s.startswith("$9$"):
        cands.append(Candidate("juniper", 90, "Juniper $9$ reversible encoding"))
        return cands

    # ── MySQL 4.1+ : leading '*' and 40 hex chars ──
    if re.match(r"^\*[0-9A-Fa-f]{40}$", s):
        cands.append(Candidate("mysql_new", 95, "'*' prefix + 40 hex (SHA1(SHA1))"))
        return cands

    # ── Pure-hex hashes keyed by length ──
    if _is_hex(s):
        n = len(s)
        hexmap: Dict[int, List[Tuple[str, int, str]]] = {
            8:   [("crc32", 70, "8 hex digits (CRC-32 / Adler-32 range)")],
            16:  [("mysql_old", 80, "16 hex digits (MySQL323 OLD_PASSWORD)")],
            32:  [("md5", 78, "32 hex digits"),
                  ("ntlm", 70, "32 hex digits (NTLM / MD4)"),
                  ("double_md5", 45, "32 hex digits (md5(md5()) is common)"),
                  ("lm", 40, "32 hex digits (LM is two 16-hex halves)")],
            40:  [("sha1", 80, "40 hex digits"),
                  ("ripemd160", 45, "40 hex digits (RIPEMD-160)"),
                  ("mysql_new", 30, "40 hex digits (MySQL4.1 without '*')")],
            56:  [("sha224", 82, "56 hex digits"),
                  ("sha3_224", 60, "56 hex digits (SHA3-224)")],
            64:  [("sha256", 80, "64 hex digits"),
                  ("sha3_256", 62, "64 hex digits (SHA3-256)"),
                  ("sha512_256", 40, "64 hex digits (SHA-512/256)"),
                  ("blake2s", 38, "64 hex digits (BLAKE2s-256)"),
                  ("sm3", 30, "64 hex digits (SM3)")],
            96:  [("sha384", 82, "96 hex digits"),
                  ("sha3_384", 62, "96 hex digits (SHA3-384)")],
            128: [("sha512", 80, "128 hex digits"),
                  ("sha3_512", 62, "128 hex digits (SHA3-512)"),
                  ("blake2b", 42, "128 hex digits (BLAKE2b-512)")],
        }
        if n in hexmap:
            for key, conf, reason in hexmap[n]:
                cands.append(Candidate(key, conf, reason))
        else:
            cands.append(Candidate("md5", 10,
                         f"{n} hex digits — no standard fast hash of this length"))
        # LM special-case: both halves equal the empty-field constant
        if n == 32 and s.lower().startswith("aad3b435b51404ee"):
            cands.insert(0, Candidate("lm", 85, "contains the empty LM half aad3b435b51404ee"))
        cands.sort(key=lambda c: c.confidence, reverse=True)
        return cands

    # ── Unknown ──
    if _looks_base64(s):
        cands.append(Candidate("argon2", 5, "base64-ish; could be a KDF payload fragment"))
    return cands
