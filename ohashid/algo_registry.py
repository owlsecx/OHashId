from __future__ import annotations

import hashlib
from typing import Dict, Optional

from .deps import _MD4_AVAILABLE

# ═══════════════════════════════════════════════════════════════
# ALGORITHM REGISTRY
# ───────────────────────────────────────────────────────────────
# Each entry carries display name, hashcat -m mode, John format
# name(s) and whether OHashId can crack it with its own engine.
# ═══════════════════════════════════════════════════════════════

class Algo:
    __slots__ = ("key", "name", "hashcat", "john", "crackable", "note")

    def __init__(self, key: str, name: str, hashcat: Optional[str],
                 john: str, crackable: bool, note: str = "") -> None:
        self.key       = key
        self.name      = name
        self.hashcat   = hashcat
        self.john      = john
        self.crackable = crackable
        self.note      = note

ALGOS: Dict[str, Algo] = {
    "md5":          Algo("md5",          "MD5",            "0",     "raw-md5",      True),
    "sha1":         Algo("sha1",         "SHA-1",          "100",   "raw-sha1",     True),
    "sha224":       Algo("sha224",       "SHA-224",        "1300",  "raw-sha224",   True),
    "sha256":       Algo("sha256",       "SHA-256",        "1400",  "raw-sha256",   True),
    "sha384":       Algo("sha384",       "SHA-384",        "10800", "raw-sha384",   True),
    "sha512":       Algo("sha512",       "SHA-512",        "1700",  "raw-sha512",   True),
    "sha3_224":     Algo("sha3_224",     "SHA3-224",       "17300", "dynamic",      True),
    "sha3_256":     Algo("sha3_256",     "SHA3-256",       "17400", "dynamic",      True),
    "sha3_384":     Algo("sha3_384",     "SHA3-384",       "17500", "dynamic",      True),
    "sha3_512":     Algo("sha3_512",     "SHA3-512",       "17600", "dynamic",      True),
    "ntlm":         Algo("ntlm",         "NTLM (MD4)",     "1000",  "nt",           _MD4_AVAILABLE,
                         "needs MD4 (hashlib build-dependent)"),
    "lm":           Algo("lm",           "LM",             "3000",  "lm",           False,
                         "DES halves; identify only"),
    "mysql_old":    Algo("mysql_old",    "MySQL323 (old)", "200",   "mysql",        True),
    "mysql_new":    Algo("mysql_new",    "MySQL4.1+ (SHA1(SHA1))", "300", "mysql-sha1", True),
    "md5crypt":     Algo("md5crypt",     "md5crypt ($1$)", "500",   "md5crypt",     True),
    "sha256crypt":  Algo("sha256crypt",  "sha256crypt ($5$)", "7400", "sha256crypt", True),
    "sha512crypt":  Algo("sha512crypt",  "sha512crypt ($6$)", "1800", "sha512crypt", True),
    "apr1":         Algo("apr1",         "Apache apr1 ($apr1$)", "1600", "md5crypt-apache", False,
                         "identify only"),
    "bcrypt":       Algo("bcrypt",       "bcrypt ($2*$)",  "3200",  "bcrypt",       False,
                         "needs bcrypt KDF; identify only"),
    "argon2":       Algo("argon2",       "Argon2",         None,    "argon2",       False,
                         "memory-hard KDF; identify only"),
    "pbkdf2_sha256":Algo("pbkdf2_sha256","Django PBKDF2-SHA256", "10000", "django", False,
                         "identify only"),
    "crc32":        Algo("crc32",        "CRC-32",         "11500", "crc32",        True,
                         "checksum, not a secure hash"),
}

# ── Supplementary algorithms (extended coverage) ────────────────
def _hashlib_has(name: str) -> bool:
    try:
        hashlib.new(name, b"")
        return True
    except Exception:
        return False

ALGOS.update({
    "sha512_224": Algo("sha512_224", "SHA-512/224", "19500", "dynamic",
                       _hashlib_has("sha512_224")),
    "sha512_256": Algo("sha512_256", "SHA-512/256", None, "dynamic",
                       _hashlib_has("sha512_256")),
    "ripemd160":  Algo("ripemd160",  "RIPEMD-160", "6000", "ripemd-160",
                       _hashlib_has("ripemd160")),
    "blake2b":    Algo("blake2b",    "BLAKE2b-512", "600", "raw-blake2",
                       _hashlib_has("blake2b")),
    "blake2s":    Algo("blake2s",    "BLAKE2s-256", None, "dynamic",
                       _hashlib_has("blake2s")),
    "sm3":        Algo("sm3",        "SM3", None, "dynamic", _hashlib_has("sm3")),
    "double_md5": Algo("double_md5", "double MD5 (md5(md5()))", "2600",
                       "dynamic", True, "md5 of md5 hexdigest"),
    "phpass":     Algo("phpass",     "phpass ($P$ / $H$)", "400", "phpass", False,
                       "WordPress/phpBB portable hash; identify only"),
    "wordpress":  Algo("wordpress",  "WordPress ($P$B)", "400", "phpass", False,
                       "identify only"),
    "drupal7":    Algo("drupal7",    "Drupal 7 ($S$)", "7900", "drupal7", False,
                       "identify only"),
    "ssha":       Algo("ssha",       "LDAP SSHA ({SSHA})", "111", "salted-sha1", False,
                       "base64 salted SHA-1; identify only"),
    "sha_ldap":   Algo("sha_ldap",   "LDAP SHA ({SHA})", "101", "raw-sha1", False,
                       "base64 SHA-1; identify only"),
    "md5_ldap":   Algo("md5_ldap",   "LDAP MD5 ({MD5})", "200", "raw-md5", False,
                       "base64 MD5; identify only"),
    "cisco_type7":Algo("cisco_type7","Cisco type 7", None, "cisco", False,
                       "reversible XOR obfuscation; identify only"),
    "cisco_type5":Algo("cisco_type5","Cisco type 5 ($1$)", "500", "md5crypt", False,
                       "md5crypt variant; identify only"),
    "postgres_md5":Algo("postgres_md5","PostgreSQL md5", "12", "postgres", False,
                       "md5(pass+user) with 'md5' prefix; identify only"),
    "juniper":    Algo("juniper",    "Juniper $9$", None, "juniper", False,
                       "reversible; identify only"),
    # ── extended types (v2.0) ──────────────────────────────────
    "jwt":        Algo("jwt",         "JWT (HS256/384/512)", "16500", "jwt", False,
                       "JSON Web Token header.payload.signature; identify only"),
    "scrypt":     Algo("scrypt",      "scrypt", "8900", "scrypt", False,
                       "memory-hard KDF; identify only"),
    "mssql2000":  Algo("mssql2000",   "MSSQL 2000 (0x0100)", "131", "mssql", False,
                       "SQL Server 2000 salted SHA-1; identify only"),
    "mssql2005":  Algo("mssql2005",   "MSSQL 2005 (0x0100)", "132", "mssql05", False,
                       "SQL Server 2005 salted SHA-1; identify only"),
    "mssql2012":  Algo("mssql2012",   "MSSQL 2012/2014 (0x0200)", "1731", "mssql12", False,
                       "SQL Server 2012+ salted SHA-512; identify only"),
    "oracle11":   Algo("oracle11",    "Oracle 11g (S:)", "112", "oracle11", False,
                       "SHA-1(pass+salt); identify only"),
})

def algo_label(key: str) -> str:
    a = ALGOS.get(key)
    return a.name if a else key
