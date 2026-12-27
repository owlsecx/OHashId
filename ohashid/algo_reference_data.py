from __future__ import annotations

from typing import Dict

# ═══════════════════════════════════════════════════════════════
# ALGORITHM REFERENCE DATA
# ═══════════════════════════════════════════════════════════════

ALGO_INFO: Dict[str, str] = {
    "md5":
        "128-bit Merkle–Damgård digest. Cryptographically broken (collisions "
        "are trivial) and unsalted by default — never use for passwords. "
        "Still common as a file checksum and in legacy databases.",
    "sha1":
        "160-bit digest, also collision-broken (SHAttered, 2017). Appears in "
        "old Git objects, TLS legacy and many legacy password stores.",
    "sha224":
        "Truncated SHA-256 variant producing 224 bits. Uncommon for passwords.",
    "sha256":
        "256-bit member of the SHA-2 family. Secure as a digest but far too "
        "fast for password storage on its own; always pair with a slow KDF.",
    "sha384":
        "384-bit SHA-2 variant (truncated SHA-512).",
    "sha512":
        "512-bit SHA-2 digest. Fast; unsuitable as a bare password hash.",
    "sha3_256":
        "Keccak-based SHA-3 standard at 256 bits — a different construction "
        "(sponge) from SHA-2, resistant to length-extension.",
    "ntlm":
        "MD4 of the UTF-16LE password, used across Windows authentication. "
        "Unsalted and fast — a prime target for wordlist and rule attacks.",
    "lm":
        "Legacy LAN Manager hash: password upper-cased, padded to 14 bytes, "
        "split into two 7-byte DES keys. Extremely weak; identify only here.",
    "mysql_old":
        "Pre-4.1 MySQL OLD_PASSWORD(): a 64-bit custom hash, trivially weak.",
    "mysql_new":
        "MySQL 4.1+ PASSWORD() = SHA1(SHA1(password)), stored with a '*' "
        "prefix. Unsalted; double SHA-1 adds no real protection.",
    "md5crypt":
        "FreeBSD $1$ crypt: 1000 MD5 iterations with an 8-char salt. Slow by "
        "1990s standards but weak today — still seen on old Unix systems.",
    "sha256crypt":
        "crypt(3) $5$: salted SHA-256 with a configurable round count "
        "(default 5000). A reasonable, portable password hash.",
    "sha512crypt":
        "crypt(3) $6$: salted SHA-512 with configurable rounds (default "
        "5000). The default on most modern Linux /etc/shadow entries.",
    "bcrypt":
        "Blowfish-based adaptive hash ($2a$/$2b$/$2y$). Deliberately slow "
        "with a tunable cost factor. OHashId identifies but will not crack it "
        "(no bcrypt KDF in the stdlib).",
    "argon2":
        "Memory-hard KDF and winner of the Password Hashing Competition. "
        "Identify only — cracking needs the Argon2 primitive.",
    "pbkdf2_sha256":
        "PBKDF2-HMAC-SHA256, e.g. Django's algo$iterations$salt$hash. Slow by "
        "iteration count; identify only here.",
    "crc32":
        "32-bit cyclic redundancy check — an error-detection code, NOT a "
        "secure hash. Useful only as a checksum.",
    "ripemd160":
        "160-bit European digest, used in Bitcoin addresses (RIPEMD160 of "
        "SHA-256). Availability depends on the OpenSSL build.",
    "double_md5":
        "md5(md5(password)) — a naive 'strengthening' still found in PHP apps; "
        "offers essentially no extra security.",
    "phpass":
        "Portable PHP password hash ($P$/$H$), iterated MD5 with a salt. Used "
        "by phpBB and older WordPress. Identify only here.",
    "wordpress":
        "WordPress portable hash ($P$B...), a phpass variant with 8 rounds "
        "of iterated MD5. Identify only here.",
    "drupal7":
        "Drupal 7 $S$ hash: iterated SHA-512 truncated and base64-encoded. "
        "Identify only.",
    "ssha":
        "Salted SHA-1 in LDAP form {SSHA}base64(sha1(pass+salt)+salt). "
        "Identify only here.",
    "lm":
        "See above — DES-based, upper-cased, 7-byte halves. Any password over "
        "7 chars leaks its split, which is why LM is considered broken.",
    "mysql_old":
        "MySQL323 OLD_PASSWORD(): a bespoke 64-bit hash from the 1990s, "
        "reversible in seconds; never acceptable today.",
    "sm3":
        "Chinese national 256-bit cryptographic hash standard, structurally "
        "similar to SHA-256. Availability depends on the OpenSSL build.",
    "blake2b":
        "BLAKE2b produces up to 512 bits and is faster than MD5 while being "
        "cryptographically strong. Used in many modern protocols.",
    "blake2s":
        "BLAKE2s is the 32-bit-optimised BLAKE2 variant, up to 256 bits.",
    "sha512_256":
        "SHA-512/256 is SHA-512 truncated to 256 bits with distinct initial "
        "values — immune to length-extension unlike raw SHA-256.",
    "cisco_type7":
        "Cisco 'type 7' is reversible XOR obfuscation with a known key table, "
        "not a hash at all. Trivially decoded; identify only.",
    "apr1":
        "Apache's apr1 ($apr1$) is md5crypt with Apache's magic string, used "
        "in .htpasswd files. Identify only here.",
}

def _algo_info(key: str) -> str:
    return ALGO_INFO.get(key, "No extended description available.")
