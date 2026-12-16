from __future__ import annotations

import hashlib
from typing import Any, List, Tuple

from .bruteforce import brute_force
from .colour_design_system import C, color
from .crack_engine import crack_hash
from .crack_verifiers import SALT_PREFIX, make_verifier
from .crypt_families import crypt_verify, md5crypt, sha256crypt, sha512crypt
from .fast_hash import h_crc32, h_hashlib, h_lm, h_mysql_new, h_mysql_old
from .hash_identifier import identify, normalize_hash
from .hash_structure import analyze_structure
from .rules_engine import mangle
from .ui_primitives import err, ok, print_header, table, warn
from .wordlist_builtin import builtin_wordlist

# ═══════════════════════════════════════════════════════════════
# SELF-TEST MODULE  (known-answer tests)
# ═══════════════════════════════════════════════════════════════

def run_selftest() -> List[Tuple[str, bool, str]]:
    """Run internal known-answer tests; return (name, passed, detail)."""
    results: List[Tuple[str, bool, str]] = []

    def check(name: str, got: Any, want: Any) -> None:
        results.append((name, got == want, f"{got!r} == {want!r}"))

    check("md5('password')", h_hashlib("md5", b"password"),
          "5f4dcc3b5aa765d61d8327deb882cf99")
    check("sha1('password')", h_hashlib("sha1", b"password"),
          "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8")
    check("sha256('abc')", h_hashlib("sha256", b"abc"),
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    check("crc32('123456789')", h_crc32(b"123456789"), "cbf43926")
    check("sha512crypt KAT", sha512crypt(b"Hello world!", "saltstring"),
          "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/"
          "O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1")
    check("sha256crypt KAT", sha256crypt(b"Hello world!", "saltstring"),
          "$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5")
    check("md5crypt roundtrip", crypt_verify("secret", md5crypt(b"secret", "abcdefgh")),
          True)
    check("LM('') constant", h_lm(""), "aad3b435b51404eeaad3b435b51404ee")
    check("mysql_new('password')", h_mysql_new("password"),
          "*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19")
    # identifier sanity
    check("identify md5", identify("5f4dcc3b5aa765d61d8327deb882cf99")[0].algo, "md5")
    check("identify $6$", identify("$6$abc$def")[0].algo, "sha512crypt")
    check("identify bcrypt",
          identify("$2a$12$" + "x" * 53)[0].algo, "bcrypt")
    # crack sanity
    r = crack_hash("5f4dcc3b5aa765d61d8327deb882cf99", "md5",
                   builtin_wordlist(), ["none"])
    check("crack md5('password')", r.password, "password")
    # salted fast-hash verify
    tgt = hashlib.sha1(b"saltpassword").hexdigest()
    v = make_verifier("sha1", tgt, "salt", SALT_PREFIX)
    check("salted sha1 verify", bool(v and v("password")), True)
    # double md5
    dm = hashlib.md5(hashlib.md5(b"password").hexdigest().encode()).hexdigest()
    check("identify double-md5 length", identify(dm)[0].algo in ("md5", "double_md5"), True)
    vv = make_verifier("double_md5", dm)
    check("double-md5 verify", bool(vv and vv("password")), True)
    # bounded brute force
    bt = hashlib.md5(b"99").hexdigest()
    br = brute_force(bt, "md5", "0123456789", 2)
    check("brute md5('99')", br.password, "99")
    # structure analysis
    check("structure of $6$", analyze_structure("$6$a$b")["structure"],
          "crypt/PHC ($scheme$...)")
    # normalize user:hash
    check("normalize user:hash",
          normalize_hash("bob:5f4dcc3b5aa765d61d8327deb882cf99")[0], "bob")
    # mysql_old known value
    check("mysql_old('password')", h_mysql_old("password"), "5d2e19393cc5ef67")
    # sha3-256 of empty string
    check("sha3_256('')", h_hashlib("sha3_256", b""),
          "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")
    # crypt-style crack end to end
    ctgt = sha256crypt(b"dragon", "abcd1234")
    cr = crack_hash(ctgt, "sha256crypt", ["dragon"], ["none"])
    check("crack sha256crypt('dragon')", cr.password, "dragon")
    # rules produce capitalized+digit form
    cand_set = set(mangle("password", ["capitalize", "digits"], 64))
    check("rules yield Password1", "Password1" in cand_set, True)
    # identify LDAP SSHA
    check("identify {SSHA}", identify("{SSHA}abcd")[0].algo, "ssha")
    # identify phpass
    check("identify $P$", identify("$P$B" + "a" * 30)[0].algo, "wordpress")
    return results

def module_selftest() -> None:
    print_header("Self-Test (Known-Answer Tests)")
    results = run_selftest()
    rows = []
    for name, passed, detail in results:
        rows.append([name,
                     color("PASS", C.GREEN) if passed else color("FAIL", C.RED + C.BOLD)])
    table(["Test", "Result"], rows)
    npass = sum(1 for _, p, _ in results if p)
    print()
    if npass == len(results):
        ok(f"All {npass}/{len(results)} known-answer tests passed.")
    else:
        err(f"{npass}/{len(results)} passed — {len(results)-npass} FAILED.")
        for name, passed, detail in results:
            if not passed:
                warn(f"{name}: {detail}")
