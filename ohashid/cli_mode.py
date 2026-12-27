from __future__ import annotations

import argparse
import json
import string
import sys
from pathlib import Path
from typing import List, Optional

from .algo_registry import ALGOS, algo_label
from .batch import crack_batch
from .benchmark import _fmt_rate, run_benchmark
from .bruteforce import _BRUTE_SETS, brute_force
from .extras import assess_strength, auto_process, brute_force_mask, mask_space, render_auto, render_strength
from .colour_design_system import set_no_color
from .config import CONFIG
from .crack_engine import best_crack_algo, crack_hash, iter_wordlist
from .crack_verifiers import SALT_CRYPT, SALT_NONE, SALT_PREFIX, SALT_SUFFIX
from .export import identify_to_json, results_to_json, results_to_txt
from .hash_identifier import identify
from .identity_constants import __version__
from .rules_engine import parse_rules
from .selftest_module import run_selftest
from .verify_module import verify_password

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OHashId --identify 5f4dcc3b5aa765d61d8327deb882cf99
  OHashId --crack 5f4dcc3b5aa765d61d8327deb882cf99
  OHashId --crack HASH --type sha256 --wordlist rockyou.txt --rules all
  OHashId --crack '$6$salt$...' --rules case,digits
  OHashId --crack HASH --salt deadbeef --salt-mode suffix --type sha1
  OHashId --batch hashes.txt --json -o cracked.json
  OHashId --benchmark

Only test hashes you own or are explicitly authorized to assess.
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _cli_salt_mode(name: Optional[str]) -> str:
    if not name:
        return SALT_NONE
    name = name.lower()
    if name in ("prefix", "salt+pass", "saltpass"):
        return SALT_PREFIX
    if name in ("suffix", "pass+salt", "passsalt"):
        return SALT_SUFFIX
    return SALT_NONE

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OHashId", epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OHashId — hash identifier & offline dictionary cracker")
    parser.add_argument("--identify", metavar="HASH", help="identify a hash string")
    parser.add_argument("--crack", metavar="HASH", help="crack a hash string")
    parser.add_argument("--type", dest="algo", metavar="ALGO",
                        help="force algorithm (md5/sha1/sha256/sha512/ntlm/"
                             "mysql_old/mysql_new/md5crypt/sha256crypt/sha512crypt/crc32)")
    parser.add_argument("--wordlist", "-w", metavar="FILE",
                        help="wordlist file (default: built-in ~500)")
    parser.add_argument("--rules", metavar="R", help="comma rules: case,leet,digits,"
                        "years,symbols,prepend,reverse,capitalize,all")
    parser.add_argument("--salt", metavar="S", help="salt value (salted fast hashes)")
    parser.add_argument("--salt-mode", metavar="M", choices=["prefix", "suffix"],
                        help="prefix=H(salt+pass), suffix=H(pass+salt)")
    parser.add_argument("--batch", metavar="FILE", help="crack every hash in a file")
    parser.add_argument("--benchmark", action="store_true", help="run the benchmark")
    parser.add_argument("--verify", nargs=2, metavar=("HASH", "PASSWORD"),
                        help="check a password against a hash")
    parser.add_argument("--reference", action="store_true",
                        help="print the hashcat / john mode mapping")
    parser.add_argument("--selftest", action="store_true",
                        help="run internal known-answer tests")
    parser.add_argument("--auto", metavar="FILE",
                        help="identify + crack + rate every hash in a file")
    parser.add_argument("--strength", metavar="PW",
                        help="assess the strength of a password and exit")
    parser.add_argument("--mask", metavar="MASK",
                        help="mask attack for --brute (e.g. ?u?l?l?l?d?d)")
    parser.add_argument("--brute", metavar="HASH",
                        help="bounded brute-force a hash (use with --charset / --max-len)")
    parser.add_argument("--charset", metavar="SET", default="digits",
                        help="brute-force charset: digits|lower|upper|alpha|alnum|all")
    parser.add_argument("--max-len", type=int, default=4, metavar="N",
                        help="brute-force maximum length (default 4, hard cap 6)")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("-o", "--output", metavar="FILE", help="write output to FILE")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version", version=f"OHashId {__version__}")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    rules = parse_rules(args.rules) if args.rules else parse_rules(
        CONFIG.get("default_rules", "case,leet,digits"))
    salt = args.salt or ""
    salt_mode = _cli_salt_mode(args.salt_mode) if (args.salt or args.salt_mode) else SALT_NONE
    cap = int(CONFIG.get("max_rule_mult", 64))
    maxc = int(CONFIG.get("max_candidates", 5_000_000))

    # ── identify ──
    if args.identify:
        h = args.identify.strip()
        cands = identify(h)
        if args.json:
            return _emit(identify_to_json(h, cands), args.output)
        if not cands:
            print(f"[ERROR] no known algorithm matched: {h}", file=sys.stderr)
            return 1
        lines = [f"# OHashId identify — {h}"]
        for c in cands:
            a = ALGOS.get(c.algo)
            hc = f"-m {a.hashcat}" if a and a.hashcat else "n/a"
            jf = a.john if a else "n/a"
            crk = "crackable" if (a and a.crackable) else "id-only"
            lines.append(f"{algo_label(c.algo):<24} {c.confidence:>3}%  "
                         f"hashcat {hc:<10} john {jf:<16} [{crk}]  {c.reason}")
        return _emit("\n".join(lines), args.output)

    # ── crack ──
    if args.crack:
        h = args.crack.strip()
        algo = args.algo
        if algo and algo not in ALGOS:
            print(f"[ERROR] unknown algorithm: {algo}", file=sys.stderr)
            return 1
        if not algo:
            algo = best_crack_algo(h)
        if not algo:
            print(f"[ERROR] could not determine a crackable algorithm for: {h}",
                  file=sys.stderr)
            return 1
        if algo in ("md5crypt", "sha256crypt", "sha512crypt"):
            salt_mode_eff = SALT_CRYPT
            salt_eff = ""
        else:
            salt_mode_eff, salt_eff = salt_mode, salt
        words = iter_wordlist(args.wordlist)
        r = crack_hash(h, algo, words, rules, salt_eff, salt_mode_eff, cap, maxc,
                       progress=False)
        row = {"user": "", "hash": h, "algo": r.algo,
               "status": r.status, "password": r.password}
        if args.json:
            return _emit(results_to_json([row]), args.output)
        if r.status == "cracked":
            out = f"{h}:{r.password}"
            _emit(out, args.output)
            return 0
        if r.status == "unsupported":
            print(f"[ERROR] {algo_label(algo)} cannot be cracked on this platform",
                  file=sys.stderr)
            return 2
        print(f"[-] not found ({r.tried:,} candidates tried)", file=sys.stderr)
        return 1

    # ── batch ──
    if args.batch:
        words = iter_wordlist(args.wordlist)
        rows = crack_batch(args.batch, words, rules, salt, salt_mode,
                           args.algo if args.algo in ALGOS else None,
                           cap, maxc, progress=False)
        if not rows:
            print("[ERROR] no hashes parsed", file=sys.stderr)
            return 1
        if args.json:
            return _emit(results_to_json(rows), args.output)
        return _emit(results_to_txt(rows), args.output)

    # ── benchmark ──
    if args.benchmark:
        res = run_benchmark(secs=CONFIG.get("benchmark_secs", 1.0))
        if args.json:
            payload = {"tool": "OHashId", "benchmark":
                       [{"algo": a, "hashes": c, "rate": r} for a, c, r in res]}
            return _emit(json.dumps(payload, indent=2), args.output)
        lines = ["# OHashId benchmark (single-thread, pure Python)"]
        for a, c, r in sorted(res, key=lambda x: x[2], reverse=True):
            lines.append(f"{algo_label(a):<24} {_fmt_rate(r):>14}")
        return _emit("\n".join(lines), args.output)

    # ── strength ──
    if args.strength is not None:
        a = assess_strength(args.strength)
        if args.json:
            return _emit(json.dumps({"length": len(args.strength), **a}, indent=2), args.output)
        render_strength(args.strength)
        return 0

    # ── auto ──
    if args.auto:
        words = iter_wordlist(args.wordlist)
        rows = auto_process(args.auto, words, rules, salt, salt_mode)
        if args.json:
            return _emit(json.dumps(rows, indent=2), args.output)
        render_auto(rows)
        return 0 if any(r["password"] for r in rows) else 1

    # ── brute ──
    if args.brute:
        h = args.brute.strip()
        algo = args.algo if (args.algo and args.algo in ALGOS) else best_crack_algo(h)
        if not algo:
            print(f"[ERROR] could not determine algorithm for: {h}", file=sys.stderr)
            return 1
        if args.mask:
            r = brute_force_mask(h, algo, args.mask,
                                 "" if algo in ("md5crypt", "sha256crypt", "sha512crypt") else salt,
                                 SALT_CRYPT if algo in ("md5crypt", "sha256crypt", "sha512crypt") else salt_mode,
                                 maxc)
            row = {"user": "", "hash": h, "algo": r.algo, "status": r.status, "password": r.password}
            if args.json:
                return _emit(results_to_json([row]), args.output)
            if r.status == "cracked":
                _emit(f"{h}:{r.password}", args.output); return 0
            print(f"[-] not found ({r.tried:,} candidates tried)", file=sys.stderr)
            return 1
        cs = _BRUTE_SETS.get(args.charset, string.digits)
        ml = max(1, min(6, args.max_len))
        if algo in ("md5crypt", "sha256crypt", "sha512crypt"):
            r = brute_force(h, algo, cs, ml, "", SALT_CRYPT, maxc, progress=False)
        else:
            r = brute_force(h, algo, cs, ml, salt, salt_mode, maxc, progress=False)
        row = {"user": "", "hash": h, "algo": r.algo,
               "status": r.status, "password": r.password}
        if args.json:
            return _emit(results_to_json([row]), args.output)
        if r.status == "cracked":
            _emit(f"{h}:{r.password}", args.output)
            return 0
        print(f"[-] not found ({r.tried:,} candidates tried)", file=sys.stderr)
        return 1

    # ── verify ──
    if args.verify:
        h, pw = args.verify
        algo = args.algo if (args.algo and args.algo in ALGOS) else None
        if algo in ("md5crypt", "sha256crypt", "sha512crypt"):
            match, used = verify_password(pw, h, algo, "", SALT_CRYPT)
        else:
            match, used = verify_password(pw, h, algo, salt, salt_mode)
        if args.json:
            return _emit(json.dumps({"hash": h, "algo": used, "match": match}), args.output)
        print("MATCH" if match else "NO MATCH")
        return 0 if match else 1

    # ── reference ──
    if args.reference:
        lines = ["# OHashId — hashcat / john mode reference", ""]
        for a in ALGOS.values():
            lines.append(f"{a.name:<28} hashcat {('-m '+a.hashcat) if a.hashcat else 'n/a':<10} "
                         f"john {a.john:<18} {'crackable' if a.crackable else 'id-only'}")
        return _emit("\n".join(lines), args.output)

    # ── selftest ──
    if args.selftest:
        results = run_selftest()
        npass = sum(1 for _, p, _ in results if p)
        if args.json:
            payload = {"passed": npass, "total": len(results),
                       "tests": [{"name": n, "pass": p} for n, p, _ in results]}
            return _emit(json.dumps(payload, indent=2), args.output)
        for name, passed, detail in results:
            print(f"[{'PASS' if passed else 'FAIL'}] {name}")
        print(f"\n{npass}/{len(results)} passed")
        return 0 if npass == len(results) else 1

    parser.print_help()
    return 0
