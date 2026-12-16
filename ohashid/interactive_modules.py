from __future__ import annotations

import sys
from datetime import datetime
from pathlib import Path
from typing import Optional, Tuple

from .algo_registry import ALGOS, algo_label
from .batch import crack_batch
from .benchmark import _fmt_rate, benchmark_algo
from .bruteforce import combinator
from .colour_design_system import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .crack_engine import best_crack_algo, crack_hash, iter_wordlist
from .crack_verifiers import SALT_CRYPT, SALT_NONE, SALT_PREFIX, SALT_SUFFIX
from .deps import _CRYPT_AVAILABLE, _MD4_AVAILABLE
from .export import identify_to_json
from .hash_identifier import identify, normalize_hash
from .hash_structure import render_structure
from .identity_constants import __author__, __version__, __website__
from .render_helpers import render_crack_result, render_identify
from .rules_engine import mangle, parse_rules
from .save_clipboard import offer_clipboard, offer_export, offer_save
from .ui_primitives import ask, confirm, err, hint, info, ok, print_header, section, table, warn, wrap_print
from .wordlist_builtin import builtin_wordlist
from .wordlist_tools import wl_combine, wl_dedupe, wl_from_pattern, wl_stats

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

def module_identify() -> None:
    print_header("Hash Identifier")
    raw = ask("Paste a hash (or user:hash)")
    if not raw:
        warn("Nothing entered."); return
    user, h = normalize_hash(raw)
    if user:
        info(f"Stripped user prefix: {user}")
    render_structure(h)
    cands = identify(h)
    render_identify(h, cands)
    if cands:
        print()
        js = identify_to_json(h, cands)
        offer_save(js, f"ohashid-identify-{datetime.now():%Y%m%d-%H%M%S}.json")
        offer_clipboard(js)

def _choose_algo(default: Optional[str]) -> Optional[str]:
    """Let the user confirm or override the detected algorithm."""
    keys = [k for k, a in ALGOS.items() if a.crackable]
    print()
    print(color("  ┌─ Crackable algorithms", C.YELLOW + C.BOLD))
    for i, k in enumerate(keys, 1):
        mark = color("  (detected)", C.GREEN) if k == default else ""
        print(f"  {color(f'[{i}]', C.GREEN)} {algo_label(k)}{mark}")
    prompt = "Algorithm number"
    if default:
        prompt += f" (Enter = {algo_label(default)})"
    ch = ask(prompt)
    if not ch and default:
        return default
    if ch.isdigit() and 1 <= int(ch) <= len(keys):
        return keys[int(ch) - 1]
    err("Invalid algorithm selection.")
    return None

def _choose_salt() -> Tuple[str, str]:
    print()
    print(color("  ┌─ Salt handling", C.YELLOW + C.BOLD))
    print(f"  {color('[1]', C.GREEN)} None")
    print(f"  {color('[2]', C.GREEN)} salt + password   (H(salt+pass))")
    print(f"  {color('[3]', C.GREEN)} password + salt   (H(pass+salt))")
    print(color("      (crypt $1$/$5$/$6$ hashes carry their own salt automatically)", C.DIM))
    ch = ask("Choose [1]") or "1"
    if ch == "2":
        return ask("Salt value"), SALT_PREFIX
    if ch == "3":
        return ask("Salt value"), SALT_SUFFIX
    return "", SALT_NONE

def module_crack() -> None:
    print_header("Dictionary Cracker")
    h = ask("Paste the hash to crack")
    if not h:
        warn("Nothing entered."); return
    cands = identify(h)
    if cands:
        info("Detected: " + ", ".join(
            f"{algo_label(c.algo)} ({c.confidence}%)" for c in cands[:3]))
    default = best_crack_algo(h)
    algo = _choose_algo(default)
    if not algo:
        return

    # salt (crypt families ignore manual salt)
    if algo in ("md5crypt", "sha256crypt", "sha512crypt"):
        salt, salt_mode = "", SALT_CRYPT
        info("crypt-style hash: salt and rounds read from the hash itself.")
    else:
        salt, salt_mode = _choose_salt()

    wl_path = ask("Wordlist path (Enter = built-in ~500)")
    words = iter_wordlist(wl_path or None)
    info(f"{len(words):,} base words loaded.")

    rule_spec = ask("Rules (case,leet,digits,years,symbols,prepend,reverse,all)",
                    CONFIG.get("default_rules", "case,leet,digits"))
    rules = parse_rules(rule_spec)
    info(f"Rules: {', '.join(rules)}")
    if words:
        preview = mangle(words[0], rules, 8)
        hint("Sample candidates from '" + words[0] + "': " + ", ".join(preview[:6]))

    cap = int(CONFIG.get("max_rule_mult", 64))
    maxc = int(CONFIG.get("max_candidates", 5_000_000))
    print()
    info("Cracking… (Ctrl-C to stop)")
    try:
        r = crack_hash(h, algo, words, rules, salt, salt_mode, cap, maxc,
                       progress=CONFIG.get("show_progress", True))
    except KeyboardInterrupt:
        warn("Cracking cancelled."); return
    render_crack_result(r)

    if r.status in ("cracked", "uncracked", "exhausted"):
        row = {"user": "", "hash": h, "algo": r.algo,
               "status": r.status, "password": r.password}
        offer_export([row], "crack")
        if r.password:
            offer_clipboard(r.password)

def module_batch() -> None:
    print_header("Batch Cracker")
    path = ask("Path to a file of hashes (hash or user:hash per line)")
    if not path:
        warn("No file given."); return
    p = Path(path).expanduser()
    if not p.exists():
        err(f"File not found: {path}"); return

    print()
    force = confirm("Force a single algorithm for every line?", False)
    forced_algo: Optional[str] = None
    if force:
        forced_algo = _choose_algo(None)
        if not forced_algo:
            return

    wl_path = ask("Wordlist path (Enter = built-in ~500)")
    words = iter_wordlist(wl_path or None)
    info(f"{len(words):,} base words loaded.")

    rule_spec = ask("Rules", CONFIG.get("default_rules", "case,leet,digits"))
    rules = parse_rules(rule_spec)
    salt, salt_mode = _choose_salt()

    cap = int(CONFIG.get("max_rule_mult", 64))
    maxc = int(CONFIG.get("max_candidates", 5_000_000))
    print()
    info("Cracking batch… (Ctrl-C to stop)")
    try:
        rows = crack_batch(str(p), words, rules, salt, salt_mode,
                           forced_algo, cap, maxc,
                           progress=CONFIG.get("show_progress", True))
    except KeyboardInterrupt:
        warn("Batch cancelled."); return
    if not rows:
        warn("No hashes parsed from the file."); return

    cracked = [r for r in rows if r["status"] == "cracked"]
    section(f"Summary — {len(cracked)}/{len(rows)} cracked")
    trows = []
    for r in rows:
        st = r["status"]
        stc = (color("cracked", C.GREEN) if st == "cracked"
               else color(st, C.DIM if st == "uncracked" else C.ORANGE))
        trows.append([
            r.get("user") or "—",
            (r["hash"][:34] + "…") if len(r["hash"]) > 35 else r["hash"],
            algo_label(r["algo"]) if r["algo"] != "unknown" else "unknown",
            stc,
            color(r["password"], C.GREEN + C.BOLD) if r["password"] else "—",
        ])
    table(["User", "Hash", "Algo", "Status", "Password"], trows)
    offer_export(rows, "batch")

def module_benchmark() -> None:
    print_header("Benchmark")
    secs = CONFIG.get("benchmark_secs", 1.0)
    info(f"Measuring ~{secs:.1f}s per algorithm. This estimates single-thread "
         f"stdlib throughput, not GPU speed.")
    print()
    results = []
    all_targets = ["md5", "sha1", "sha256", "sha512", "sha3_256",
                   "ntlm", "mysql_old", "mysql_new", "crc32",
                   "md5crypt", "sha256crypt", "sha512crypt"]
    for alg in all_targets:
        a = ALGOS.get(alg)
        if not a or not a.crackable:
            continue
        cnt, rate = benchmark_algo(alg, secs)
        results.append((alg, cnt, rate))
        sys.stdout.write(f"\r  {color('[*]', C.YELLOW)} {algo_label(alg):<24} "
                         f"{_fmt_rate(rate):>12}        ")
        sys.stdout.flush()
        print()
    print()
    section("Results (single-thread, pure Python)")
    rows = [[algo_label(a), f"{c:,}", _fmt_rate(r)] for a, c, r in
            sorted(results, key=lambda x: x[2], reverse=True)]
    table(["Algorithm", "Hashes", "Rate"], rows)
    print()
    hint("Fast hashes (md5/sha1) run millions/sec; crypt families are "
         "deliberately slow — that is their defence.")

def module_wordlist() -> None:
    print_header("Wordlist Tools")
    print(f"  {color('[1]', C.GREEN)}  Generate from pattern (?d ?l ?u ?s ?a)")
    print(f"  {color('[2]', C.GREEN)}  Combine files")
    print(f"  {color('[3]', C.GREEN)}  Dedupe a file")
    print(f"  {color('[4]', C.GREEN)}  Stats for a file")
    print(f"  {color('[5]', C.GREEN)}  Show built-in list stats")
    print(f"  {color('[6]', C.GREEN)}  Combinator (two lists → a+b)")
    ch = ask("Choose")
    if ch == "1":
        pat = ask("Pattern (e.g. admin?d?d?d)")
        if not pat:
            return
        limit = ask("Max entries", "100000")
        try:
            lim = int(limit)
        except ValueError:
            lim = 100000
        words = wl_from_pattern(pat, lim)
        ok(f"Generated {len(words):,} entries.")
        for w in words[:20]:
            print(color("  │ " + w, C.WHITE))
        if len(words) > 20:
            print(color(f"  │ … {len(words)-20:,} more", C.DIM))
        offer_save("\n".join(words) + "\n",
                   f"ohashid-wordlist-{datetime.now():%Y%m%d-%H%M%S}.txt")
    elif ch == "2":
        raw = ask("Paths separated by spaces")
        paths = [p for p in raw.split() if p]
        if not paths:
            return
        words = wl_dedupe(wl_combine(paths))
        ok(f"Combined → {len(words):,} unique entries.")
        offer_save("\n".join(words) + "\n",
                   f"ohashid-combined-{datetime.now():%Y%m%d-%H%M%S}.txt")
    elif ch == "3":
        path = ask("File to dedupe")
        if not path:
            return
        words = iter_wordlist(path)
        dd = wl_dedupe(words)
        ok(f"{len(words):,} → {len(dd):,} unique ({len(words)-len(dd):,} removed).")
        offer_save("\n".join(dd) + "\n",
                   f"ohashid-dedupe-{datetime.now():%Y%m%d-%H%M%S}.txt")
    elif ch == "4":
        path = ask("File to analyse")
        if not path:
            return
        st = wl_stats(iter_wordlist(path))
        section("Wordlist statistics")
        for k, v in st.items():
            print(f"  │ {k:<12}: {color(str(v), C.CYAN)}")
    elif ch == "5":
        st = wl_stats(builtin_wordlist())
        section("Built-in wordlist statistics")
        for k, v in st.items():
            print(f"  │ {k:<12}: {color(str(v), C.CYAN)}")
    elif ch == "6":
        pa = ask("First list path (Enter = built-in)")
        pb = ask("Second list path (Enter = built-in)")
        sep = ask("Separator (Enter = none)")
        la = iter_wordlist(pa or None)
        lb = iter_wordlist(pb or None)
        lim = ask("Max combinations", "1000000")
        try:
            limit = int(lim)
        except ValueError:
            limit = 1_000_000
        words = combinator(la, lb, sep, limit)
        ok(f"Produced {len(words):,} combinations.")
        for w in words[:20]:
            print(color("  │ " + w, C.WHITE))
        if len(words) > 20:
            print(color(f"  │ … {len(words)-20:,} more", C.DIM))
        offer_save("\n".join(words) + "\n",
                   f"ohashid-combinator-{datetime.now():%Y%m%d-%H%M%S}.txt")
    else:
        err("Invalid choice.")

def module_settings() -> None:
    print_header("Settings & Configuration")
    while True:
        print()
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<16} {color(str(CONFIG[k])[:50], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, float):
                    CONFIG[k] = float(v)
                elif isinstance(cur, int):
                    CONFIG[k] = int(v)
                else:
                    CONFIG[k] = v
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OHashId")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"MD4/NTLM: {'available' if _MD4_AVAILABLE else 'unavailable on this build'}")
    info(f"crypt(3): {'present' if _CRYPT_AVAILABLE else 'using built-in pure-Python crypt'}")
    print()
    section("Supported algorithms")
    rows = []
    for a in ALGOS.values():
        rows.append([a.name,
                     f"-m {a.hashcat}" if a.hashcat else "—",
                     a.john,
                     color("crack", C.GREEN) if a.crackable else color("id-only", C.DIM)])
    table(["Algorithm", "hashcat", "john", "mode"], rows)
    print()
    section("Ethical use")
    wrap_print("OHashId is for authorized security testing, password-policy "
               "review, and recovery of hashes you own or are explicitly "
               "permitted to assess. Do not use it against data you do not "
               "have permission to test.", clr=C.ORANGE)
