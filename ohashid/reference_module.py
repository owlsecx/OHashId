from __future__ import annotations

from datetime import datetime

from .algo_reference_data import ALGO_INFO, _algo_info
from .algo_registry import ALGOS, algo_label
from .colour_design_system import C, color
from .save_clipboard import offer_save
from .ui_primitives import ask, confirm, err, hint, print_header, section, table, wrap_print

# ═══════════════════════════════════════════════════════════════
# REFERENCE MODULE  (hashcat / john mode mapping)
# ═══════════════════════════════════════════════════════════════

def module_reference() -> None:
    print_header("hashcat / John Mode Reference")
    section("Mode mapping")
    rows = []
    for a in ALGOS.values():
        rows.append([
            a.name,
            f"-m {a.hashcat}" if a.hashcat else "—",
            a.john,
            color("crack", C.GREEN) if a.crackable else color("id-only", C.DIM),
        ])
    table(["Algorithm", "hashcat", "john --format", "OHashId"], rows)
    print()
    hint("hashcat: hashcat -m <mode> hashes.txt wordlist.txt")
    hint("john   : john --format=<name> hashes.txt --wordlist=wordlist.txt")
    print()
    if confirm("Show an algorithm description?", False):
        key = ask("Algorithm key (e.g. sha512crypt)")
        if key in ALGO_INFO or key in ALGOS:
            section(algo_label(key))
            wrap_print(_algo_info(key), clr=C.WHITE)
        else:
            err("Unknown algorithm key.")
    # export option
    lines = ["# OHashId — hashcat / john mode reference", ""]
    for a in ALGOS.values():
        lines.append(f"{a.name:<28} hashcat {('-m '+a.hashcat) if a.hashcat else 'n/a':<10} "
                     f"john {a.john:<18} {'crackable' if a.crackable else 'id-only'}")
    offer_save("\n".join(lines) + "\n",
               f"ohashid-modes-{datetime.now():%Y%m%d-%H%M%S}.txt")
