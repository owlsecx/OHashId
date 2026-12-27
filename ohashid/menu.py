from __future__ import annotations

import sys
import time
from typing import Callable, Dict

from .bruteforce import module_brute
from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .help_screen import show_help
from .identity_constants import __website__
from .interactive_modules import module_about, module_batch, module_benchmark, module_crack, module_identify, module_settings, module_wordlist
from .extras import module_auto, module_strength
from .reference_module import module_reference
from .selftest_module import module_selftest
from .ui_primitives import banner, err, warn
from .verify_module import module_verify

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1", C.GREEN,   "Identify",   "detect hash algorithm(s)"),
    ("2", C.GREEN,   "Crack",      "dictionary attack + rules + salt"),
    ("3", C.MAGENTA, "Batch",      "crack a file of hashes"),
    ("4", C.MAGENTA, "Brute",      "bounded incremental brute-force"),
    ("5", C.GREEN,   "Verify",     "check a password against a hash"),
    ("6", C.CYAN,    "Benchmark",  "hashes/sec per algorithm"),
    ("7", C.CYAN,    "Wordlist",   "generate / combine / dedupe / stats"),
    ("8", C.BLUE,    "Reference",  "hashcat / john mode mapping"),
    ("9", C.BLUE,    "Self-Test",  "run known-answer tests"),
    ("0", C.GREEN,   "Auto",       "identify + crack + rate a file"),
    ("T", C.CYAN,    "Strength",   "assess a password's strength"),
    ("S", C.YELLOW,  "Settings",   "configure OHashId"),
    ("A", C.YELLOW,  "About",      "algorithms & ethics"),
    ("?", C.BLUE,    "Help",       "command reference"),
    ("X", C.RED,     "Exit",       ""),
]

_DISPATCH: Dict[str, Callable[[], None]] = {
    "1": module_identify,
    "2": module_crack,
    "3": module_batch,
    "4": module_brute,
    "5": module_verify,
    "6": module_benchmark,
    "7": module_wordlist,
    "8": module_reference,
    "9": module_selftest,
    "0": module_auto,
    "T": module_strength,
    "S": module_settings,
    "A": module_about,
    "?": show_help,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<12}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(); return
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
