from __future__ import annotations

from .colour_design_system import C, _strip_ansi, color, terminal_width
from .identity_constants import __author__, __version__, __website__

# ═══════════════════════════════════════════════════════════════
# HELP SCREEN
# ═══════════════════════════════════════════════════════════════

def show_help() -> None:
    w = min(terminal_width(), 72)
    inner = w - 2

    def _padb(text: str, width: int) -> str:
        visible = len(_strip_ansi(text))
        return text + " " * max(0, width - visible)

    def box_line(content: str = "") -> None:
        print(color("║", C.CYAN) + _padb(content, inner) + color("║", C.CYAN))

    def box_sep() -> None:
        print(color("╠" + "═" * inner + "╣", C.CYAN))

    print()
    print(color("╔" + "═" * inner + "╗", C.CYAN))
    box_line(color(f"  OHashId v{__version__}  ─  Hash Identifier & Cracker", C.BOLD + C.CYAN))
    box_line(color(f"  {__author__}   │   {__website__}", C.DIM))
    box_sep()

    box_line(color("  ◈  MENU OPTIONS", C.BOLD + C.WHITE))
    box_line()
    items = [
        ("[1]", "Identify ", "detect algorithm(s) by length/charset/format"),
        ("[2]", "Crack    ", "dictionary attack with rules & salt"),
        ("[3]", "Batch    ", "crack a file of hashes (hash / user:hash)"),
        ("[4]", "Brute    ", "bounded incremental brute-force (short pw)"),
        ("[5]", "Verify   ", "check a password against a hash"),
        ("[6]", "Benchmark", "hashes/sec estimate per algorithm"),
        ("[7]", "Wordlist ", "generate / combine / dedupe / stats"),
        ("[8]", "Reference", "hashcat / john mode mapping cheat-sheet"),
        ("[9]", "Self-Test", "run internal known-answer tests"),
        ("[S]", "Settings ", "save dir, rules, caps, clipboard"),
        ("[A]", "About    ", "supported algorithms & ethics"),
        ("[?]", "Help     ", "this reference screen"),
        ("[X]", "Exit     ", ""),
    ]
    for key, label, desc in items:
        k = color(key, C.GREEN)
        l = color(label, C.WHITE + C.BOLD)
        d = color(f"─ {desc}", C.DIM) if desc else ""
        box_line(f"  {k}  {l} {d}")
    box_line()
    box_sep()

    box_line(color("  ◈  CLI FLAGS", C.BOLD + C.WHITE))
    box_line()
    flags = [
        ("--identify H", "identify a hash string"),
        ("--crack H", "crack a hash string"),
        ("--type ALGO", "force algorithm (md5/sha1/.../sha512crypt)"),
        ("--wordlist F", "wordlist file (default built-in ~500)"),
        ("--rules R", "comma rules: case,leet,digits,years,..."),
        ("--salt S", "salt value for salted fast hashes"),
        ("--salt-mode M", "prefix | suffix (salt+pass / pass+salt)"),
        ("--batch F", "crack every hash in a file"),
        ("--json", "machine-readable output"),
        ("-o FILE", "write output to FILE"),
        ("--version", "print version"),
        ("--help", "argparse help"),
    ]
    for fl, desc in flags:
        box_line(f"  {color(fl, C.GREEN):<{len(fl)+len(C.GREEN)+len(C.RESET)}}")
        box_line(color(f"      {desc}", C.DIM))
    box_line()
    box_sep()
    box_line(color("  ◈  EXAMPLES", C.BOLD + C.WHITE))
    box_line()
    ex = [
        "OHashId --identify 5f4dcc3b5aa765d61d8327deb882cf99",
        "OHashId --crack 5f4dcc3b5aa765d61d8327deb882cf99",
        "OHashId --crack HASH --type sha256 --wordlist rockyou.txt",
        "OHashId --crack '$6$abc$...' --rules all",
        "OHashId --batch hashes.txt --json -o out.json",
    ]
    for e in ex:
        box_line(color("  " + e, C.DIM))
    box_line()
    box_sep()
    box_line(color("  Authorized testing / your own hashes only.", C.ORANGE))
    print(color("╚" + "═" * inner + "╝", C.CYAN))
