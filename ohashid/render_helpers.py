from __future__ import annotations

from typing import List

from .algo_registry import ALGOS, algo_label
from .benchmark import _fmt_rate
from .colour_design_system import C, color
from .crack_engine import CrackResult
from .hash_identifier import Candidate
from .ui_primitives import err, hint, ok, section, table, warn

# ═══════════════════════════════════════════════════════════════
# RENDER HELPERS
# ═══════════════════════════════════════════════════════════════

def _conf_color(conf: int) -> str:
    if conf >= 90:
        return C.GREEN
    if conf >= 70:
        return C.CYAN
    if conf >= 40:
        return C.YELLOW
    return C.DIM

def render_identify(h: str, cands: List[Candidate]) -> None:
    section(f"Hash  ({len(h)} chars)")
    print(color("  │ " + (h if len(h) <= 120 else h[:117] + "…"), C.WHITE))
    if not cands:
        print()
        warn("No known algorithm matched this string.")
        hint("Check for stray whitespace, a username prefix, or an encoding wrapper.")
        return
    section("Ranked candidates")
    rows = []
    for c in cands:
        a = ALGOS.get(c.algo)
        hc = (a.hashcat if a and a.hashcat else "—")
        jf = (a.john if a else "—")
        crk = (color("yes", C.GREEN) if (a and a.crackable) else color("no", C.DIM))
        conf = color(f"{c.confidence}%", _conf_color(c.confidence))
        rows.append([algo_label(c.algo), conf, f"-m {hc}", jf, crk, c.reason])
    table(["Algorithm", "Conf", "hashcat", "john", "crack?", "Why"], rows)
    print()
    top = cands[0]
    a = ALGOS.get(top.algo)
    if a and a.note:
        hint(f"{a.name}: {a.note}")
    if a and not a.crackable:
        warn(f"OHashId can identify {a.name} but cannot crack it here.")
    # Suggested external commands for the top candidate
    if a:
        section("Suggested external attack commands")
        if a.hashcat:
            print(color(f"  │ hashcat -m {a.hashcat} -a 0 hash.txt wordlist.txt", C.DIM))
        print(color(f"  │ john --format={a.john} --wordlist=wordlist.txt hash.txt", C.DIM))

def render_crack_result(r: CrackResult) -> None:
    section("Crack result")
    print(f"  │ Algorithm : {color(algo_label(r.algo), C.CYAN)}")
    print(f"  │ Candidates: {color(f'{r.tried:,}', C.WHITE)} tried in "
          f"{color(f'{r.seconds:.2f}s', C.DIM)}")
    if r.seconds > 0:
        print(f"  │ Rate      : {color(_fmt_rate(r.tried / r.seconds), C.DIM)}")
    print()
    if r.status == "cracked":
        ok(f"PASSWORD FOUND → {color(r.password, C.GREEN + C.BOLD)}")
    elif r.status == "unsupported":
        err("This algorithm cannot be cracked by OHashId on this platform.")
    elif r.status == "exhausted":
        warn("Candidate ceiling reached before a match — widen the wordlist or raise the cap.")
    else:
        warn("Not found with this wordlist / rule set.")
