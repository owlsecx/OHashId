from __future__ import annotations

import csv
import io
import json
from typing import Any, Dict, List

from .algo_registry import ALGOS, algo_label
from .config import CONFIG
from .hash_identifier import Candidate
from .identity_constants import __version__, __website__
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# EXPORT  (cracked pairs → TXT / CSV / JSON)
# ═══════════════════════════════════════════════════════════════

def results_to_txt(rows: List[Dict[str, Any]], title: str = "OHashId results") -> str:
    buf = io.StringIO()
    buf.write(f"# {title}\n")
    buf.write(f"# Generated {stamp()} by OHashId v{__version__} ({__website__})\n")
    buf.write(f"# Authorized testing / your own hashes only.\n")
    buf.write("#\n")
    cracked = [r for r in rows if r.get("status") == "cracked"]
    buf.write(f"# cracked {len(cracked)}/{len(rows)}\n\n")
    for r in rows:
        user = r.get("user") or ""
        prefix = f"{user}:" if user else ""
        if r.get("status") == "cracked":
            buf.write(f"{prefix}{r['hash']}:[REDACTED]  [{r.get('algo','')}]\n")
        else:
            buf.write(f"{prefix}{r['hash']}  [{r.get('algo','')}] <{r.get('status')}>\n")
    return buf.getvalue()

def results_to_csv(rows: List[Dict[str, Any]]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["user", "hash", "algo", "status", "password"])
    for r in rows:
        w.writerow([r.get("user", ""), r.get("hash", ""), r.get("algo", ""),
                    r.get("status", ""), "[REDACTED]" if r.get("password") else ""])
    return buf.getvalue()

def results_to_json(rows: List[Dict[str, Any]]) -> str:
    payload = {
        "tool": "OHashId",
        "version": __version__,
        "website": __website__,
        "generated": stamp(CONFIG.get("utc_timestamps", False)),
        "total": len(rows),
        "cracked": sum(1 for r in rows if r.get("status") == "cracked"),
        "results": [{**r, "password": "[REDACTED]"} if r.get("password") else r
                    for r in rows],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)

def identify_to_json(h: str, cands: List[Candidate]) -> str:
    payload = {
        "tool": "OHashId",
        "version": __version__,
        "hash": h,
        "candidates": [
            {
                "algorithm": algo_label(c.algo),
                "key": c.algo,
                "confidence": c.confidence,
                "hashcat_mode": (ALGOS[c.algo].hashcat if c.algo in ALGOS else None),
                "john_format": (ALGOS[c.algo].john if c.algo in ALGOS else None),
                "crackable_here": (ALGOS[c.algo].crackable if c.algo in ALGOS else False),
                "reason": c.reason,
            }
            for c in cands
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)
