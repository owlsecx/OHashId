from __future__ import annotations

import time
from typing import List, Optional, Tuple

from .algo_registry import ALGOS
from .crypt_families import md5crypt, sha256crypt, sha512crypt
from .fast_hash import h_crc32, h_hashlib, h_mysql_new, h_mysql_old, h_ntlm

# ═══════════════════════════════════════════════════════════════
# BENCHMARK
# ═══════════════════════════════════════════════════════════════

def benchmark_algo(algo: str, secs: float = 1.0) -> Tuple[int, float]:
    """Return (hashes_computed, rate_per_sec) for an algorithm over ~secs."""
    sample = b"benchmark-password-sample"
    a = ALGOS.get(algo)
    if not a:
        return 0, 0.0

    def one(i: int) -> None:
        data = sample + str(i).encode()
        if algo in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512",
                    "sha3_224", "sha3_256", "sha3_384", "sha3_512"):
            h_hashlib(algo, data)
        elif algo == "ntlm":
            h_ntlm("pw" + str(i))
        elif algo == "mysql_old":
            h_mysql_old("pw" + str(i))
        elif algo == "mysql_new":
            h_mysql_new("pw" + str(i))
        elif algo == "crc32":
            h_crc32(data)
        elif algo == "md5crypt":
            md5crypt(data, "abcdefgh")
        elif algo == "sha256crypt":
            sha256crypt(data, "abcdefgh")
        elif algo == "sha512crypt":
            sha512crypt(data, "abcdefgh")
        else:
            h_hashlib("md5", data)

    count = 0
    t0 = time.time()
    # Work in small batches to keep the timing loop cheap.
    batch = 2000 if algo not in ("md5crypt", "sha256crypt", "sha512crypt") else 50
    while time.time() - t0 < secs:
        for i in range(batch):
            one(count + i)
        count += batch
    elapsed = time.time() - t0
    rate = count / elapsed if elapsed > 0 else 0.0
    return count, rate

def run_benchmark(algos: Optional[List[str]] = None, secs: float = 1.0) -> List[Tuple[str, int, float]]:
    targets = algos or ["md5", "sha1", "sha256", "sha512", "sha3_256",
                        "ntlm", "mysql_old", "mysql_new", "crc32",
                        "md5crypt", "sha256crypt", "sha512crypt"]
    results: List[Tuple[str, int, float]] = []
    for alg in targets:
        a = ALGOS.get(alg)
        if not a or not a.crackable:
            continue
        cnt, rate = benchmark_algo(alg, secs)
        results.append((alg, cnt, rate))
    return results

def _fmt_rate(rate: float) -> str:
    if rate >= 1_000_000:
        return f"{rate/1_000_000:.2f} MH/s"
    if rate >= 1_000:
        return f"{rate/1_000:.2f} kH/s"
    return f"{rate:.0f} H/s"
