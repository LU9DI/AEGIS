"""Streaming epoch build bench + total-cost ledger.
Pre-registered AEGIS-PIR-STREAMING-EPOCH-TOTAL-COST-2026-12-15.md.
Subprocess modes measure peak RSS (ru_maxrss) per constructor.
"""
import math, random, resource, subprocess, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

N, C, H, B, REC = 10_000, 100, 2_000, 20_000, 1024

def gen(seed):
    rng = random.Random(seed)
    for _ in range(N):
        yield rng.randbytes(REC)

def child(mode, seed):
    from anonlab.pir_hint_backup_swap import BackupSwapHintClient
    kw = dict(chunks=C, hints=H, backups=B, servers=4,
              rng=random.Random(seed + 1),
              allow_insecure_rng_for_testing=True,
              single_sided=True, authenticate_answers=True)
    t0 = time.perf_counter()
    if mode == "memory":
        c = BackupSwapHintClient(list(gen(seed)), **kw)
    else:
        c = BackupSwapHintClient.from_stream(gen(seed), n=N,
                                             rec_len=REC, **kw)
    wall = time.perf_counter() - t0
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024
    print(f"{mode} seed={seed} wall={wall:.2f}s peak_rss={rss:.1f}MiB "
          f"state={c.state_bytes() / 2**20:.3f}MiB backups={len(c.backups)}")

if __name__ == "__main__" and len(sys.argv) > 1:
    child(sys.argv[1], int(sys.argv[2]))
    raise SystemExit

for seed in (20261215, 777):
    for mode in ("memory", "stream"):
        subprocess.run([sys.executable, __file__, mode, str(seed)],
                       check=True)

# Total-cost ledger, standing config (arithmetic, disclosed).
coord_bits = math.ceil(math.log2(N // C))
upload_b = math.ceil(C * coord_bits / 8) + math.ceil(C / 8)
print(f"ledger online down=8KiB/q upload_packed={upload_b}B/q "
      f"(coords+partition bitmap) server_record_reads=100/q "
      f"(25/server) vs direct 1")
for q in (2_000, 20_000, 200_000):
    rebuild = N / q  # KiB/q amortized full-DB stream, B=Q assumed
    print(f" Q={q}: rebuild_down={rebuild:.3f}KiB/q "
          f"total_down={8 + rebuild:.3f}KiB/q")
