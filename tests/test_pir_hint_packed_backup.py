"""Packed backup storage, pre-registered
experiments/AEGIS-PIR-PACKED-BACKUP-STORAGE-2026-12-15.md.
Fingerprints pinned from pre-change code: representation
change must not alter rng order or any state value."""
import hashlib, json, random, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from anonlab.pir_hint_backup_swap import BackupSwapHintClient

EXPECTED = {
    True: ("8a0a18c9e4504f12add0ababfec382829827aab30"
           "ee27640c2d5ade1235eaa58", 55200),
    False: ("bfee43159479f528c27dd761a96bfbb2a476e1aa64299"
            "e6e8a83e902ab4077f7", 61600),
}

def fingerprint(c):
    h = hashlib.sha256()
    h.update(json.dumps(c.hint_chunks).encode())
    h.update(json.dumps([sorted(d.items())
                         for d in c.hint_coord]).encode())
    for p in c.parity:
        h.update(p.to_bytes(32, "little"))
    for a, coords, pa, pac in c.backups:
        h.update(bytes((a >> ch) & 1 for ch in range(20)))
        h.update(json.dumps(list(coords)).encode())
        h.update(pa.to_bytes(32, "little"))
        h.update(b"N" if pac is None
                 else pac.to_bytes(32, "little"))
    return h.hexdigest()

class PackedBackupTest(unittest.TestCase):
    def test_state_bit_identical_to_pre_change(self):
        rng = random.Random(1)
        recs = [rng.randbytes(32) for _ in range(1000)]
        for single_sided, (digest, state) in EXPECTED.items():
            for stream in (False, True):
                kw = dict(chunks=20, hints=300, backups=200,
                          servers=4, rng=random.Random(7),
                          allow_insecure_rng_for_testing=True,
                          single_sided=single_sided,
                          authenticate_answers=True)
                c = BackupSwapHintClient.from_stream(
                    iter(recs), n=1000, rec_len=32, **kw) \
                    if stream else BackupSwapHintClient(recs, **kw)
                self.assertEqual(fingerprint(c), digest)
                self.assertEqual(c.state_bytes(), state)

if __name__ == "__main__":
    unittest.main()
