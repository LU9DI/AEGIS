"""v0.3 adapter health corpus (synthetic, pre-registered bar in
docs/ADBLOCK-V0.3-ADAPTERS-2026-12-15.md). Real adblock-rust
bridge required; invented fixture rules/elements only -- NOT a
real YouTube/Instagram blocking rate."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from anonlab.adblock_adapters import ADAPTERS, health_check, match_adapter

LOOKALIKES = ("https://evil-youtube.com/", "https://youtube.com.evil.example/",
              "https://notinstagram.com/", "https://instagram.com.evil.example/")

if __name__ == "__main__":
    results = [health_check(a) for a in ADAPTERS]
    lookalike_matches = sum(match_adapter(u) is not None for u in LOOKALIKES)
    out = {"synthetic": True, "adapters": results,
           "lookalike_matches": lookalike_matches,
           "bar": {"recall>=0.90": all(r["recall"] >= 0.90 for r in results),
                   "fpr<=0.05": all(r["fpr"] <= 0.05 for r in results),
                   "protected_hidden=0": all(
                       r["protected_hidden"] == 0 for r in results),
                   "lookalike_matches=0": lookalike_matches == 0}}
    print(json.dumps(out, indent=1))
    sys.exit(0 if all(out["bar"].values()) else 1)
