#!/usr/bin/env python3
"""Regression for netem_campaign_audit: the real archived campaign must
pass; tampering with it (invented green efficacy, flipped invalid
lossy-mobile, dropped profile, weakened non-claims) must fail closed.
Synthetic mutations only -- no netem/root/WAN involved."""
import copy, json, os
from netem_campaign_audit import audit

here = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(here, "results", "netem-veth-2026-12-17.json")) as f:
    real = json.load(f)
assert audit(real) == [], audit(real)

def mutated(fn):
    ev = copy.deepcopy(real)
    fn(ev)
    return audit(ev)

# Inventing efficacy for the green campaign from job status: forbidden.
assert mutated(lambda e: e["green_campaign"]["profiles"]["lossy-mobile"]
               .update(efficacy_pass=True))
assert mutated(lambda e: e["green_campaign"]["profiles"]["burst-jitter-reorder"]
               .update(goodput_ratio=1.5))
assert mutated(lambda e: e["green_campaign"]["profiles"]["reorder-heavy"]
               .update(artifact_sha256="a" * 64))
# Rescuing the preserved invalid lossy-mobile result post-hoc: forbidden.
assert mutated(lambda e: e["profiles"]["lossy-mobile"].update(validity_pass=True))
assert mutated(lambda e: e["profiles"]["lossy-mobile"]["validity"]
               .update(all_runs_complete=True))
# Dropping / renaming a green profile, or a non-success job as valid.
assert mutated(lambda e: e["green_campaign"]["profiles"].pop("asym-rev-loss-jitter"))
assert mutated(lambda e: e["green_campaign"]["profiles"]["lossy-mobile"]
               .update(conclusion="failure"))
# Ratio/efficacy inconsistency in a campaign where ratios were read.
assert mutated(lambda e: e["profiles"]["burst-jitter-reorder"]
               .update(goodput_ratio=0.5))  # efficacy_pass stays True
# Artifact pointing at another run, bad sha, weakened non-claims.
assert mutated(lambda e: e["profiles"]["reorder-heavy"]
               .update(artifact="netem-veth-reorder-heavy-999"))
assert mutated(lambda e: e["asymmetric_campaign"]["profiles"]["asym-ack-throttled"]
               .update(artifact_sha256="xyz"))
assert mutated(lambda e: e.update(non_claims="WAN proven"))
assert mutated(lambda e: e["green_campaign"].update(note="all green"))
print("PASS netem_campaign_audit archive + tamper regressions")
