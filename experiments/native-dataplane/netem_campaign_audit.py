#!/usr/bin/env python3
"""Audit the archived netem campaign summary for internal consistency.

The archive (results/netem-veth-2026-12-17.json) mixes three campaigns:
an initial symmetric run (lossy-mobile INVALID, preserved as-is), an
asymmetric run, and the green 5-profile campaign whose efficacy fields
are null because only job conclusions were read -- job success proves
validity (the gate exits nonzero otherwise) but NOT efficacy, which is
reported and non-blocking. This auditor fails closed if a later edit
invents numbers for the green campaign, flips the preserved invalid
result, drops a profile, breaks ratio/efficacy consistency, or loses
the non-claims. It reads archived evidence only: netem on one runner
is not WAN; no 95%/ZK claim is made or checked here.
"""
import json, re, sys

PROFILES = {"burst-jitter-reorder", "reorder-heavy", "lossy-mobile",
            "asym-ack-throttled", "asym-rev-loss-jitter"}
SHA256 = re.compile(r"^[0-9a-f]{64}$")
RUN_ID = re.compile(r"/actions/runs/(\d+)$")
# Fields that must stay null in the green campaign until read from the
# real artifact JSONs (14-day retention); filling them from job status
# would be inventing evidence.
GREEN_NULL_FIELDS = ("efficacy_pass", "goodput_ratio", "lat_p99_ratio",
                     "lat_p99_ms", "retx", "drops", "artifact_size",
                     "artifact_sha256")


def _check_ratios(name, p, errs):
    """Where ratios were actually read, efficacy must match the
    pre-registered thresholds (goodput >= 0.90 and p99 <= 1.10)."""
    g, lat, eff = p.get("goodput_ratio"), p.get("lat_p99_ratio"), p.get("efficacy_pass")
    if g is None or lat is None:
        if eff is not None:
            errs.append(f"{name}: efficacy_pass set without read ratios")
        return
    if eff != (g >= 0.90 and lat <= 1.10):
        errs.append(f"{name}: efficacy_pass={eff} inconsistent with ratios {g}/{lat}")


def _check_artifact(name, p, run_id, errs):
    want = f"netem-veth-{name}-{run_id}"
    if p.get("artifact") != want:
        errs.append(f"{name}: artifact {p.get('artifact')!r} != {want!r}")
    sha = p.get("artifact_sha256")
    if sha is not None and not SHA256.match(sha):
        errs.append(f"{name}: artifact_sha256 not a sha256 hex digest")


def audit(ev):
    errs = []
    nc = ev.get("non_claims", "")
    if "!= WAN" not in nc or "no 95%" not in nc or "no ZK" not in nc:
        errs.append("non_claims missing or weakened")

    # Initial symmetric campaign: lossy-mobile invalid, preserved.
    sym = ev.get("profiles", {})
    if set(sym) != PROFILES - {"asym-ack-throttled", "asym-rev-loss-jitter"}:
        errs.append(f"symmetric profiles {sorted(sym)} != pre-registered 3")
    m = RUN_ID.search(ev.get("source_run", ""))
    if not m:
        errs.append("source_run has no run id")
    else:
        for name, p in sym.items():
            _check_artifact(name, p, m.group(1), errs)
            _check_ratios(name, p, errs)
    lossy = sym.get("lossy-mobile", {})
    if lossy.get("validity_pass") is not False:
        errs.append("lossy-mobile initial campaign must stay validity_pass=false")
    if lossy.get("validity", {}).get("all_runs_complete") is not False:
        errs.append("lossy-mobile all_runs_complete must stay false (preserved)")
    for name in ("burst-jitter-reorder", "reorder-heavy"):
        if sym.get(name, {}).get("validity_pass") is not True:
            errs.append(f"{name}: initial validity_pass must stay true")

    # Asymmetric campaign.
    asym = ev.get("asymmetric_campaign", {})
    aprof = asym.get("profiles", {})
    if set(aprof) != {"asym-ack-throttled", "asym-rev-loss-jitter"}:
        errs.append(f"asymmetric profiles {sorted(aprof)} != pre-registered 2")
    m = RUN_ID.search(asym.get("source_run", ""))
    if not m:
        errs.append("asymmetric source_run has no run id")
    else:
        for name, p in aprof.items():
            _check_artifact(name, p, m.group(1), errs)
            _check_ratios(name, p, errs)
            if p.get("validity_pass") is not True:
                errs.append(f"{name}: asymmetric validity_pass must stay true")

    # Green 5-profile campaign: validity derived from job success only.
    green = ev.get("green_campaign", {})
    gprof = green.get("profiles", {})
    if set(gprof) != PROFILES:
        errs.append(f"green profiles {sorted(gprof)} != all 5 pre-registered")
    m = RUN_ID.search(green.get("source_run", ""))
    if not m:
        errs.append("green source_run has no run id")
        run_id = None
    else:
        run_id = m.group(1)
    job_ids = []
    for name, p in gprof.items():
        if run_id:
            _check_artifact(name, p, run_id, errs)
        if p.get("conclusion") != "success" or p.get("validity_pass") is not True:
            errs.append(f"green {name}: conclusion/validity_pass not success/true")
        for f in GREEN_NULL_FIELDS:
            if p.get(f) is not None:
                errs.append(f"green {name}: {f}={p.get(f)!r} filled without "
                            "artifact evidence (must stay null)")
        if not p.get("job_id"):
            errs.append(f"green {name}: job_id missing")
        job_ids.append(p.get("job_id"))
        if p.get("started_at", "") > p.get("completed_at", ""):
            errs.append(f"green {name}: started_at after completed_at")
    if len(set(job_ids)) != len(job_ids):
        errs.append("green job_ids not unique")
    if "nao prova efficacy" not in green.get("note", "") and \
       "não prova efficacy" not in green.get("note", ""):
        errs.append("green note must state job success does not prove efficacy")
    return errs


if __name__ == "__main__":
    with open(sys.argv[1]) as f:
        errors = audit(json.load(f))
    for e in errors:
        print("FAIL", e)
    print("PASS netem campaign archive audit" if not errors
          else f"FAIL netem campaign archive audit ({len(errors)} errors)")
    sys.exit(1 if errors else 0)
