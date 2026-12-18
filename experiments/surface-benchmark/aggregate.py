"""Paired-sample aggregator for surface benchmark. Synthetic/local only:
no 95%/WAN/ZK claim without a real paired WAN run feeding this.

Hardening v2 (preregistered 2026-12-18, thresholds fixed before controls):
- Each record is one pair: unique pair_id per path + baseline
  "direct_same_conditions" attestation, else INVALID (unpaired/replayed
  samples cannot pass).
- Error samples count toward error_rate only; they never enter latency or
  throughput stats, and >=MIN_SAMPLES non-error pairs per path are required.
- Ratio is paired, not ratio-of-aggregates: per pair latency ratio
  surface_ms/aegis_ms and throughput ratio aegis_mbps/surface_mbps; per path
  the 5th percentile (nearest-rank) of each; verdict ratio is the minimum
  across paths/metrics, compared UNROUNDED against THRESHOLD (rounding is
  display-only, so 0.94996 cannot round up to a PASS).
"""
import math, statistics
from gate import CRITICAL_PATHS, THRESHOLD, MAX_ERROR_RATE, MIN_SAMPLES

def _num(x):
    return isinstance(x,(int,float)) and not isinstance(x,bool) and math.isfinite(x) and x>0

def _pct(xs,q):
    s=sorted(xs); return s[max(0,math.ceil(q*len(s))-1)]  # nearest-rank

def evaluate(records):
    """records: [{path,pair_id,baseline,surface_ms,aegis_ms,surface_mbps,aegis_mbps,error}]"""
    if not isinstance(records,list) or not records:
        return {"verdict":"INVALID","errors":["records non-empty list required"]}
    by={p:[] for p in CRITICAL_PATHS}; errs=[]; seen=set()
    for r in records:
        if not isinstance(r,dict) or r.get("path") not in by:
            errs.append("unknown/missing path"); continue
        if r.get("baseline")!="direct_same_conditions":
            errs.append(f"{r['path']}: baseline must be direct_same_conditions"); continue
        pid=r.get("pair_id")
        if not isinstance(pid,str) or not pid:
            errs.append(f"{r['path']}: pair_id non-empty str required"); continue
        if (r["path"],pid) in seen:
            errs.append(f"{r['path']}: duplicate pair_id {pid!r}"); continue
        seen.add((r["path"],pid))
        if not all(_num(r.get(k)) for k in ("surface_ms","aegis_ms","surface_mbps","aegis_mbps")):
            errs.append(f"{r['path']}: positive finite numeric required"); continue
        if not isinstance(r.get("error"),bool):
            errs.append(f"{r['path']}: error bool required"); continue
        by[r["path"]].append(r)
    if errs: return {"verdict":"INVALID","errors":sorted(set(errs))}
    per={}; ratio=math.inf; err_max=0.0
    for p,rs in by.items():
        good=[r for r in rs if not r["error"]]
        if len(good)<MIN_SAMPLES:
            return {"verdict":"INVALID","errors":[f"{p}: non-error samples {len(good)}<{MIN_SAMPLES}"]}
        lat=_pct([r["surface_ms"]/r["aegis_ms"] for r in good],0.05)
        thr=_pct([r["aegis_mbps"]/r["surface_mbps"] for r in good],0.05)
        err=sum(r["error"] for r in rs)/len(rs)
        ratio=min(ratio,lat,thr); err_max=max(err_max,err)
        per[p]={"n":len(rs),"n_good":len(good),
                "latency_ratio_p5":round(lat,4),"throughput_ratio_p5":round(thr,4),
                "surface_p95_ms":round(_pct([r["surface_ms"] for r in good],0.95),4),
                "aegis_p95_ms":round(_pct([r["aegis_ms"] for r in good],0.95),4),
                "error_rate":round(err,4)}
    ok=ratio>=THRESHOLD and err_max<=MAX_ERROR_RATE
    return {"verdict":"PASS" if ok else "FAIL","ratio":round(ratio,4),
            "max_error_rate":round(err_max,4),"threshold":THRESHOLD,
            "per_path":per,"claim":"none: paired WAN run required"}
