"""Paired-sample aggregator for surface benchmark. Synthetic/local only:
no 95%/WAN/ZK claim without a real paired WAN run feeding this."""
import math, statistics
from gate import CRITICAL_PATHS, THRESHOLD, MAX_ERROR_RATE, MIN_SAMPLES

def _num(x):
    return isinstance(x,(int,float)) and not isinstance(x,bool) and math.isfinite(x) and x>0

def _p95(xs):
    s=sorted(xs); return s[max(0,math.ceil(0.95*len(s))-1)]  # nearest-rank

def evaluate(records):
    """records: [{path,surface_ms,aegis_ms,surface_mbps,aegis_mbps,error}]"""
    if not isinstance(records,list) or not records:
        return {"verdict":"INVALID","errors":["records non-empty list required"]}
    by={p:[] for p in CRITICAL_PATHS}; errs=[]
    for r in records:
        if not isinstance(r,dict) or r.get("path") not in by:
            errs.append("unknown/missing path"); continue
        if not all(_num(r.get(k)) for k in ("surface_ms","aegis_ms","surface_mbps","aegis_mbps")):
            errs.append(f"{r['path']}: positive finite numeric required"); continue
        if not isinstance(r.get("error"),bool):
            errs.append(f"{r['path']}: error bool required"); continue
        by[r["path"]].append(r)
    if errs: return {"verdict":"INVALID","errors":sorted(set(errs))}
    per={}
    for p,rs in by.items():
        if len(rs)<MIN_SAMPLES:
            return {"verdict":"INVALID","errors":[f"{p}: samples {len(rs)}<{MIN_SAMPLES}"]}
        per[p]={
            "n":len(rs),
            "latency_ratio":round(_p95([r["surface_ms"] for r in rs])/_p95([r["aegis_ms"] for r in rs]),4),
            "throughput_ratio":round(statistics.median([r["aegis_mbps"] for r in rs])/statistics.median([r["surface_mbps"] for r in rs]),4),
            "error_rate":round(sum(r["error"] for r in rs)/len(rs),4),
        }
    ratio=min(min(v["latency_ratio"],v["throughput_ratio"]) for v in per.values())
    err=max(v["error_rate"] for v in per.values())
    ok=ratio>=THRESHOLD and err<=MAX_ERROR_RATE
    return {"verdict":"PASS" if ok else "FAIL","ratio":ratio,"max_error_rate":err,
            "threshold":THRESHOLD,"per_path":per,"claim":"none: paired WAN run required"}
