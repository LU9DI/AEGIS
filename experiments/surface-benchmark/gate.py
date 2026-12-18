"""Executable denominator for the 95%-of-surface benchmark. No claim without data.

Scope cap (preregistered 2026-12-18): plain PASS only for scope="wan_paired".
Default scope is "synthetic" -> PASS_SYNTHETIC_ONLY; "loopback" ->
PASS_LOOPBACK_ONLY; FAIL stays FAIL. Scope is self-attested, not verified.
"""
import math
CRITICAL_PATHS=("dns","tls_handshake","first_byte","page_load","pir_query")
THRESHOLD=0.95; MAX_ERROR_RATE=0.01; MIN_SAMPLES=30
SCOPES=("synthetic","loopback","wan_paired")
def capped_verdict(ok,scope):
    if not ok: return "FAIL"
    return {"wan_paired":"PASS","loopback":"PASS_LOOPBACK_ONLY",
            "synthetic":"PASS_SYNTHETIC_ONLY"}[scope]
def _num(x): return isinstance(x,(int,float)) and not isinstance(x,bool) and math.isfinite(x)
def validate(r,scope="synthetic"):
 e=[]
 if scope not in SCOPES: return {"ok":False,"errors":[f"scope must be one of {SCOPES}"],"verdict":"INVALID"}
 if not isinstance(r,dict): return {"ok":False,"errors":["record dict required"],"verdict":"INVALID"}
 if r.get("baseline")!="direct_same_conditions": e.append("baseline must be direct_same_conditions")
 paths=r.get("paths")
 if not isinstance(paths,(list,tuple)) or len(paths)!=len(CRITICAL_PATHS) or set(paths)!=set(CRITICAL_PATHS):
  e.append("paths must equal critical paths exactly (no duplicates)")
 for k in ("surface_p95_ms","aegis_p95_ms","surface_mbps","aegis_mbps"):
  if not _num(r.get(k)) or r[k]<=0: e.append(f"{k} positive finite numeric required")
 if not _num(r.get("error_rate")) or not 0<=r["error_rate"]<=1: e.append("error_rate in [0,1] required")
 if not isinstance(r.get("samples"),int) or isinstance(r.get("samples"),bool): e.append("samples int required")
 if e: return {"ok":False,"errors":e,"verdict":"INVALID","scope":scope}
 if r["samples"]<MIN_SAMPLES: e.append("samples<30")
 if r["error_rate"]>MAX_ERROR_RATE: e.append("error_rate>1%")
 ratio=min(r["surface_p95_ms"]/r["aegis_p95_ms"], r["aegis_mbps"]/r["surface_mbps"])
 verdict=capped_verdict(not e and ratio>=THRESHOLD,scope)
 return {"ok":verdict=="PASS","errors":e,"ratio":round(ratio,4),"threshold":THRESHOLD,
         "verdict":verdict,"scope":scope,
         "claim":"none unless scope=wan_paired attested real paired WAN run"}
