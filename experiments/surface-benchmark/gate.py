"""Executable denominator for the 95%-of-surface benchmark. No claim without data."""
CRITICAL_PATHS=("dns","tls_handshake","first_byte","page_load","pir_query")
THRESHOLD=0.95; MAX_ERROR_RATE=0.01; MIN_SAMPLES=30
def validate(r):
 e=[]
 if r.get("baseline")!="direct_same_conditions": e.append("baseline must be direct_same_conditions")
 if set(r.get("paths",[]))!=set(CRITICAL_PATHS): e.append("paths must equal critical paths")
 for k in ("surface_p95_ms","aegis_p95_ms","surface_mbps","aegis_mbps","error_rate","samples"):
  if not isinstance(r.get(k),(int,float)): e.append(f"{k} numeric required")
 if e: return {"ok":False,"errors":e,"verdict":"INVALID"}
 if r["samples"]<MIN_SAMPLES: e.append("samples<30")
 if r["error_rate"]>MAX_ERROR_RATE: e.append("error_rate>1%")
 ratio=min(r["surface_p95_ms"]/r["aegis_p95_ms"], r["aegis_mbps"]/r["surface_mbps"]) if r["aegis_p95_ms"]>0 and r["surface_mbps"]>0 else 0
 return {"ok":not e and ratio>=THRESHOLD,"errors":e,"ratio":round(ratio,4),"threshold":THRESHOLD,"verdict":"PASS" if not e and ratio>=THRESHOLD else "FAIL"}
