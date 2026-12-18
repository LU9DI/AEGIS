import math, unittest
from aggregate import evaluate, make_manifest
from gate import CRITICAL_PATHS, validate
def recs(aegis_ms=104, aegis_mbps=96, err_every=0, n=40):
    out=[]
    for p in CRITICAL_PATHS:
        for i in range(n):
            out.append(dict(path=p,pair_id=f"{p}-{i}",baseline="direct_same_conditions",surface_ms=100,aegis_ms=aegis_ms,surface_mbps=100,
                            aegis_mbps=aegis_mbps,error=bool(err_every and i%err_every==0)))
    return out
class T(unittest.TestCase):
    def test_synthetic_pass_capped(self): self.assertEqual(evaluate(recs())["verdict"],"PASS_SYNTHETIC_ONLY")
    def test_slow_fails(self): self.assertEqual(evaluate(recs(aegis_ms=200))["verdict"],"FAIL")
    def test_error_fails(self): self.assertEqual(evaluate(recs(err_every=2,n=80))["verdict"],"FAIL")
    def test_missing_path_invalid(self):
        self.assertEqual(evaluate([r for r in recs() if r["path"]!="dns"])["verdict"],"INVALID")
    def test_small_n_invalid(self): self.assertEqual(evaluate(recs(n=10))["verdict"],"INVALID")
    def test_nan_bool_negative_invalid(self):
        for bad in (math.nan, math.inf, True, -5, "100"):
            r=recs(); r[0]={**r[0],"aegis_ms":bad}
            self.assertEqual(evaluate(r)["verdict"],"INVALID",bad)
    def test_gate_hardened(self):
        base=dict(baseline="direct_same_conditions",paths=list(CRITICAL_PATHS),surface_p95_ms=100,
                  aegis_p95_ms=104,surface_mbps=100,aegis_mbps=96,error_rate=0.001,samples=50)
        for bad in ({"aegis_p95_ms":math.nan},{"samples":True},{"error_rate":-1},
                    {"paths":list(CRITICAL_PATHS)+["dns"]},{"surface_mbps":0}):
            self.assertEqual(validate({**base,**bad})["verdict"],"INVALID",bad)

    def test_rounding_cannot_pass(self):  # 0.94996 rounds to 0.95 but must FAIL
        self.assertEqual(evaluate(recs(aegis_ms=100/0.94996,aegis_mbps=100))["verdict"],"FAIL")
    def test_error_samples_do_not_inflate(self):  # fast errors excluded; good pairs slow
        r=recs(aegis_ms=200,n=40)
        for i,x in enumerate(r):
            if i%40<1: x.update(error=True,aegis_ms=1,aegis_mbps=10000)
        self.assertEqual(evaluate(r)["verdict"],"FAIL")
    def test_duplicate_pair_invalid(self):
        r=recs(); r[1]={**r[1],"pair_id":r[0]["pair_id"]}
        self.assertEqual(evaluate(r)["verdict"],"INVALID")
    def test_unpaired_baseline_invalid(self):
        for bad in ({"baseline":"other"},{"pair_id":""},{"pair_id":None}):
            r=recs(); r[0]={**r[0],**bad}
            self.assertEqual(evaluate(r)["verdict"],"INVALID",bad)
    def test_slow_tail_fails_p5(self):  # 10% very slow pairs: p5 catches tail
        r=recs(n=40)
        for i,x in enumerate(r):
            if i%40<4: x["aegis_ms"]=1000
        self.assertEqual(evaluate(r)["verdict"],"FAIL")
    def test_scope_cap_and_manifest(self):
        r=recs()
        for scope,want in (("synthetic","PASS_SYNTHETIC_ONLY"),("loopback","PASS_LOOPBACK_ONLY"),("wan_paired","PASS")):
            m=make_manifest(scope,r,"test","2026-12-18T00:00:00Z")
            self.assertEqual(evaluate(r,m)["verdict"],want,scope)
        m=make_manifest("wan_paired",r,"test","2026-12-18T00:00:00Z")
        tampered=[dict(x) for x in r]; tampered[0]["aegis_ms"]=1  # faster after hashing
        self.assertEqual(evaluate(tampered,m)["verdict"],"INVALID")
        for bad in ({**m,"scope":"wan"},{**m,"tool":""},{**m,"records_sha256":"0"*64},"x"):
            self.assertEqual(evaluate(r,bad)["verdict"],"INVALID",bad)
        slow=recs(aegis_ms=200)  # FAIL in every scope, manifest cannot rescue
        m2=make_manifest("wan_paired",slow,"test","2026-12-18T00:00:00Z")
        self.assertEqual(evaluate(slow,m2)["verdict"],"FAIL")
    def test_gate_scope_cap(self):
        base=dict(baseline="direct_same_conditions",paths=list(CRITICAL_PATHS),surface_p95_ms=100,
                  aegis_p95_ms=104,surface_mbps=100,aegis_mbps=96,error_rate=0.001,samples=50)
        self.assertEqual(validate(base)["verdict"],"PASS_SYNTHETIC_ONLY")
        self.assertFalse(validate(base)["ok"])
        self.assertEqual(validate(base,scope="loopback")["verdict"],"PASS_LOOPBACK_ONLY")
        self.assertEqual(validate(base,scope="wan_paired")["verdict"],"PASS")
        self.assertEqual(validate(base,scope="wan")["verdict"],"INVALID")
if __name__=="__main__": unittest.main()
