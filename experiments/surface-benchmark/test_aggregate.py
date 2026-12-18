import math, unittest
from aggregate import evaluate
from gate import CRITICAL_PATHS, validate
def recs(aegis_ms=104, aegis_mbps=96, err_every=0, n=40):
    out=[]
    for p in CRITICAL_PATHS:
        for i in range(n):
            out.append(dict(path=p,surface_ms=100,aegis_ms=aegis_ms,surface_mbps=100,
                            aegis_mbps=aegis_mbps,error=bool(err_every and i%err_every==0)))
    return out
class T(unittest.TestCase):
    def test_synthetic_pass(self): self.assertEqual(evaluate(recs())["verdict"],"PASS")
    def test_slow_fails(self): self.assertEqual(evaluate(recs(aegis_ms=200))["verdict"],"FAIL")
    def test_error_fails(self): self.assertEqual(evaluate(recs(err_every=2))["verdict"],"FAIL")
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
if __name__=="__main__": unittest.main()
