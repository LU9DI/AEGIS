import unittest
from gate import validate,CRITICAL_PATHS
BASE=dict(baseline="direct_same_conditions",paths=list(CRITICAL_PATHS),surface_p95_ms=100,aegis_p95_ms=104,surface_mbps=100,aegis_mbps=96,error_rate=0.001,samples=50)
class T(unittest.TestCase):
 def test_pass_capped_synthetic(self): self.assertEqual(validate(BASE)["verdict"],"PASS_SYNTHETIC_ONLY")
 def test_pass_wan_scope(self): self.assertEqual(validate(BASE,scope="wan_paired")["verdict"],"PASS")
 def test_no_denominator_invalid(self): self.assertEqual(validate({})["verdict"],"INVALID")
 def test_slow_fails(self): self.assertEqual(validate({**BASE,"aegis_p95_ms":200})["verdict"],"FAIL")
 def test_error_kill(self): self.assertFalse(validate({**BASE,"error_rate":0.5})["ok"])
if __name__=="__main__": unittest.main()
