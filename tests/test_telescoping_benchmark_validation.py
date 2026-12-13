import asyncio
import unittest
from anonlab.telescoping_benchmark import run_telescoping_benchmark

class TelescopingBenchmarkValidationTests(unittest.TestCase):
    def test_rejects_bool_and_float_counts(self):
        for kwargs in ({"payload_bytes": True}, {"payload_bytes": 1.5},
                       {"trials": True}, {"trials": 1.5}, {"seed": True}):
            with self.assertRaises(ValueError, msg=str(kwargs)):
                asyncio.run(run_telescoping_benchmark(**kwargs))
