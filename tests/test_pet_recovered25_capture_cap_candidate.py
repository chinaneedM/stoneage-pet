"""Offline tests for a candidate rule; no new original execution claim."""
import hashlib
import json
from pathlib import Path
import unittest

from tools.pet_recovered25_capture_cap_candidate import project_capture_cap

ROOT = Path(__file__).resolve().parents[1]


class CaptureCapCandidateTests(unittest.TestCase):
    def test_every_bounded_pre_cap_integer(self):
        for ai in range(101):
            with self.subTest(ai=ai):
                result = project_capture_cap(ai)
                if ai <= 60:
                    self.assertEqual((result.variable_ai, result.fixed_ai), (0, ai))
                else:
                    self.assertEqual(result.fixed_ai, 60)
                    self.assertEqual(result.variable_ai // 100 + ai, 60)
                self.assertGreaterEqual(result.variable_ai, -4000)
                self.assertLessEqual(result.variable_ai, 0)

    def test_boundary_and_real_record_hypothesis(self):
        for ai, delta, display in ((0,0,0),(59,0,59),(60,0,60),(61,-100,60),
                                   (73,-1300,60),(99,-3900,60),(100,-4000,60)):
            with self.subTest(ai=ai):
                result = project_capture_cap(ai)
                self.assertEqual((result.variable_ai,result.fixed_ai),(delta,display))
        # 73 is a predicted input for the observed -1300, not a native
        # pre-cap value measured by this offline test.

    def test_accepted_controlled_native_outputs(self):
        raw = (ROOT / "evidence/source-screen/recovered25-wild-to-owned-capture.json").read_bytes()
        git_blob = hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
        self.assertEqual(git_blob,"5dbd3b9d10ca78baf37e53ea9a36d3d99d42f6c4")
        cases = json.loads(raw)["cases"]
        successes = [case for case in cases if case["result"]]
        self.assertEqual(len(successes),3)
        for case in successes:
            result = project_capture_cap(100)
            self.assertEqual(case["owned"]["fixed_ai"],result.fixed_ai)
            self.assertEqual(case["owned"]["birth_fields"]["variable_ai"],result.variable_ai)
            self.assertEqual(case["variable_ai_updates"][0]["before"],0)
        for case in cases:
            if not case["result"]:
                self.assertEqual(case["variable_ai_updates"],[])
                self.assertIsNone(case["owned"])

    def test_reject_invalid_inputs(self):
        for value in (-1,101):
            with self.assertRaises(ValueError):
                project_capture_cap(value)
        for value in (True,False,60.0,"60",None):
            with self.assertRaises(TypeError):
                project_capture_cap(value)


if __name__ == "__main__":
    unittest.main()
