"""Offline tests for a candidate rule; no new original execution claim."""
import hashlib
import json
from pathlib import Path
import unittest

from tools.pet_recovered25_capture_cap_candidate import (
    project_capture_cap, project_capture_settlement,
)
from tools.pet_recovered25_loyalty_model import visible_loyalty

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

    def test_loaded_master_native_capture_settlement(self):
        evidence = ROOT / "evidence/source-screen"
        raw = (evidence / "recovered25-loaded-master-capture.json").read_bytes()
        receipt = json.loads((evidence / "recovered25-loaded-master-capture-receipt.json").read_bytes())
        self.assertEqual(hashlib.sha256(raw).hexdigest(),receipt["raw_sha256"])
        self.assertEqual(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),receipt["raw_git_blob"])
        report = json.loads(raw)
        self.assertEqual(len(report["cases"]),5)
        self.assertFalse(report["full_original_process_started"])
        self.assertFalse(report["historical_official_deployment_verified"])
        seen = []
        for row in report["cases"]:
            if not row["result"]:
                self.assertIsNone(row["owned"])
                self.assertEqual(row["variable_ai_updates"],[])
                continue
            pre = row["pre_cap"]
            result = project_capture_settlement(**{k:pre[k] for k in (
                "owner_level","effective_charm","pet_level","modai","owner_transmigration")})
            self.assertEqual(result.pre_cap_fixed_ai,pre["fixed_ai"])
            self.assertEqual(result.variable_ai,row["owned"]["birth_fields"]["variable_ai"])
            self.assertEqual(result.fixed_ai_at_return,row["owned"]["fixed_ai"])
            seen.append((result.pre_cap_fixed_ai,result.variable_ai,result.fixed_ai_at_return))
        self.assertEqual(seen,[(100,-4000,60),(73,-1300,60),(0,0,0)])

    def test_compose_with_accepted_native_zero_variable_ai_observations(self):
        evidence = ROOT / "evidence/source-screen"
        raw = (evidence / "recovered25-native-loyalty-x87.json").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
            "ff38f908b5a72388db6a15d5215f49fee0e2eb98fb649e23fb58574ccb54cdbb")
        prior = json.loads(raw)
        keys = ("owner_level","effective_charm","pet_level","modai")
        count = 0
        for row in prior["cases"]:
            values = row["inputs"]
            if values[4] != 0 or values[5] is not True:
                continue
            inputs = dict(zip(keys,values[:4]),owner_transmigration=0)
            with self.subTest(case=row["case"]):
                settlement = project_capture_settlement(**inputs)
                self.assertEqual(settlement.pre_cap_fixed_ai,row["native_ai"])
                cap = project_capture_cap(row["native_ai"])
                self.assertEqual(settlement.variable_ai,cap.variable_ai)
                self.assertEqual(settlement.fixed_ai_at_return,cap.fixed_ai)
                self.assertEqual(settlement.projected_later_refresh,
                    visible_loyalty(**inputs,owner_valid=True,variable_ai=cap.variable_ai))
                count += 1
        self.assertGreater(count,0)

    def test_later_refresh_is_not_lifetime_cap(self):
        args = dict(owner_level=100,effective_charm=100,pet_level=1,
                    modai=100,owner_transmigration=0)
        settlement = project_capture_settlement(**args)
        self.assertEqual((settlement.pre_cap_fixed_ai,settlement.variable_ai,
                          settlement.fixed_ai_at_return),(100,-4000,60))
        # Subsequent independent refresh after training is not recapped.
        self.assertEqual(visible_loyalty(**args,owner_valid=True,variable_ai=0),100)

    def test_reject_invalid_inputs(self):
        for value in (-1,101):
            with self.assertRaises(ValueError):
                project_capture_cap(value)
        for value in (True,False,60.0,"60",None):
            with self.assertRaises(TypeError):
                project_capture_cap(value)


if __name__ == "__main__":
    unittest.main()
