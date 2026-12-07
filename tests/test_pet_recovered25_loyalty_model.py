import hashlib
import json
from pathlib import Path
import unittest

from tools.pet_recovered25_loyalty_model import visible_loyalty

ROOT=Path(__file__).resolve().parents[1]


class TestRecovered25Loyalty(unittest.TestCase):
    def test_all_native_observations(self):
        raw=(ROOT/"evidence/source-screen/recovered25-native-loyalty-x87.json").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
            "ff38f908b5a72388db6a15d5215f49fee0e2eb98fb649e23fb58574ccb54cdbb")
        report=json.loads(raw)
        self.assertEqual(report["case_count"],100)
        self.assertEqual(len(report["cases"]),100)
        self.assertEqual(len({row["case"] for row in report["cases"]}),100)
        keys=("owner_level","effective_charm","pet_level","modai","variable_ai","owner_valid")
        for row in report["cases"]:
            with self.subTest(case=row["case"]):
                self.assertEqual(visible_loyalty(**dict(zip(keys,row["inputs"])),
                    owner_transmigration=0),row["native_ai"])

    def test_native_owner_transmigration_order(self):
        evidence = ROOT / "evidence/source-screen"
        raw = (evidence / "recovered25-native-loyalty-owner-order.json").read_bytes()
        receipt = json.loads(
            (evidence / "recovered25-native-loyalty-owner-order-receipt.json").read_bytes()
        )
        self.assertEqual(len(raw), receipt["raw_bytes"])
        self.assertEqual(hashlib.sha256(raw).hexdigest(), receipt["raw_sha256"])
        report = json.loads(raw)
        self.assertEqual(len(report["cases"]), 65)
        self.assertEqual(report["prior_cases_reproduced"], 28)
        self.assertTrue(report["candidate_supported"])
        self.assertEqual(report["mismatch_counts"], {
            "candidate": 0, "cap160_candidate": 30,
            "floor_candidate": 5, "preclamp_candidate": 6,
        })
        for row in report["cases"]:
            with self.subTest(case=row["case"], owner_count=row["owner_transmigration"]):
                self.assertEqual(visible_loyalty(
                    **row["inputs"], owner_transmigration=row["owner_transmigration"],
                ), row["native_ai"])

    def test_explicit_unsupported_boundaries(self):
        args=dict(owner_level=20,effective_charm=30,pet_level=40,modai=50,
                  variable_ai=-500,owner_valid=True,owner_transmigration=0)
        self.assertEqual(visible_loyalty(**args),27)
        for updates in ({"owner_transmigration":-1},{"owner_transmigration":2**31},
                        {"pet_level":0},
                        {"effective_charm":101},{"variable_ai":10001},
                        {"modai":2**31-1}):
            with self.subTest(updates=updates),self.assertRaises(ValueError):
                visible_loyalty(**(args|updates))
        self.assertEqual(visible_loyalty(**(args|{"owner_valid":False})),0)


if __name__=="__main__":
    unittest.main()
