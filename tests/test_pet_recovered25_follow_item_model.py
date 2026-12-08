import hashlib
import json
from pathlib import Path
import unittest

from tools.pet_recovered25_follow_item_model import (
    follow_item_decision, REPORT_BLOB, CALLBACK_SHA256, ITEM_ID, LEVEL_LIMIT,
)

ROOT=Path(__file__).resolve().parents[1]
FIXTURES={
    "at_limit_loyalty_zero":{},
    "over_limit":{"level":81},
    "in_battle":{"battle":True},
    "already_following":{"existing":"valid"},
    "stale_follower":{"existing":"stale"},
    "sixth_slot_only":{"target_slot":5},
    "missing_item":{"item_valid":False},
    "invalid_target":{"target_valid":False},
    "follow_boundary_failure":{"drop_result":False},
}

class FollowItemCandidate(unittest.TestCase):
    def test_exact_accepted_native_trace_differential(self):
        raw=(ROOT/"evidence/source-screen/recovered25-native-item-loader-factory.json").read_bytes()
        self.assertEqual(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),REPORT_BLOB)
        report=json.loads(raw)
        self.assertEqual(report["record_values"]["id"],ITEM_ID)
        self.assertEqual(report["source_line"],12432)
        self.assertEqual(report["source_line_sha256"],"2c988bb37ed7ff7eb8ce0d7a5ae5542519e80957db7db34bd04e2e41b3abe9e8")
        allocated=report["loaded_item_factory"]["cases"]["allocated"]
        self.assertEqual(allocated["instance_use_argument"],LEVEL_LIMIT)
        use=allocated["follow_item_use"]
        self.assertEqual(use["callback_window_sha256"],CALLBACK_SHA256)
        self.assertTrue(use["native_use_callback_executed"])
        self.assertFalse(use["actual_pet_follow_effect_executed"])
        self.assertEqual(set(use["cases"]),set(FIXTURES))
        for name,inputs in FIXTURES.items():
            with self.subTest(name=name):
                projected=follow_item_decision(**inputs)
                self.assertEqual({k:projected[k] for k in use["cases"][name]},use["cases"][name])
                self.assertFalse(projected["live_follow_effect_executed"])
                self.assertFalse(projected["source_observation"])

    def test_candidate_unobserved_combinations_remain_predictions(self):
        # Do not label these as newly executed original cases.
        for slot in range(5):
            for loyalty in (0,79,80,100):
                with self.subTest(slot=slot,loyalty=loyalty):
                    r=follow_item_decision(target_slot=slot,loyalty=loyalty)
                    self.assertEqual(r["scanned_slots"],list(range(slot+1)))
                    self.assertEqual(r["follow_requested_at_slots"],[slot])
                    self.assertFalse(r["source_observation"])
        stale_battle=follow_item_decision(existing="stale",battle=True,target_valid=False)
        self.assertEqual(stale_battle["existing_follow_reset_to"],[-1])
        self.assertEqual(stale_battle["reason"],"battle")
        self.assertEqual(stale_battle["follow_requested_at_slots"],[])
        self.assertEqual(follow_item_decision(existing="valid",battle=True)["reason"],"existing_follow")
        self.assertEqual(follow_item_decision(target_slot=None)["scanned_slots"],list(range(5)))

    def test_unsupported_inputs_fail_closed(self):
        for updates in ({"existing":"unknown"},{"level":-1},{"level":2**31},
                        {"loyalty":-1},{"target_slot":6},{"target_slot":True},{"battle":1}):
            with self.subTest(updates=updates),self.assertRaises(ValueError):
                follow_item_decision(**updates)

if __name__=="__main__":
    unittest.main()
