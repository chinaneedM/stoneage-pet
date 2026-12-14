"""Public inputs for the live observer harness, without the shared runtime."""
from copy import deepcopy
import json
from types import SimpleNamespace
import unittest

from tools.pet_verify_settlement_delivery import Probe, RELOAD_KEYS
from tools.pet_settlement_observer import SettlementNotice
from tools.pet_settlement_review import FIELD, source_members
from tools.stoneage_pet_presentation_events import presentation_transition


class DeliveryProbeTests(unittest.TestCase):
    def test_removed_row_cannot_change_snapshot(self):
        doc, _ = map(json.loads, source_members())
        before = {"default_slot": None, "slots": {0: doc[FIELD]["baseline"]["slots"]["0"]}}
        original = deepcopy(before)
        player = SimpleNamespace(pets={}, default_pet_slot=None)
        change = presentation_transition(before, player, phase="fixture_remove")["changes"][0]
        change["before"]["exp"] = 101
        self.assertEqual(before, original)

    def test_branch_capture_same_report_and_reload_guards(self):
        doc, stream = map(json.loads, source_members())
        slots = doc[FIELD]["baseline"]["slots"]
        slots[0] = slots.pop("0")
        modes = doc[FIELD]["modes"]
        p = Probe()
        p.current = lambda: (42,)
        for branch, changes in (("independent", [modes["independent"]["transition"]]),
                                ("mounted_only", [modes["mounted_only"]["transition"]]),
                                ("progression", stream[2:4])):
            for number, change in enumerate(changes, 1):
                p.calls.append(("settle",))
                p.receive(SettlementNotice.capture(p.run, branch, number, change))
            p.calls.append(("reload", "grown" if branch == "progression" else "participation-"+branch))
            p.close(branch)
        with self.assertRaisesRegex(ValueError, "missing close"):
            p.summary(doc, stream)
        # Synthetic transition bodies exercise branch separation. Live source checks
        # independently derive all four actual post-rebirth transitions.
        for branch, section in (("rebirth", doc), ("completion", doc["completion_reward_progression"])):
            sample = section["post_rebirth_growth"]
            for number, t in enumerate(deepcopy(stream[2:4]), 1):
                t["growth"] = dict(ai_before=sample["variable_ai_before"],
                                   ai_after=sample["variable_ai_after"] if number == 2 else sample["variable_ai_before"],
                                   rank=sample["new_rank"], allocation=sample["new_alloc_point"],
                                   increments=sample["growth_increment"] if number == 2 else [0]*4)
                p.calls.append(("settle",))
                p.receive(SettlementNotice.capture(p.run, branch, number, t))
            p.calls.append(("reload", RELOAD_KEYS[branch]))
            p.close(branch)
        summary = p.summary(doc, stream)
        result = summary["post_rebirth"]
        self.assertEqual(len(result), 4)
        self.assertNotEqual(result[1]["transition"]["growth"], result[3]["transition"]["growth"])
        wrong = deepcopy(doc)
        wrong["post_rebirth_growth"]["new_alloc_point"] = doc["completion_reward_progression"]["post_rebirth_growth"]["new_alloc_point"]
        with self.assertRaisesRegex(ValueError, "allocation"):
            p.summary(wrong, stream)
        p.calls.append(("settle",))
        with self.assertRaisesRegex(ValueError, "unobserved"):
            p.summary(doc, stream)
        self.assertEqual(summary["checks"]["accepted"], 8)
        self.assertEqual(summary["checks"]["closed"], 16)
        self.assertEqual(summary["checks"]["adjacent_unchanged"], 8)
        self.assertEqual(summary["checks"]["reload_unchanged"], 5)
        self.assertEqual((json.loads(json.dumps(doc)), stream), tuple(map(json.loads, source_members())))
        self.assertEqual(list(slots), [0])

    def test_wrong_boundary_and_mutated_state_are_detected(self):
        _, stream = map(json.loads, source_members())
        p = Probe()
        n = SettlementNotice.capture(p.run, "progression", 1, stream[2])
        p.calls.append(("write",))
        with self.assertRaisesRegex(ValueError, "adjacent"):
            p.receive(n)
        p.calls.append(("settle",))
        p.current = iter(["before", "changed"]).__next__
        with self.assertRaisesRegex(ValueError, "callback changed"):
            p.receive(n)
        p.calls.append(("reload", "participation-independent"))
        with self.assertRaisesRegex(ValueError, "matching reload"):
            p.close("progression")


if __name__ == "__main__":
    unittest.main()
