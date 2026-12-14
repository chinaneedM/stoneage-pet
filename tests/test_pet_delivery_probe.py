"""Public inputs for the live observer harness, without the shared runtime."""
from copy import deepcopy
import json
from types import SimpleNamespace
import unittest

from tools.pet_verify_settlement_delivery import Probe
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
        summary = p.summary(doc, stream)
        self.assertEqual(summary["checks"]["accepted"], 4)
        self.assertEqual(summary["checks"]["closed"], 8)
        self.assertEqual(summary["checks"]["adjacent_unchanged"], 4)
        self.assertEqual(summary["checks"]["reload_unchanged"], 3)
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
