"""Replay only public derived data. The presentation cannot call settlement."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tools import pet_settlement_review as review
from tools.pet_settlement_report import render


class SettlementReviewTests(unittest.TestCase):
    def setUp(self):
        self.raw = review.source_members()
        self.report, self.stream = (json.loads(b) for b in self.raw)
        self.p = self.report[review.FIELD]
        self.first = self.p["modes"]["independent"]
        self.ride = self.p["modes"]["mounted_only"]

    def test_recovered_members_and_three_mutations(self):
        self.assertEqual(list(map(len, self.raw)), [8261, 4007])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("source-lifecycle-r5", "independent-participation-r1",
                         "source-presentation-events-r1"):
                f = root / f"recovered25-{name}.json"
                f.write_bytes((review.SOURCE / f.name).read_bytes())
            self.assertEqual(review.source_members(root), self.raw)
            for f in root.iterdir():
                old = f.read_bytes()
                with self.subTest(f=f.name), self.assertRaises(ValueError):
                    f.write_bytes(old.replace(b'"exp": 0', b'"exp": 9', 1))
                    review.source_members(root)
                f.write_bytes(old)

    def test_distinct_trials_and_sequential_threshold(self):
        rows = review.audit(self.report, self.stream)
        self.assertEqual(len({r.key for r in rows}), 4)
        self.assertEqual(self.ride["transition"], self.stream[2])
        self.assertEqual(self.stream[2]["battle_events"], self.stream[3]["battle_events"])
        self.assertEqual([r.before for r in rows], [(1, 0, 2)] * 3 + [(1, 1, 2)])
        self.assertEqual([r.after for r in rows], [(2, 1, 6), (1, 1, 2), (1, 1, 2), (2, 0, 6)])
        self.assertEqual([(r.attacker, r.battle_slot, r.sequence, r.damage, r.hp_lost, r.pet_exp)
                          for r in rows], [("pet:0", 1, 2, 1, 1, 3)] + [("player", 0, 0, 148, 1, 1)] * 3)

    def test_in_memory_and_json_slot_keys_are_equivalent_but_not_ambiguous(self):
        expected = review.audit(self.report, self.stream)
        baseline = self.p["baseline"]
        row = baseline["slots"]["0"]
        baseline["slots"] = {0: row}
        self.assertEqual(review.audit(self.report, self.stream), expected)
        for keys in ((0, "0"), (False,), (0.0,), ("00",), (1,), ()):
            baseline["slots"] = dict.fromkeys(keys, row)
            with self.subTest(keys=keys), self.assertRaisesRegex(ValueError, "baseline slot"):
                review.audit(self.report, self.stream)

    def test_mutations_rejected_even_after_parsing(self):
        hit = self.first["transition"]["battle_events"][-1]
        series = self.stream[3]["changes"][0]
        for obj, field, value in (
                (self.p, "official_identity_verified", True),
                (self.p, "natural_participation_verified", True),
                (self.first, "owner_slot", 1),
                (self.first, "saved_pet_equal", False),
                (self.ride, "pet_exp_award", 3),
                (self.ride, "attacker", "pet:0"),
                (self.ride["transition"], "native_action_code", 0),
                (self.first["reload_event"], "battle_events", [hit]),
                (self.stream[4], "changes", [series]),
                (self.first["transition"], "battle_events", self.first["transition"]["battle_events"]+[hit]),
                (self.first["transition"]["battle_events"][0], "damage", 1),
                (hit, "sequence", 0), (hit, "battle_slot", 0),
                (hit, "participant_id", "player"), (hit, "target_hp_after", -1),
                (hit, "resolved_target_slot", 1),
                (self.ride["transition"]["battle_events"][0], "damage", 1),
                (series["before"], "exp", 0), (series["after"], "exp", 1),
                (series["after"], "variant_id", 120),
                (self.report["battle_results"][1], "levels_gained", 0)):
            with self.subTest(field=field):
                previous = obj[field]
                try:
                    obj[field] = value
                    with self.assertRaises(ValueError):
                        review.audit(self.report, self.stream)
                finally:
                    obj[field] = previous
        with self.assertRaises(ValueError):
            review.audit(self.report, self.stream[:3] + self.stream[2:])

    def test_archived_observer_recovery_and_html(self):
        receipt = review.load_delivery()
        members = review.delivery_members(receipt, self.raw)
        self.assertEqual(len(members), 4)
        self.assertEqual(sorted(map(len, members.values())), [1498, 1498, 4007, 8261])
        restored = [json.loads(members[k]) for k in receipt["instances"]]
        self.assertNotEqual(restored[0]["run_id"], restored[1]["run_id"])
        self.assertEqual(restored[0]["settlements"], restored[1]["settlements"])
        for sample in restored:
            self.assertEqual(sum(len(r["event_sequences"]) for r in sample["settlements"]), 9)
        rows = review.load_observations()
        html = render(rows, delivery=receipt)
        self.assertEqual(html, render(rows[::-1], delivery=receipt))
        for sample in restored:
            self.assertIn(sample["run_id"], html)
        self.assertNotIn("复验通过", render(rows))
        self.assertNotIn("<script", html.lower())
        actual = subprocess.check_output([sys.executable, "-OO", review.__file__,
                                          "--html", "--delivery"], timeout=10)
        self.assertEqual(actual, html.encode())

    def test_observer_receipt_cannot_be_relabelled(self):
        receipt = review.load_delivery()
        source, other = receipt["instances"].values()
        other["run_id"] = source["run_id"]
        with self.assertRaisesRegex(ValueError, "collision"):
            review.delivery_members(receipt, self.raw)
        for field in ("native_action_mapping_verified", "original_game_executed", "exact_call_values_equal"):
            receipt = review.load_delivery()
            receipt["common"][field] = not receipt["common"][field]
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "member mismatch"):
                review.delivery_members(receipt, self.raw)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / review.DELIVERY_RECEIPT).write_bytes(b"{}")
            with self.assertRaisesRegex(ValueError, "unreviewed"):
                review.load_delivery(root)

    def test_repeat_view_is_pure_and_cli_matches(self):
        original = deepcopy((self.report, self.stream))
        rows = review.audit(self.report, self.stream)
        html = render(rows)
        for _ in range(5):
            self.assertEqual(render(review.audit(self.report, self.stream)), html)
        self.assertEqual((self.report, self.stream), original)
        self.assertEqual(html.count("<article "), 4)
        self.assertNotIn("<script", html.lower())
        for row in rows:
            self.assertEqual(html.count(f"{row.key}/battle_events/{row.sequence}"), 1)
        with self.assertRaises(ValueError):
            render(rows[:3] + rows[2:3])
        actual = subprocess.check_output([sys.executable, "-OO", review.__file__, "--html"], timeout=10)
        self.assertEqual(actual, html.encode())


if __name__ == "__main__":
    unittest.main()
