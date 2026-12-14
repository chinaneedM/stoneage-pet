"""Negative controls for the archived selector and separate trial evidence."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from pet_participation_sources import DATA, PUBLIC_PINS, SELECTOR, FOLLOW, SCREEN, check_selector, load_pinned


class SelectionEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = load_pinned(DATA, PUBLIC_PINS)

    def test_completed_calls_are_distinct_from_boundary_cases(self):
        counts = check_selector(*(self.data[p] for p in (SELECTOR, SCREEN, FOLLOW)))
        self.assertEqual(counts, dict(owned=15, clear=3, missing=5, invalid=3, battle=6,
                                      completed=29, rewritten_same_value=6, changed=12))

    def test_mutations_rejected_before_aggregation(self):
        for label, path, value in (
                ("interrupted", [SELECTOR, "cases", "invalid:5", "returned"], True),
                ("same value", [SELECTOR, "cases", "owned:4:4", "writes"], []),
                ("occupied", [SELECTOR, "cases", "missing:0", "owner_roster"], [2] * 5),
                ("stale", [SELECTOR, "cases", "battle:3", "owner_field23_after"], 3),
                ("carrier", [SCREEN, "executable_sha256"], "0" * 64),
                ("wrong receiver", [SELECTOR, "receiver", "sha256"], "a" * 64),
                ("identity", [FOLLOW, "source_field_name_verified"], True),
                ("follow failure", [FOLLOW, "cases", "empty_failure:slot2:field2", "owner_field23_after"], -1),
                ("invented live protocol", [SELECTOR, "live_protocol_delivery"], True)):
            data = deepcopy(self.data)
            row = data
            for k in path[:-1]:
                row = row[k]
            row[path[-1]] = value
            with self.subTest(label=label), self.assertRaises(ValueError):
                check_selector(*(data[p] for p in (SELECTOR, SCREEN, FOLLOW)))


if __name__ == "__main__":
    unittest.main()
