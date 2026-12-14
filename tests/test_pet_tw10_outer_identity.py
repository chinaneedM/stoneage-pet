"""Counterexamples for object identity when branch outcomes coincide."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from pet_tw10_outer_identity import validate_pairs
from pet_tw10_d_return_trace import COMMON


def sample():
    result = []
    for warm in (False, True):
        for amount in (0, 1, 16):
            for slot in range(20):
                ok = dict(stop=COMMON, argument=0x292800, linked_record=0x2a2800,
                          byte=1, word=0, writes=0, scan=0)
                bad = dict(stop=COMMON, argument=0x290000+slot*512, linked_record=0x2a0000+slot*512,
                           byte=0, word=amount, writes=0, scan=slot+1 if amount == 0 else 0)
                result.append(dict(slot=slot, amount=amount, warm=warm, controller=ok, negative=bad))
    return result


class IdentityTests(unittest.TestCase):
    def test_valid_pairs(self):
        validate_pairs(sample())

    def test_equal_outcome_cannot_hide_slot_substitution(self):
        rows = sample()
        row = rows[25]
        self.assertEqual(row["controller"]["scan"], row["negative"]["scan"])
        self.assertEqual(row["controller"]["stop"], row["negative"]["stop"])
        row["controller"] = deepcopy(row["negative"])
        with self.assertRaisesRegex(ValueError, "controller input"):
            validate_pairs(rows)

    def test_different_scan_same_exit(self):
        rows = sample()
        rows[19]["negative"]["scan"] = 0
        with self.assertRaisesRegex(ValueError, "wrong-pointer differential"):
            validate_pairs(rows)

    def test_repeated_slot(self):
        rows = sample()
        rows[-1] = rows[-2]
        with self.assertRaisesRegex(ValueError, "coverage"):
            validate_pairs(rows)
