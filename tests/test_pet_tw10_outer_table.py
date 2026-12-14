"""Table controls on zeroed synthetic inputs. No original media."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from pet_tw10_outer_table import BASE, JUMP, TABLE, checked_slots


class OuterTableTests(unittest.TestCase):
    def setUp(self):
        self.exe = bytearray(TABLE-BASE+20)

    def test_shared_destinations_are_valid(self):
        struct.pack_into("<5I", self.exe, TABLE-BASE, *([JUMP+7]*5))
        self.assertEqual(checked_slots(self.exe), (JUMP+7,)*5)

    def test_invalid_first_or_last_slot(self):
        for i, bad in ((0, 0), (4, TABLE), (3, JUMP)):
            with self.subTest(i=i), self.assertRaises(ValueError):
                targets = [JUMP+7]*5
                targets[i] = bad
                struct.pack_into("<5I", self.exe, TABLE-BASE, *targets)
                checked_slots(self.exe)
