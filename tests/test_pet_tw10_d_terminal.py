"""No original assets needed. Test independent terminal and link controls."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from pet_tw10_d_terminal import expected_effect, setup_arrays, link_offset, validate_terminal
from pet_tw10_dispatch_layout import LINKS, SLOTS, STRIDE


class TerminalControls(unittest.TestCase):
    def test_real_terminal_only(self):
        data = b"BD 13 0 0 10\0\0"
        validate_terminal(data, 12, 19, 16)
        for cursor, slot, amount in [(11, 19, 16), (13, 19, 16), (12, 18, 16), (12, 19, 1)]:
            with self.subTest(cursor=cursor, slot=slot, amount=amount), self.assertRaises(ValueError):
                validate_terminal(data, cursor, slot, amount)

    def test_permuted_pointers_never_same_slot(self):
        pointers = [link_offset(i) for i in range(SLOTS)]
        self.assertEqual(sorted(pointers), list(range(0, SLOTS * STRIDE, STRIDE)))
        for i, offset in enumerate(pointers):
            self.assertNotEqual(offset, i * STRIDE)

    def test_no_update_when_outside_or_empty(self):
        for mode, first in ((-1, 0), (147, 3), (151, 19), (149, 20)):
            a, link = setup_arrays(first)
            self.assertIsNone(expected_effect(mode, first, a, link))
            self.assertEqual((a, link), setup_arrays(first))

    def test_graphic_stays_intact_with_both_delta_signs(self):
        for first in (0, 19):
            for mode in (148, 149, 150):
                a, link = setup_arrays(first)
                p = struct.unpack_from("<I", a, first * STRIDE + 12)[0]
                self.assertEqual(expected_effect(mode, first, a, link), p)
                delta = (7 if first == 0 else -9)
                self.assertEqual(struct.unpack_from("<I", a, first * STRIDE + 0x124)[0], 100297)
                self.assertEqual(struct.unpack_from("<I", a, first * STRIDE + 28)[0], 120 + first + delta)
                self.assertEqual(struct.unpack_from("<I", link, p-LINKS+0x124)[0], 1000 + first + delta)
