"""Synthetic checks on stack hypotheses and independent index-1 expectations."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from pet_tw10_outer_dispatch_audit import cases, reference, stack_prefix


def reg(name):
    return dict(kind="register", name=name)


def row(op, *args):
    return dict(va=0, mnemonic=op, operands=list(args))


class OuterTests(unittest.TestCase):
    def setUp(self):
        self.prefix = [row("sub", reg("esp"), dict(kind="immediate", value=12))]
        self.prefix += [row("push", reg(k)) for k in ("ebx", "ebp", "esi", "edi")]

    def test_offset_depends_on_the_load_position(self):
        load = row("mov", reg("ebp"), dict(kind="memory", base="esp", displacement=24))
        x = stack_prefix(self.prefix[:3] + [load] + self.prefix[3:])
        self.assertEqual((x["loads"][0]["entry_offset"], x["outer_slot_at_entry"]), (4, 4))
        self.assertEqual(stack_prefix(self.prefix+[load])["loads"][0]["entry_offset"], -4)

    def test_missing_or_wrong_saves_and_unknown_stack(self):
        for bad in (self.prefix[1:], self.prefix[:-1], self.prefix[:1] + self.prefix[1:][::-1],
                    self.prefix + [row("mov", reg("esp"), reg("ecx"))],
                    self.prefix + [row("call")]):
            self.assertIsNone(stack_prefix(bad))

    def test_scan_signed_value_and_byte_boundaries(self):
        for state, acceptable in ((0, False), (1, True), (249, True), (250, False), (255, False)):
            for value in (-1, 0, 1):
                visited, clear = reference(7, 1, value, state, 255, 255)
                self.assertEqual(clear, not (acceptable and value > 0))
                self.assertEqual(visited, list(range(20 if clear else 8)))

    def test_compare_full_word_and_unsigned_byte_first(self):
        self.assertEqual(reference(0, 1, 1, 1, 255, 0xffffffff), ([], False))
        self.assertEqual(reference(0, 1, 1, 1, 1, 257), ([], False))
        self.assertEqual(reference(0, 1, 1, 1, 1, 1), ([0], False))

    def test_unique_matrix(self):
        rows = list(cases())
        self.assertEqual(len(set(rows)), 206)
        # Seven rejected actor conditions per slot plus two empty equal counters.
        self.assertEqual(sum(reference(*r)[1] for r in rows), 20*7 + 2)
        self.assertEqual(sum(not reference(*r)[0] for r in rows), 4)
