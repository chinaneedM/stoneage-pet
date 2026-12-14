"""Adversarial synthetic controls. Can run without a disc, Unicorn or Capstone."""
from copy import deepcopy
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from pet_tw10_d_frame_audit import check_actors, check_matrix, replay
from pet_tw10_dispatch_layout import ACTORS, STRIDE
from pet_tw10_native_frame_replay import Native


class FrameGuards(unittest.TestCase):
    def setUp(self):
        self.rows = []
        self.baseline = {}
        for amount, before, after, count in ((0, 1, 1, 5), (1, 0, 0, 6), (16, -15, 0, 6)):
            for slot in range(20):
                row = dict(variant=f"d_0_0_{amount}", actor_index=slot, actor=ACTORS + slot * STRIDE,
                           graphic=100297, direction=slot % 8, action=1, value_before_clamp=before,
                           value_after_clamp=after, counter=count, first_frame=dict(bitmap=33 + slot))
                if amount != 1:
                    self.baseline[amount, slot] = deepcopy(row)
                self.rows.append(dict(row, amount=amount, warm=True, prior_index=1,
                                      prior_countdown=6, no_d_countdown=5))

    def test_synthetic_matrix(self):
        check_matrix(self.rows, self.baseline)

    def test_duplicate_with_same_total(self):
        self.rows[21] = self.rows[20]
        with self.assertRaisesRegex(ValueError, "case identity"):
            check_matrix(self.rows, self.baseline)

    def test_missing_slot(self):
        with self.assertRaisesRegex(ValueError, "missing cases"):
            check_matrix(self.rows[:-1], self.baseline)

    def test_zero_requires_increment(self):
        self.rows[20]["counter"] = 5
        with self.assertRaisesRegex(ValueError, "boundary outcome"):
            check_matrix(self.rows, self.baseline)

    def test_cross_actor_stale_control_and_bad_frame(self):
        for field, value in (("direction", 1), ("actor", ACTORS + STRIDE),
                             ("prior_countdown", 0), ("no_d_countdown", 0),
                             ("first_frame", {"bitmap": 34})):
            with self.subTest(field=field), self.assertRaises(ValueError):
                changed = deepcopy(self.rows)
                changed[20][field] = value
                check_matrix(changed, self.baseline)

    def test_adjacent_slot_control_object_and_id_writes(self):
        before = bytes(21 * STRIDE)
        after = bytearray(before)
        struct.pack_into("<i", after, 19 * STRIDE + 0x64, -15)
        check_actors(before, after, 19, -15)
        for slot, off in ((18, 0x80), (20, 0x80), (19, 12), (19, 0x124), (19, 0x134)):
            with self.subTest(slot=slot, off=off), self.assertRaisesRegex(ValueError, "actor changed"):
                corrupt = after.copy()
                corrupt[slot * STRIDE + off] ^= 1
                check_actors(before, corrupt, 19, -15, selected=True)

    def test_changed_baseline_rejected_before_runtime(self):
        with self.assertRaisesRegex(ValueError, "receipt changed"):
            replay({}, b"{}")

    def test_selector_cannot_observe_another_actor(self):
        m = Mock()
        m.reg_read.return_value = 1024
        m.word.side_effect = [567, ACTORS + STRIDE]
        with self.assertRaisesRegex(ValueError, "stack identity"):
            Native.selector_from_stack(m, ACTORS, 567)
        m.run.assert_not_called()

    def test_selector_restores_observer_after_failure(self):
        m = Mock(selector_actor=98)
        m.reg_read.return_value = 1024
        m.word.side_effect = [567, ACTORS]
        m.run.side_effect = ValueError("test interrupt")
        with self.assertRaisesRegex(ValueError, "test interrupt"):
            Native.selector_from_stack(m, ACTORS, 567)
        self.assertEqual(m.selector_actor, 98)

    def test_selector_wrong_stack_on_return(self):
        m = Mock()
        m.reg_read.return_value = 1024
        m.word.side_effect = [567, ACTORS]
        with self.assertRaisesRegex(ValueError, "return stack"):
            Native.selector_from_stack(m, ACTORS, 567)
