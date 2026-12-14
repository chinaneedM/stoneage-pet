"""Synthetic identity checks for the callback probe. No native media."""
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from pet_tw10_native_frame_replay import STACK
from pet_tw10_outer_callback import AFTER, LOAD, start_frame, finish_prefix, check_slot


class CallbackTests(unittest.TestCase):
    def test_correct_operand_and_relocated_controller(self):
        for p in (0x290800, 0x292800):
            check_slot(p, (LOAD, STACK+32, 4), (AFTER, p+12, 4))

    def test_reject_alias_wrong_width_and_wrong_frame(self):
        p = 0x292800
        for first, link in (((LOAD, STACK+28, 4), (AFTER, p+12, 4)),
                            ((LOAD, STACK+32, 4), (AFTER, 0x290000+12, 4)),
                            ((LOAD, STACK+32, 1), (AFTER, p+12, 4))):
            with self.assertRaises(ValueError):
                check_slot(p, first, link)

    def test_denied_callback_and_invented_return(self):
        fake = Mock()
        fake.word.return_value = 1
        fake.reg_read.return_value = 0
        with self.assertRaises(ValueError):
            start_frame(fake, 0x290800)
        with self.assertRaises(ValueError):
            finish_prefix(fake, 0x290800)
        fake.run.assert_not_called()
