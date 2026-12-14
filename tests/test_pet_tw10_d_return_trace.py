"""Synthetic controls for return ancestry and admitted data, without native inputs."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from pet_tw10_d_return_trace import START, COMMON, validate_path, admitted, state_ranges
from pet_tw10_dispatch_layout import ACTORS, LINKS, STRIDE, TABLE
from pet_tw10_native_frame_replay import STACK


class ReturnTraceTests(unittest.TestCase):
    def setUp(self):
        self.next = START + 3
        self.call = START + 11
        self.nodes = {START: (None, (self.next,), None, None),
                      self.next: (None, (self.call, COMMON), None, None),
                      self.call: (None, (self.call + 5,), "direct_call_not_followed", 1234)}

    def test_direct_exits_and_call_boundary(self):
        for dest in (COMMON, self.call):
            validate_path(self.nodes, [START, self.next], dest)

    def test_missing_start_and_early_exit(self):
        for steps, dest in (([], START), ([self.next], COMMON), ([START], self.next)):
            with self.subTest(steps=steps), self.assertRaises(ValueError):
                validate_path(self.nodes, steps, dest)

    def test_no_invented_return_or_skip(self):
        for steps, dest in (([START], COMMON), ([START, self.next, self.call], self.call + 5)):
            with self.subTest(steps=steps), self.assertRaises(ValueError):
                validate_path(self.nodes, steps, dest)

    def test_reject_mapped_but_unestablished_inputs(self):
        ranges = state_ranges(0x1000, 0x2000)
        for address, size in ((ACTORS, STRIDE), (LINKS + 20*STRIDE, STRIDE), (TABLE+76, 4)):
            self.assertTrue(admitted(address, size, ranges))
        for address, size in ((ACTORS-1, 2), (LINKS + 21*STRIDE, 1), (0x465190, 4),
                              (STACK + 32, 4), (0x1000, 0), (0x1000, 5), (0x2000, -1), (TABLE+77, 4)):
            self.assertFalse(admitted(address, size, ranges))
