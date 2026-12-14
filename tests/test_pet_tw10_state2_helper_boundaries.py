"""Synthetic register/return boundary controls."""
import sys
from pathlib import Path
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from pet_tw10_battle_object_trace import walk
from pet_tw10_state2_helper_boundaries import summarize_helper

class HelperTests(unittest.TestCase):
    def analyze(self,raw):
        low=0x1000;high=low+len(raw)
        return summarize_helper(walk(raw,low,[low],low=low,high=high),low,low,high)

    def test_register_save_restore_not_proof(self):
        # push ebp; mov ebp,esp; push esi; xor esi,esi; pop esi; pop ebp; ret
        r=self.analyze(bytes.fromhex("5589e55631f65e5dc3"))
        self.assertEqual([x["mnemonic"] for x in r["register_writes"]["ebp"]],["mov","pop"])
        self.assertEqual([x["mnemonic"] for x in r["register_writes"]["esi"]],["xor","pop"])
        self.assertEqual(len(r["returns"]),1)
        self.assertFalse(r["register_preservation_proven"])

    def test_nested_call_and_indirect_jump_are_boundaries(self):
        r=self.analyze(bytes.fromhex("e801000000ffe0c3"))
        self.assertEqual(r["nested_calls"][0]["callee"],0x1006)
        self.assertEqual(r["unresolved_frontiers"][0]["kind"],"indirect_branch")
        self.assertEqual(r["returns"],[])
