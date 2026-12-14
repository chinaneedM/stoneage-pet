"""Synthetic backward-slice controls, not original-client evidence."""
import sys
from pathlib import Path
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from pet_tw10_battle_object_trace import walk
from pet_tw10_state2_action_source import reaching, definitions

class SliceTests(unittest.TestCase):
    def analyze(self,hexcode,target,reg="ebp"):
        raw=bytes.fromhex(hexcode)
        nodes=walk(raw,0x1000,[0x1000],low=0x1000,high=0x1000+len(raw))
        allowed,pred=reaching(nodes,0x1000,0x1000+target)
        return definitions(nodes,pred,allowed,entry=0x1000,target=0x1000+target,register=reg)

    def test_distinct_definitions_at_merge(self):
        # test eax,eax; jz branch; mov ebp,1; jmp join; mov ebp,2; push ebp; ret
        r=self.analyze("85c07407bd01000000eb05bd0200000055c3",16)
        self.assertEqual([x["va"] for x in r],[0x1004,0x100b])
        self.assertTrue(all(x["kind"]=="register_definition" for x in r))

    def test_partial_register_and_call_boundary(self):
        self.assertEqual(self.analyze("66bd010055c3",4)[0]["kind"],"register_definition")
        r=self.analyze("bd01000000e80100000055c3",10)
        self.assertEqual([(x["kind"],x["va"]) for x in r],[("call_boundary",0x1005)])

    def test_entry_incoming(self):
        r=self.analyze("9055c3",1)
        self.assertEqual(r,[{"kind":"incoming_at_entry","register":"ebp","va":0x1000}])
