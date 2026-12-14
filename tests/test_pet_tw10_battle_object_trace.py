"""Small artificial x86 controls; not original-client evidence."""
import sys
from pathlib import Path
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from pet_tw10_battle_object_trace import walk, candidate_writes, roots_reaching, summarize, SELECTOR


class TraceTests(unittest.TestCase):
    def test_branch_skips_data_and_tracks_write(self):
        # jmp +2; unreachable ud2; mov [esi+0x12c],2; ret
        code=bytes.fromhex("eb020f0bc7862c01000002000000c3")
        nodes=walk(code,0x1000,[0x1000],low=0x1000,high=0x1000+len(code))
        self.assertEqual(set(nodes),{0x1000,0x1004,0x100e})
        row,=candidate_writes(nodes[0x1004][0])
        self.assertEqual((row["field"],row["base"],row["width"]),("action_candidate","esi",4))
        self.assertEqual(row["other_operands"],[{"kind":"immediate","value":2}])
        self.assertEqual(roots_reaching(nodes,{"state:2":0x1000})[0x1004],["state:2"])

    def test_read_and_indirect_stop(self):
        # mov eax,[esi+0x134]; jmp eax; unreachable write
        code=bytes.fromhex("8b8634010000ffe0c7863401000007000000c3")
        nodes=walk(code,0x1000,[0x1000],low=0x1000,high=0x1000+len(code))
        self.assertEqual(set(nodes),{0x1000,0x1006})
        self.assertEqual(candidate_writes(nodes[0x1000][0]),[])
        self.assertEqual(nodes[0x1006][2],"indirect_branch")

    def test_call_target_not_followed(self):
        # call +1; ret; mov [esi+0x124],1; ret
        code=bytes.fromhex("e801000000c3c7862401000001000000c3")
        nodes=walk(code,0x1000,[0x1000],low=0x1000,high=0x1000+len(code))
        self.assertEqual(set(nodes),{0x1000,0x1005})
        self.assertEqual(nodes[0x1000][3],0x1006)

    def test_overlap_and_budget_fail_closed(self):
        code=bytes.fromhex("b801000000c3")
        with self.assertRaises(ValueError):
            walk(code,0x1000,[0x1000,0x1001],low=0x1000,high=0x1006)
        with self.assertRaises(ValueError):
            walk(code,0x1000,[0x1000],low=0x1000,high=0x1006,budget=1)

    def test_summary_with_out_of_scope_and_selector_frontiers(self):
        # call exact selector then jmp beyond bounded range.
        import struct
        base=0x1000
        code=b"\xc7\x86\x2c\x01\x00\x00\x02\x00\x00\x00"
        code+=b"\xe8"+struct.pack("<i",SELECTOR-(base+15))
        code+=b"\xeb\x20"
        entries={"state:2":base}
        nodes=walk(code,base,entries.values(),low=base,high=base+len(code))
        writes,calls,frontiers=summarize(nodes,entries,low=base,high=base+len(code))
        self.assertEqual([r["va"] for r in writes],[base])
        self.assertEqual([r["va"] for r in calls],[base+10])
        self.assertEqual(calls[0]["unique_contiguous_predecessors"][0]["va"],base)
        self.assertEqual(frontiers,[{"va":base+15,"kind":"out_of_scope_direct",
                                     "direct_successors_outside":[base+49]}])
