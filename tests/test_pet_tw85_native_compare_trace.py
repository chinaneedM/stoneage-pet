import unittest
from tools.pet_tw85_native_compare_trace import load_join,inspect_hit,reaching_writes

class CompareTrace(unittest.TestCase):
    def test_exact_join(self):
        self.assertEqual(load_join()['distinct_reached_compare_candidates'],2)
    def test_register_write_and_unknown_entry(self):
        # call dummy, mov ecx,eax, cmp ecx,-1, ret
        body=bytes.fromhex('e80000000089c183f9ffc3')
        q=inspect_hit(body,0x1000,0x1000,0x1007)
        self.assertEqual(q['compare_fact']['operands'][0]['reg'],'ecx')
        self.assertEqual(q['reaching_write_candidates']['nearest_candidate_writes'][0]['rva'],0x1005)
        self.assertFalse(q['pet_frame_field_verified'])
    def test_partial_write_not_promoted(self):
        q=reaching_writes(10,12,[{'from':10,'to':12}],{10:{'operation':'mov','writes':['al'],'operands':[]}},'eax')
        self.assertEqual(q['nearest_candidate_writes'][0]['writes'],['al'])
        self.assertFalse(q['register_lineage_proven'])
