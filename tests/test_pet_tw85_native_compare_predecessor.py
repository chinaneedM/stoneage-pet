import unittest
from tools.pet_tw85_native_compare_predecessor import predecessor_candidates

class Predecessor(unittest.TestCase):
    def test_direct_write(self):
        # mov esi,[ebp+8]; nop; call
        q=predecessor_candidates(bytes.fromhex('8b750890e800000000'),0x1000,0x1004)
        self.assertEqual(q['stops'][0]['rva'],0x1000)
        self.assertEqual(q['stops'][0]['operands'][1]['disp'],8)
        self.assertFalse(q['register_lineage_proven'])
    def test_other_call_boundary(self):
        q=predecessor_candidates(bytes.fromhex('e80000000090e800000000'),0x1000,0x1006)
        self.assertEqual(q['stops'],[{'rva':0x1000,'reason':'OTHER_CALL_BOUNDARY'}])
    def test_unconditional_jump_no_fallthrough(self):
        # mov esi,eax; jmp beyond caller; nop; call
        q=predecessor_candidates(bytes.fromhex('89c6eb0690e800000000'),0x1000,0x1005)
        self.assertEqual(q['stops'],[{'rva':0x1004,'reason':'NO_LOCAL_PREDECESSOR'}])
    def test_partial_write(self):
        q=predecessor_candidates(bytes.fromhex('6689c6e800000000'),0x1000,0x1003)
        self.assertEqual(q['stops'][0]['writes'],['si'])
        self.assertFalse(q['register_lineage_proven'])
