import unittest
from tools.pet_tw85_native_motion_recon import scan_code, SOURCE, PACKED

class MotionRecon(unittest.TestCase):
    def test_synthetic_candidates_not_semantics(self):
        # call [00403000], cmp dword [eax], -1, push 00404000,
        # cmp al, ff (must not count), cmp eax, -1.
        body = bytes.fromhex('ff15003040008338ff68004040003cff83f8ff')
        r = scan_code(body, 0x401000, 0x400000, {0x403000:'timeGetTime'},
                      {0x404000:'spr_137.bin'})
        self.assertEqual(r['import_indirect_sites'], [{'rva':0x1000,'import':'timeGetTime','kind':'call'}])
        self.assertEqual(r['sprite_filename_reference_sites'], [{'rva':0x1009,'name':'spr_137.bin','kind':'push'}])
        self.assertEqual(r['uint32_max_compare_candidates'],
                         [{'rva':0x1006,'operand_kind':'memory'},{'rva':0x1010,'operand_kind':'register'}])
    def test_source_pins(self):
        self.assertEqual(SOURCE['sa.exe'], PACKED)
        self.assertEqual(set(SOURCE), {'sa.exe','spr_137.bin','spradrn_137.bin'})
        self.assertTrue(all(len(h)==64 for h in SOURCE.values()))
