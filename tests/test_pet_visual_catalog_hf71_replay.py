import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from pet_hf71_asymmetric_replay import frame_comparison,sequence_comparison


class HistoricalReceiptTests(unittest.TestCase):
    def frame(self,rd='rd',pixel=None,offset=(0,0)):
        return dict(geometry=(2,2),offset=offset,rd=rd,pixel=pixel)
    def test_pixel_digest_equality_and_rd_only(self):
        a=self.frame('a','p');b=self.frame('b','p')
        self.assertEqual(frame_comparison(a,b),'same_index_pixels')
        self.assertEqual(frame_comparison(a,self.frame('a')),'same_exact_rd')
        self.assertEqual(frame_comparison(a,self.frame('b')),'unresolved_pixel_comparison')
        self.assertEqual(frame_comparison(a,self.frame('b','q')),'different_index_pixels')
        self.assertEqual(frame_comparison(a,self.frame('a','p',(1,0))),'different_geometry_or_offset')
    def test_non_strict_and_missing_not_equivalent(self):
        a=dict(strict=True,frames=[self.frame()])
        self.assertEqual(sequence_comparison(a,None)[0],'left_only')
        self.assertEqual(sequence_comparison(a,dict(strict=False,frames=[]))[0],'non_strict_common')
        self.assertEqual(sequence_comparison(a,dict(strict=True,frames=[]))[0],'different_frame_count')
        self.assertEqual(sequence_comparison(a,dict(strict=True,frames=[self.frame('b')]))[0],'strict_sequence_unresolved')
        self.assertEqual(sequence_comparison(a,a)[0],'strict_sequence_matches')


if __name__=='__main__':unittest.main()
