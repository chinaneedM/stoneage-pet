import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from pet_hf71_asymmetric_replay import frame_set_comparison


class FrameSetTests(unittest.TestCase):
    def rows(self,*pixels,strict=True):
        return dict(strict=strict,frames=[dict(geometry=(2,2),pixel=p,offset=(i,0),rd=str(i))
                                          for i,p in enumerate(pixels)])
    def test_order_count_offset_independence(self):
        a={(0,0):self.rows('a','b','a')}
        b={(0,0):self.rows('b','a')}
        q=frame_set_comparison(a,b)
        self.assertEqual(q['all_strict_frames']['shared'],2)
        self.assertEqual(q['all_strict_frames']['left_only'],0)
        self.assertEqual(q['all_strict_frames']['left_occurrences'],3)
        self.assertFalse(q['same_appearance_proven'])

    def test_non_strict_missing_and_different_actions(self):
        a={(0,0):self.rows('a',None),(1,0):self.rows('x',strict=False)}
        b={(2,0):self.rows('a','x')}
        q=frame_set_comparison(a,b)
        self.assertEqual(q['all_strict_frames']['left_missing_digest'],1)
        self.assertEqual(q['all_strict_frames']['shared'],1)
        self.assertEqual(q['common_strict_actions']['shared'],0)

    def test_geometry_distinct(self):
        a={(0,0):self.rows('a')};b={(0,0):self.rows('a')}
        b[(0,0)]['frames'][0]['geometry']=(1,4)
        self.assertEqual(frame_set_comparison(a,b)['all_strict_frames']['shared'],0)


if __name__=='__main__':unittest.main()
