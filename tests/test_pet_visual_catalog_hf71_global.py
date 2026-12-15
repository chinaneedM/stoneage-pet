import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from pet_hf71_global_frame_census import census


def row(*sig,strict=True):
    return dict(strict=strict,frames=[dict(geometry=(2,2),pixel=x) for x in sig])


class GlobalCensusTests(unittest.TestCase):
    def test_equal_subset_and_exclusion(self):
        profiles,obs,eligible,eq,sub=census({
            'a':{0:row('a','b','a')},'b':{0:row('b','a')},
            'c':{0:row('a')},'d':{0:row('a','b'),1:row(strict=False)},
            'e':{0:row('a',None)},'f':{0:row(strict=False)}})
        self.assertEqual(eq,[dict(members=['a','b','d'],distinct_signatures=2,full_strict_members=['a','b'])])
        self.assertEqual(sub,[dict(subset='c',superset='a',shared=1,extra=1),
                              dict(subset='c',superset='b',shared=1,extra=1)])
        self.assertEqual(set(eligible),{'a','b','c'})
        self.assertEqual(set(obs),{'a','b','c','d'})
        self.assertEqual(profiles['e']['grade'],'missing_pixel_digest')
        self.assertEqual(profiles['f']['grade'],'empty_strict_frames')


if __name__=='__main__':unittest.main()
