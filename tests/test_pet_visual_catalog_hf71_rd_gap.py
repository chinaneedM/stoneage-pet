import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from pet_hf71_exact_rd_gap_census import compare


def row(*keys,pixel=None,strict=True):
    return {0:dict(strict=strict,frames=[dict(rd=(k,1,2,2),pixel=pixel) for k in keys])}


class ExactRDGapTests(unittest.TestCase):
    def test_same_exact_block_and_partial_overlap(self):
        q=compare({'a':row('x','y'),'b':row('x','y',pixel='p'),
                   'c':row('x','z',pixel='q'),'d':row('z',pixel='r'),
                   'e':row('x',strict=False)})
        self.assertEqual(q['summary']['missing_digest_resources'],1)
        self.assertEqual(q['summary']['shared_rd_relation_counts'],
                         {'equal_exact_rd_sets':1,'partial_exact_rd_overlap':1})
        self.assertEqual(q['summary']['gap_resources_without_shared_rd_relation'],0)
        self.assertEqual(len(q['exact_rd_relations']),2)

    def test_gap_with_no_shared_key(self):
        q=compare({'a':row('x'),'b':row('y',pixel='p')})
        self.assertEqual(q['summary']['gap_resources_without_shared_rd_relation'],1)
        self.assertEqual(q['exact_rd_relations'],[])


if __name__=='__main__':unittest.main()
