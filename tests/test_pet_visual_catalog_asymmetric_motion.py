import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from pet_asymmetric_motion_comparison import compare,motion_index


def fixture(keys,bounded=()):
    group=dict(graphic=1,spr_sha256='a'*64,all_source_sequences=len(keys),
               sequences=[],bounded_sequences=[])
    for i,(a,d) in enumerate(keys):
        s=dict(index=i,action=a,direction=d,duration=10,count=1,frames=[[1,0,0,5]])
        group['bounded_sequences' if (a,d) in bounded else 'sequences'].append(s)
    ref=dict(graphic=1,spr_sha256='a'*64,animation_headers=len(keys),frame_occurrences=len(keys))
    meta={'1':dict(bitmap=1,path='motion-1.png',width=2,height=2,indexed_pixel_sha256='b'*64)}
    return group,ref,meta


class AsymmetricTests(unittest.TestCase):
    def test_different_header_order_and_counts(self):
        a=motion_index(*fixture([(0,0),(1,0)]))
        b=motion_index(*fixture([(1,0),(2,0),(0,0)]))
        q=compare(a,b)
        self.assertEqual(q['counts'],{'strict_signature_match':2,'right_only':1})
        self.assertEqual(q['keys'][0]['right_index'],2)
        self.assertFalse(q['canonical_pet_merge'])
        self.assertFalse(q['private_pixels_replayed'])

    def test_bounded_and_changed_fields(self):
        a=motion_index(*fixture([(0,0),(1,0)]))
        g,r,m=fixture([(0,0),(1,0)],bounded=[(1,0)])
        g['sequences'][0]['frames'][0][-1]=99
        q=compare(a,motion_index(g,r,m))
        self.assertEqual(q['counts'],{'strict_signature_match':1,'non_strict_common':1})
        self.assertFalse(q['keys'][0]['fourth_field_equal'])
        self.assertNotIn('duration_equal',q['keys'][1])

    def test_ambiguous_key_rejected(self):
        with self.assertRaisesRegex(ValueError,'ambiguous'):
            motion_index(*fixture([(0,0),(0,0)]))


if __name__=='__main__':unittest.main()
