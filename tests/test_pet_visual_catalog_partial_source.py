import sys
import unittest
from pathlib import Path
from copy import deepcopy
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from pet_partial_source_replay import classify


class SourcePositionTests(unittest.TestCase):
    def test_sentinel_raw_token_is_retained_not_interpreted(self):
        ref=dict(graphic=101852,animation_headers=1,frame_occurrences=5,
                 sentinel_frames=3,geometry_indices=[],spr_sha256='a'*64,status='STRICT_COMPLETE')
        raw=[dict(group_index='1536',anim_index='0',frame_index=str(i),
                  bmp_no='synthetic-sentinel' if i>=2 else str(i),
                  sentinel='1' if i>=2 else '0',pos_x='0',pos_y='0',sound_no='0')
             for i in range(5)]
        seq=dict(count=5,action=0,direction=0,duration=100,
                 frames=[[None if i>=2 else i,0,0,0] for i in range(5)])
        row=classify(1536,ref,seq,raw,None)
        self.assertFalse(row['playable'])
        self.assertEqual(row['frames'][2]['bitmap_token'],'synthetic-sentinel')
        self.assertEqual(row['frames'][2]['status'],'SOURCE_TABLE_SENTINEL')
        for bad in ('0','2'):
            r=deepcopy(raw);r[2]['sentinel']=bad;r[2]['bmp_no']='10'
            with self.assertRaises(ValueError):classify(1536,ref,seq,r,None)
        r=deepcopy(raw);r[0]['pos_x']='9'
        with self.assertRaisesRegex(ValueError,'fields mismatch'):
            classify(1536,ref,seq,r,None)
