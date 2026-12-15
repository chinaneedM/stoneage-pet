import sys
import unittest
from pathlib import Path
from copy import deepcopy
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from pet_partial_source_replay import classify, sentinel_census


class SourcePositionTests(unittest.TestCase):
    def test_sentinel_raw_token_is_retained_not_interpreted(self):
        ref=dict(graphic=101852,animation_headers=1,frame_occurrences=5,
                 sentinel_frames=3,geometry_indices=[],spr_sha256='a'*64,status='STRICT_COMPLETE')
        raw=[dict(group_index='1536',anim_index='0',frame_index=str(i),
                  bmp_no='4294967295' if i>=2 else str(i),
                  sentinel='1' if i>=2 else '0',pos_x='0',pos_y='0',sound_no='0')
             for i in range(5)]
        seq=dict(count=5,action=0,direction=0,duration=100,
                 frames=[[None if i>=2 else i,0,0,0] for i in range(5)])
        row=classify(1536,ref,seq,raw,None)
        self.assertFalse(row['playable'])
        self.assertEqual(row['frames'][2]['bitmap_token'],'4294967295')
        self.assertEqual(row['frames'][2]['status'],'SOURCE_TABLE_SENTINEL')
        for bad in ('0','2'):
            r=deepcopy(raw);r[2]['sentinel']=bad;r[2]['bmp_no']='10'
            with self.assertRaises(ValueError):classify(1536,ref,seq,r,None)
        r=deepcopy(raw);r[0]['pos_x']='9'
        with self.assertRaisesRegex(ValueError,'fields mismatch'):
            classify(1536,ref,seq,r,None)

    def test_full_table_placement_counts_and_sound_preservation(self):
        rows=[]
        for group,flags in enumerate(((False,True),(True,False),
                                      (False,True,False),(True,True),(False,))):
            for i,flag in enumerate(flags):
                rows.append(dict(group_index=str(group),anim_index='0',
                                 frame_index=str(i),bmp_no='4294967295' if flag else '100',
                                 sentinel='1' if flag else '0',pos_x='0',pos_y='0',
                                 sound_no='54' if flag else '0'))
        r=sentinel_census(rows)
        self.assertEqual(r['groups_with_sentinels'],4)
        self.assertEqual(r['sentinel_positions'],5)
        self.assertEqual(r['sequence_placement_counts'],
                         dict(tail_only=1,head_only=1,mixed_placement=1,all_sentinel=1))
        self.assertEqual(r['sentinel_sound_word_counts'],{'54':5})
        self.assertFalse(r['renderer_semantics_verified'])
        rows[1]['bmp_no']='100'
        with self.assertRaisesRegex(ValueError,'sentinel marker'):
            sentinel_census(rows)

    def test_durable_ci_log_reconstruction(self):
        import hashlib
        import json
        root = Path(__file__).resolve().parents[1]
        receipt = json.loads((root / 'evidence/asset-comparison/tw85-global-sentinel-census-r2-acceptance.json').read_bytes())
        raw = (root / receipt['derived_json_path']).read_bytes()
        self.assertEqual(len(raw), receipt['derived_json_bytes'])
        self.assertEqual(hashlib.sha256(raw).hexdigest(), '924cc9f7b8e9583103016c216202043cf927e005aa55cc4fa82155c84271eff8')
        self.assertEqual(hashlib.sha256(raw).hexdigest(), receipt['derived_json_sha256'])
        data = json.loads(raw)
        self.assertEqual(raw, (json.dumps(data, sort_keys=True, separators=(',', ':')) + '\\n').encode())
        self.assertEqual([len(r['frames']) for r in data['rows']], [28, 5, 20, 26])
        self.assertEqual(sum(data['counts'].values()), 79)
        census = data['tw85_global_sentinel_census']
        self.assertEqual(sum(census['position_placement_counts'].values()), 4759)
        self.assertEqual(sum(census['sentinel_sound_word_counts'].values()), 4759)
        self.assertEqual(4759 - census['sentinel_sound_word_counts']['0'], 497)
        self.assertTrue(receipt['exact_log_reconstruction_verified'])
        self.assertFalse(receipt['artifact_zip_independently_downloaded'])
        self.assertFalse(data['original_renderer_verified'])
        self.assertFalse(data['original_bytes_reacquired'])
        self.assertEqual(data['new_pixels_recovered'], 0)
        self.assertEqual(data['full_sequences_restored'], 0)
        self.assertIsNone(data['official_species_count'])
