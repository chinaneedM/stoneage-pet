import unittest
from tools.pet_compatible_action_catalog import receipt_catalog,explicit_action,playback_option,catalog_for_samples

SAMPLE=dict(source="hf74",source_id="861",spr_sha256="a"*64,sequence_index=0)
def header(index,action,direction):
    return dict(index=index,action=action,direction=direction,duration=100,count=1,frames=[[1,0,0,0]])

class ActionCatalogTests(unittest.TestCase):
    def setUp(self):
        self.group=dict(all_source_sequences=3,sequences=[header(0,0,0),header(2,0,1)],
                        bounded_sequences=[header(1,2,0)])
        self.rows=receipt_catalog(SAMPLE,self.group)
    def resolve(self,action,direction):
        return explicit_action(self.rows,source="hf74",source_id="861",
            spr_sha256="a"*64,action=action,direction=direction)
    def test_explicit_order_and_missing_pair(self):
        self.assertEqual([r["option"]["sequence_index"] for r in self.rows],[0,1,2])
        self.assertEqual(playback_option(self.resolve(0,1))["sequence_index"],2)
        with self.assertRaisesRegex(ValueError,"unavailable"):
            self.resolve(9,0)
        with self.assertRaises(ValueError):
            self.resolve(0,True)
    def test_bounded_policy(self):
        row=self.resolve(2,0)
        with self.assertRaises(ValueError):
            playback_option(row)
        self.assertEqual(playback_option(row,allow_bounded=True)["sequence_index"],1)
        with self.assertRaises(ValueError):
            playback_option(row,allow_bounded=1)
    def test_ambiguous_pair_no_fallback(self):
        self.group["sequences"][1]["direction"]=0
        self.rows=receipt_catalog(SAMPLE,self.group)
        with self.assertRaisesRegex(ValueError,"ambiguous"):
            self.resolve(0,0)
        self.assertEqual(playback_option(self.rows[2])["sequence_index"],2)
    def test_inventory_mismatch(self):
        self.group["all_source_sequences"]=4
        with self.assertRaisesRegex(ValueError,"inventory"):
            receipt_catalog(SAMPLE,self.group)
    def test_tw10_exact_group_expands_only_eight_attacks(self):
        from tools.pet_tw10_attack_preview import SOURCE_ID,SPR_SHA
        sample=dict(source="tw10",source_id=SOURCE_ID,spr_sha256=SPR_SHA,sequence_index=1)
        class Assets:
            providers={"tw10":object()}
            def sequence_for_slot(self,*,slot,**option):
                i=option["sequence_index"]
                return dict(option,graphic=100297,scope="FULL_TW10_SOURCE_SEQUENCE",
                    direction=i//7,action=i%7,duration_raw=800,paths=tuple(range(8)))
            def event_frames(self,plan):
                return tuple((100+i,0,0,{3:1,4:78,5:10000}.get(i,0)) for i in range(8))
        assets=Assets()
        rows=catalog_for_samples(assets,0,[sample,dict(sample,sequence_index=0),dict(sample,sequence_index=2)])
        self.assertEqual([r["option"]["sequence_index"] for r in rows],[0,1,2,7,14,21,28,35,42,49])
        self.assertEqual([r["direction"] for r in rows if r["action"]==0],list(range(8)))
        self.assertTrue(all(r["native_action_mapping_verified"] is False for r in rows))
        self.assertTrue(rows[1]["sample_only"])
        self.assertTrue(all(not r["sample_only"] for r in rows if r["action"]==0))
        other=dict(sample,source_id="other")
        row,=catalog_for_samples(assets,0,[other])
        self.assertTrue(row["sample_only"])
        self.assertEqual(row["option"],other)
        assets.event_frames=lambda plan: ()
        with self.assertRaisesRegex(ValueError,"positions"):
            catalog_for_samples(assets,0,[sample])

    def test_missing_package(self):
        row,=catalog_for_samples(None,0,[SAMPLE])
        self.assertEqual(row["grade"],"PACKAGE_REQUIRED")
        with self.assertRaises(ValueError):
            playback_option(row,allow_bounded=True)
    def test_sentinel_never_drawable(self):
        self.group["all_source_sequences"]=4
        rows=receipt_catalog(SAMPLE,self.group,sentinel_headers=[header(3,12,0)])
        self.assertEqual(rows[-1]["grade"],"SENTINEL")
        with self.assertRaises(ValueError):
            playback_option(rows[-1],allow_bounded=True)

if __name__=="__main__":
    unittest.main()
