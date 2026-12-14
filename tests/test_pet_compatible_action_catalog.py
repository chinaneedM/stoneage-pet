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
