import sys
from pathlib import Path
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from stoneage_pet_model_field_dossiers import build_catalog

A="a"*64
B="b"*64

def fixture(ambiguous=False):
    rows=[
        dict(source="tw85_grid",pointer=["grid",0],labels=["甲"],detail={},linked_records=[]),
        dict(source="tw85_spr",pointer=["spr",0],labels=["甲"],detail={},linked_records=[]),
        dict(source="tw75",pointer=["master",0],labels=["甲"],detail={"template_id":1,"graphic":100001},linked_records=[]),
    ]
    groups={A:dict(edges=[{"row":0,"graphic":100001},{"row":1,"graphic":100001}],
                   graphic_numbers=[100001],literal_names=["甲"])}
    segments={"0":[dict(graphic=100001,sha256=A)],"1":[dict(graphic=100001,sha256=A)]}
    if ambiguous:
        segments["0"].append(dict(graphic=100001,sha256=B))
        groups[B]=dict(edges=[{"row":0,"graphic":100001}],graphic_numbers=[100001],literal_names=["甲"])
    p=dict(source_position=0,graphic=100001,template_id=1,row_sha256="c"*64,comparison_grade="CLAIMED",
           claimed_elements_raw=[0,0,100,0],claimed_internal_base=[1,2,3,4],claimed_initnum=5,
           conditional_internal_level1=None,conditional_panel_level1=None,claimed_lvup_literal=7,
           conditional_internal_increment=None,conditional_panel_total_growth=None,
           claimed_skill_slots=[],saved_named_skill_slots=[],positive_routes=[],
           saved_reward_instance_id=None,dated_family_references=[])
    return dict(rows=rows,model_resource_index=dict(resource_groups=groups,record_segments=segments,
                tw75_static_comparison={"2":{"static_grid_exact_positions":[0]}}),
                model_identity_index={"tw75_to_tw85":{"2":{"exact_positions":[1]}}},
                late_profiles={"TW75-TEMPLATE-1":p},sources={})

class ModelFieldTests(unittest.TestCase):
    def test_unique(self):
        d=build_catalog(fixture())
        self.assertEqual(d["summary"]["position_counts"]["tw75_unique_resource_candidate"],1)
        g=d["resource_dossiers"][A]
        self.assertIsNone(g["canonical_pet_id"])
        self.assertIsNone(g["unified_game_fields"])
        self.assertEqual(g["historical_field_observations"][0]["matching_positions"],[0,1])
        self.assertEqual(g["field_observation_counts"]["skills"],1)
        self.assertEqual(g["field_observation_counts"]["capture"],0)
    def test_multi_resource_not_merged(self):
        d=build_catalog(fixture(True))
        self.assertEqual(len(d["resource_dossiers"]),2)
        self.assertEqual(d["unresolved_tw75"][0]["reason"],"MULTIPLE_RESOURCE_CANDIDATES")
        self.assertTrue(all(not g["historical_field_observations"] for g in d["resource_dossiers"].values()))
    def test_literal_name_guard(self):
        p=fixture()
        p["rows"][0]["labels"]=["乙"]
        with self.assertRaisesRegex(ValueError,"literal name"):build_catalog(p)
    def test_inverse_guard(self):
        p=fixture()
        p["model_resource_index"]["record_segments"]["0"]=[]
        with self.assertRaisesRegex(ValueError,"inverse"):build_catalog(p)
    def test_no_exact_route_retained(self):
        p=fixture()
        p["model_identity_index"]["tw75_to_tw85"]["2"]["exact_positions"]=[]
        p["model_resource_index"]["tw75_static_comparison"]["2"]["static_grid_exact_positions"]=[]
        d=build_catalog(p)
        self.assertEqual(d["unresolved_tw75"][0]["reason"],"NO_EXACT_RESOURCE_CANDIDATE")

if __name__=="__main__":
    unittest.main()
