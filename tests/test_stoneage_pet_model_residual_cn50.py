import sys
from pathlib import Path
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from stoneage_pet_model_residual_cn50 import build_extension

A="a"*64
B="b"*64

def fixture(multi=False):
    rows=[dict(source="cn50",pointer=["records",0],labels=["甲"],linked_records=[
        dict(source="sina2003",pointer=["rows",0],qualification="PERIOD_NAME_ONLY_NOT_SAME_DEPLOYMENT")]),
        dict(source="sina2003",pointer=["rows",0],labels=["甲"],detail={
        "reported_elements":[90,10,0,0],"level_one_acquisition_cell_has_text":True,
        "innate_skill_cell_has_text":False})]
    segments=[dict(graphic=1,sha256=A)]
    if multi:
        segments.append(dict(graphic=2,sha256=B))
    original=dict(resource_dossiers={A:dict(graphic_numbers=[1],labels=["甲"]),
                                     B:dict(graphic_numbers=[2],labels=["乙"])},
                  unresolved_tw75=[dict(row=4,template_id=7,pointer=["master",0],labels=["乙"],graphic=1)])
    return dict(rows=rows,model_resource_index=dict(record_segments={"0":segments})),original

class ResidualTests(unittest.TestCase):
    def test_unique_and_conflict(self):
        p,o=fixture()
        d=build_extension(p,o)
        self.assertEqual(d["residual_tw75"][0]["grade"],"NUMBER_AND_NAME_DISAGREE")
        self.assertFalse(d["residual_tw75"][0]["resolved"])
        self.assertEqual(d["cn50_single_resource_observation_rows"],{A:[0]})
        self.assertFalse(d["cn50_observations"][0]["official_deployment_verified"])
    def test_multi_resource(self):
        d=build_extension(*fixture(True))
        self.assertEqual(d["cn50_single_resource_observation_rows"],{})
        self.assertEqual(d["cn50_multi_resource_observation_rows"],[0])
    def test_name_drift(self):
        p,o=fixture()
        p["rows"][1]["labels"]=["丙"]
        with self.assertRaisesRegex(ValueError,"name association"):build_extension(p,o)
    def test_no_pointer(self):
        p,o=fixture()
        p["rows"][0]["linked_records"][0]["pointer"]=["rows",9]
        with self.assertRaisesRegex(ValueError,"source pointer"):build_extension(p,o)
    def test_no_match(self):
        p,o=fixture()
        o["unresolved_tw75"][0].update(labels=["丁"],graphic=9)
        d=build_extension(p,o)
        self.assertEqual(d["residual_tw75"][0]["grade"],"NO_CANDIDATE")

if __name__=="__main__":
    unittest.main()
