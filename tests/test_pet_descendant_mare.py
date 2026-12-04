"""Static descendant cultivation arithmetic, with explicit rolls, not retail rules."""
import json
import struct
import unittest
from pathlib import Path

from tools.pet_mare_period_growth import compare_panels, matching_birth_states, replay_intermediate_example

RECEIPT=Path(__file__).resolve().parents[1]/"evidence/source-screen/descendant-mare-cultivation.json"

def f32(x):
    return struct.unpack("<f",struct.pack("<f",x))[0]

def checked(values):
    if len(values)!=4 or any(type(x) is not int or not 0<=x<=255 for x in values):
        raise ValueError("four byte values required")
    return list(values)

def clamp(x, hi=50):
    return max(0,min(hi,x))

def stone(values,pet_id,level,modifiers,second=True):
    b=checked(values)
    if len(modifiers)!=4 or any(type(x) is not int for x in modifiers):
        raise ValueError("four item fields required")
    eligible=(pet_id==718 or (second and pet_id==401)) and level<74
    if eligible:
        b=[clamp(v+modifiers[i]) for v,i in zip(b,(3,0,1,2))]
    return b,True,eligible # called with valid indices and item, deletion attempted

def level_check(values,pet_id,old_level,owner_matches,owner_rolls=(),periodic_rolls=(),second=True):
    b=checked(values)
    if pet_id!=718 and not(second and pet_id==401):
        return b
    if not owner_matches:
        if len(owner_rolls)!=4 or any(type(x) is not int or not 2<=x<=10 for x in owner_rolls):
            raise ValueError("owner rolls")
        b=[max(0,x-y) for x,y in zip(b,owner_rolls)]
    if old_level%20==0:
        if len(periodic_rolls)!=3 or any(type(x) is not int or not 0<=x<=3 for x in periodic_rolls):
            raise ValueError("periodic rolls")
        for i in periodic_rolls:
            b[i]-=1
        b=[max(0,x) for x in b]
    return b

def death(values,pet_id,modai,rolls):
    b=checked(values)
    if pet_id!=718:
        return b,modai
    if len(rolls)!=4 or any(type(x) is not int or not 1<=x<=hi for x,hi in zip(rolls,(8,4,4,4))):
        raise ValueError("death rolls")
    a=f32(modai)
    a=f32(a-f32(f32(a*5)/100))
    return [clamp(x-y) for x,y in zip(b,rolls)],int(a)

class CultivationTest(unittest.TestCase):
    def test_item_order_and_clamp(self):
        self.assertEqual(stone([48,3,49,1],718,73,[4,-5,2,3]),([50,7,44,3],True,True))
        self.assertEqual(stone([48,3,49,1],718,74,[4,-5,2,3]),([48,3,49,1],True,False))
        self.assertEqual(stone([1]*4,401,73,[1]*4,False),([1]*4,True,False))
        self.assertEqual(stone([1]*4,401,73,[1]*4),([2]*4,True,True))
    def test_old_level(self):
        self.assertEqual(level_check([10]*4,718,19,True),[10]*4)
        self.assertEqual(level_check([10]*4,718,20,True,periodic_rolls=[0,0,2]),[8,10,9,10])
        self.assertEqual(level_check([10]*4,401,40,False,[2,3,4,10],[3,0,0]),[6,7,6,0])
        self.assertEqual(level_check([1]*4,718,60,True,periodic_rolls=[0,0,0]),[0,1,1,1])
    def test_death_scope_and_clamp(self):
        self.assertEqual(death([50]*4,718,100,[8,4,4,4]),([42,46,46,46],95))
        self.assertEqual(death([1,80,0,2],718,99,[1,1,1,4]),([0,50,0,0],94))
        self.assertEqual(death([50]*4,401,100,()),([50]*4,100))
    def test_receipt(self):
        j=json.loads(RECEIPT.read_text())
        self.assertFalse(j["same_deployment_verified"])
        rows=j["item_rule"]["exact_item_modifiers"]["rows"]
        self.assertEqual([r["id"] for r in rows],list(range(19629,19633))+list(range(19672,19688)))
        self.assertTrue(j["upstream"]["files"]["item_table"]["git_sha1_match"])
        self.assertEqual(len({r["name"] for r in rows}),4)
        for route in j["acquisition_comparison"]["historical_mixed25"]["routes"]:
            self.assertEqual(len(route["ordered_slots"]),9)
            self.assertEqual(sorted(__import__("collections").Counter(route["ordered_slots"]).values()),[1,1,2,2,3])
            self.assertTrue(set(route["ordered_slots"]) <= {r["id"] for r in rows})
        self.assertFalse(j["acquisition_comparison"]["descendant_script"]["exact_bytes_verified"])
        for r in rows:
            self.assertEqual(bytes.fromhex(r["name_hex"]).decode("gbk"),r["name"])
            self.assertEqual(r["name"].encode("gbk").hex(),r["secret_name_hex"])
            pairs=r["raw_pairs_atk_def_quick_hp"]
            self.assertTrue(all(a==b for a,b in pairs))
            self.assertEqual(r["delta_vital_str_tough_dex"],[pairs[i][0] for i in (3,0,1,2)])
            self.assertEqual(stone([25]*4,718,73,[a for a,b in pairs])[0],
                             [25+x for x in r["delta_vital_str_tough_dex"]])
        self.assertEqual([r["delta_vital_str_tough_dex"] for r in rows[:4]],
                         [[0,0,2,0],[2,0,0,0],[0,2,0,0],[0,0,0,2]])
        self.assertEqual(j["level_rule"]["new_level_examples"],[21,41,61])
        self.assertEqual(j["death_rule"]["ids"],[718])
        self.assertEqual(j["summary"]["new_official_closures"],0)
    def test_setup_compatible_caps_and_quest_namespaces(self):
        cap = json.loads(RECEIPT.with_name("descendant-mare-level-cap.json").read_text())
        baseline = json.loads(RECEIPT.with_name("descendant-mare-base-panel-growth.json").read_text())
        projection = cap["projection"]
        setup = projection["setup"]
        first = setup["pet_rewards"]["1479"]
        second = setup["pet_rewards"]["2547"]
        self.assertEqual(baseline["limit"]["configured"], 10)
        self.assertEqual(setup["files"]["enemybasefile"], "gmsv/data/enemybase1.txt")
        self.assertEqual(setup["instance_id_column_zero_based"], 3)
        self.assertEqual((first["template"], first["initial_cap"]), (718, 79))
        self.assertEqual((second["template"], second["initial_cap"]), (401, 79))
        self.assertEqual((first["level"], second["level"]), ([1, 1], [1, 1]))
        self.assertEqual(first["base"], baseline["birth"]["base"])

        def level_ten_route(template):
            rows = projection["dialogue"][template]["rows"]
            return [row["FLOOR"] for row in rows if row["PET"] == "LV=10"]

        self.assertEqual(level_ten_route("718"), ["1000"])
        self.assertEqual(level_ten_route("401"), ["3000"])
        early = projection["dialogue"]["718"]["rows"][0]
        self.assertEqual((early["branch"], early["LimitLevel"]), ("TALKRUN17", 79))
        self.assertTrue(all(row["branch"] != "TALKRUN17"
                            for row in projection["dialogue"]["401"]["rows"]))

        cap_items = [row for row in projection["item_table"] if row["argument"]]
        self.assertEqual(len(cap_items), 5)
        self.assertTrue(all(row["argument"].split()[1] == "1140" for row in cap_items))
        snow = setup["snow_flower_encounter"]
        followup = projection["spirit_flower_followup"]
        self.assertEqual((snow["floor"], snow["group"], snow["instance"]), (30703, 729, 1366))
        self.assertEqual(snow["item"], followup["snow_flower_alternative"]["deletes_item"])
        self.assertNotEqual(snow["item"], followup["deletes_item"])
        self.assertFalse(cap["same_official_deployment_verified"])
        self.assertFalse(cap["original_runtime_executed"])
        self.assertEqual(cap["official_closures"], 0)

    def test_period_panels_keep_birth_and_growth_conditions_separate(self):
        data = json.loads(RECEIPT.with_name("CN2002-2012-mare-panel-progression.json").read_text())
        baseline = json.loads(RECEIPT.with_name("descendant-mare-base-panel-growth.json").read_text())
        comparison = data["descendant_comparison"]
        report = data["level_report"]
        panels = report["selected_panels"]
        level_1 = [tuple(row) for row in comparison["level_1_panels"]]
        self.assertEqual(compare_panels(baseline, level_1, panels["2"]), comparison["projection"])
        self.assertEqual(replay_intermediate_example(comparison["intermediate_example"], baseline),
                         (tuple(panels["1"]), tuple(panels["2"])))
        self.assertEqual(report["identical_repeated_levels"], {"21": 2, "35": 2})
        self.assertEqual(report["missing_in_reported_span"], [18])
        self.assertNotIn("79", panels)
        self.assertFalse(data["second_generation_numeric_panel_available"])
        self.assertEqual(data["official_closures"], 0)

    def test_second_mare_screenshot_compatibility_has_two_candidates(self):
        witness = json.loads(RECEIPT.with_name("TW2011-second-mare-reward-panel.json").read_text())
        baseline = json.loads(RECEIPT.with_name("descendant-mare-base-panel-growth.json").read_text())
        cap = json.loads(RECEIPT.with_name("descendant-mare-level-cap.json").read_text())
        panel = witness["panel"]
        comparison = witness["conditional_birth_comparison"]
        self.assertEqual([panel[key] for key in comparison["panel_order"]], [39, 6, 7, 5])
        self.assertEqual((panel["generation"], panel["level"], panel["experience"]), (2, 1, 0))
        self.assertEqual(witness["source"]["independent_numeric_panel_count"], 1)
        self.assertIsNone(witness["source"]["precise_build"])
        self.assertIsNone(panel["numerical_element_ratios"])
        self.assertEqual([row["template"] for row in comparison["rows"]], [401, 718])
        for row in comparison["rows"]:
            info = cap["projection"]["setup"]["pet_rewards"][str(row["instance"])]
            self.assertEqual((info["template"], info["graphic"]), (row["template"], row["graphic"]))
            rule = baseline["birth"] | {"base": info["base"], "init_multiplier": info["init"]}
            states = matching_birth_states(rule, tuple(comparison["target"]))
            self.assertEqual(len(states), row["matching_input_compositions"])
            self.assertEqual(len({state[2] for state in states}), row["matching_distinct_raw_vectors"])
            self.assertIn(tuple(tuple(row["witness"][key]) for key in ("packed", "allocation", "raw")), states)
        routes = witness["progression_comparison"]
        level25 = [int(row["FLOOR"]) for row in cap["projection"]["dialogue"]["401"]["rows"]
                   if row["PET"] == "LV=25"]
        self.assertEqual(routes["descendant_401_floor_branches"]["25"], level25)
        self.assertEqual({row["floor"] for row in routes["descendant_level_25_map_headers"]}, set(level25))
        self.assertTrue(all(bytes.fromhex(row["name_hex"]).decode("gb18030") == row["name_gb18030"]
                            for row in routes["descendant_level_25_map_headers"]))
        self.assertFalse(witness["same_official_deployment_verified"])
        self.assertFalse(witness["original_assets_published"])

if __name__=="__main__":
    unittest.main()
