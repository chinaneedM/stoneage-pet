"""Verify human-task contextual crosswalk against exact prior source receipts."""
import hashlib
import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
GOV=ROOT/"governance"
def main():
    o=json.loads((ROOT/"evidence/asset-comparison/R124-lei-zhu-jian-qiao-long-task-stage-context-r1.json").read_bytes())
    for root,pins in ((GOV,o["governance_pins"]),(ROOT,o["pet_pins"])):
        for path,sha in pins.items():
            raw=(root/path).read_bytes()
            assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==sha,path
    master={r["template_id"]:r for r in json.loads((GOV/"research/pets/PET-HIGH-FIRST-15-TW75-MASTER-FIELD-CATALOG-R1.json").read_bytes())["pet_flag_1_field_projections"]}
    s=json.loads((GOV/"research/pets/PET-HIGH-FIRST-76-SELECTED-MASTER-FIELDS-R1.json").read_bytes())
    selected={r["template_id"]:r for r in s["rows"]}
    skills={r["skill_id"]:r["name"] for r in s["configured_skill_definitions"]}
    maps={r["floor"]:r for r in json.loads((GOV/"research/pets/PET-HIGH-FIRST-18-COMPARISON-MAP-HEADERS-R1.json").read_bytes())["rows"]}
    prior={r["template_id"]:r for r in json.loads((ROOT/"evidence/asset-comparison/R124-reverse-remaining-role-cohort-r1.json").read_bytes())["rows"]}
    old=json.loads((ROOT/"evidence/asset-comparison/R124-zoo-pig-ammy-task-role-context-r1.json").read_bytes())
    assert {x["url"] for x in o["sources"]}<={x["url"] for x in old["sources"]}
    assert [r["template_id"] for r in o["rows"]]==[953,962]
    for r in o["rows"]:
        i=r["template_id"];m=master[i];s=selected[i];p=prior[i]
        assert all(r[k]==m[k] for k in ("name","graphic","row_sha256","elements","base","initnum"))
        assert r["configured_skills"]==[dict(id=x["skill_id"],name=skills[x["skill_id"]]) for x in s["configured_skill_slots"]]
        assert r["encounter"]==p["encounter"] and p["role"]=="SAVED_ENCOUNTER_REFERENCE"
        assert r["route_count"]==s["positive_route_count"]==len(r["encounter"]["routes"])
        assert r["saved_reward_instance_id"]==s["saved_reward_instance_id"] is None
        assert len(r["encounter"]["instances"])==1 and r["encounter"]["instances"][0]["level"]==[79,79]
        assert r["encounter"]["instances"][0]["pet_flag"]==1
        floors=list(dict.fromkeys(x["floor"] for x in r["encounter"]["areas"]))
        assert r["comparison_map_headers"]==[maps[f] for f in floors]
        assert all(m["status"]=="UNIQUE_HEADER" for m in r["comparison_map_headers"])
        assert not any(r[k] for k in ("official_identity_verified","official_acquisition_verified","field_transfer_allowed"))
    assert [x["route_count"] for x in o["rows"]]==[1,3]
    assert [x["comparison_map_headers"][0]["floor"] for x in o["rows"]]==[31704,300]
    assert [x["reported_fee"] for x in o["sources"]]==[100000,20000]
    assert o["sources"][1]["reported_later_multiple_capture_closed"] is True
    assert o["summary"]==dict(contextual_roles=2,reused_source_urls=2,new_source_urls=0,saved_route_count=4,saved_level79_instances=2,unique_comparison_map_headers=2,official_closures=0,reverse_gap_remaining=42)
    assert o["original_assets_published"] is False
    print("PET_R124_HUMAN_TASK_STAGE_CONTEXT_PASS; 4 routes; 0 official closures")
if __name__=="__main__":
    main()
