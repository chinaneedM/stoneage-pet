"""Verify bounded R124 contextual task-role crosswalk; no live deployment claim."""
import hashlib
import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
GOV=ROOT/"governance"
def main():
    o=json.loads((ROOT/"evidence/asset-comparison/R124-zoo-pig-ammy-task-role-context-r1.json").read_bytes())
    for root,pins in ((GOV,o["governance_pins"]),(ROOT,o["pet_pins"])):
        for path,sha in pins.items():
            raw=(root/path).read_bytes()
            assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==sha,path
    master={r["template_id"]:r for r in json.loads((GOV/"research/pets/PET-HIGH-FIRST-15-TW75-MASTER-FIELD-CATALOG-R1.json").read_bytes())["pet_flag_1_field_projections"]}
    selected={r["template_id"]:r for r in json.loads((GOV/"research/pets/PET-HIGH-FIRST-76-SELECTED-MASTER-FIELDS-R1.json").read_bytes())["rows"]}
    roles={r["template_id"]:r for r in json.loads((ROOT/"evidence/asset-comparison/R124-reverse-remaining-role-cohort-r1.json").read_bytes())["rows"]}
    zoo=(ROOT/"evidence/asset-comparison/HF46-zoo-return-854-context-r1.json").read_text()
    collision=json.loads((ROOT/"evidence/asset-comparison/HF96-joint-birth-collision-support-r1.json").read_bytes())["rows"]
    pair=next(r for r in collision if {r["left"],r["right"]}=={730,905})
    assert pair["grade"]=="MARGINAL_DISJOINT"
    assert [r["template_id"] for r in o["rows"]]==[730,905,961]
    for r in o["rows"]:
        i=r["template_id"];m=master[i];s=selected[i]
        assert all(r[k]==m[k] for k in ("name","graphic","row_sha256","base","initnum","elements","skill_slots"))
        assert r["positive_routes"]==s["positive_route_count"]==0
        assert r["reward_instance_id"]==s["saved_reward_instance_id"] is None
        assert r["selected_table_grade"]==s["selected_table_grade"]=="EXACT_SHARED_TEMPLATE_ROW"
        assert r["prior_reverse_role"]==(roles[i]["role"] if i in roles else None)
        assert not any(r[k] for k in ("official_identity_verified","official_acquisition_verified","field_transfer_allowed"))
    assert master[730]["graphic"]==master[905]["graphic"]==100825
    assert master[730]["base"]==master[905]["base"] and master[730]["initnum"]==27 and master[905]["initnum"]==20
    assert master[961]["graphic"]==101280
    src={x["id"]:x for x in o["sources"]}
    assert len(src)==6
    assert all(x["url"] in zoo for x in src.values() if x.get("prior_reuse"))
    assert sum(x.get("prior_reuse",False) for x in src.values())==3
    assert src["ZOO2003APR"]["ordinary_reward_rejected_for_task"] is True
    assert src["AMMY2003"]["capture_status"]==["NO","NO","NO","YES"]
    assert src["AMMY40"]["stage_roles"]==["DEFEAT","DEFEAT","DEFEAT","CAPTURE"]
    assert src["AMMY2005"]["reported_level"]==79 and src["AMMY2005"]["access"].startswith("INDEX_ONLY")
    assert [x["template_id"] for x in o["context"]]==[905,961] and all(x["identity_gap_remains"] for x in o["context"])
    assert all(set(x["source_ids"])<=src.keys() for x in o["context"])
    assert o["summary"]==dict(contextual_roles=2,reused_source_urls=3,direct_rendered_source_urls=5,index_only_source_urls=1,verified_same_deployment_templates=0,new_verified_independent_sources=0,official_closures=0,reverse_gap_remaining=42)
    assert o["original_assets_published"] is False
    print("PET_R124_ZOO_PIG_AMMY_CONTEXT_PASS two contextual roles; zero closures")
if __name__=="__main__":
    main()
