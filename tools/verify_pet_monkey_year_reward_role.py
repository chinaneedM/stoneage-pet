"""Verify source-scoped monkey-year reward references; not a native quest replay."""
import hashlib
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
def load(root,path,digest):
    raw=(root/path).read_bytes()
    assert hashlib.sha1(f"blob {len(raw)}\0".encode()+raw).hexdigest()==digest,path
    return json.loads(raw)
def at(obj,keys):
    for k in keys:
        obj=obj[k]
    return obj
def main():
    r=load(ROOT,"evidence/source-screen/TW2015-monkey-year-reward-role.json","4d93e768bcbc76cbe4d7c9556782f550c4f696d7")
    d={k:load(ROOT if p["repository"]=="chinaneedM/stoneage-pet" else ROOT/"governance",p["path"],p["blob"]) for k,p in r["pins"].items()}
    source=at(d["prior"],r["source"]["prior_pointer"])
    assert all(r["source"][k]==v for k,v in source.items())
    assert r["source"]["direct_open_status"]=="ALL_THREE_INACCESSIBLE"
    assert len(r["rows"])==4
    assert [x["template_id"] for x in r["rows"]]==[165,166,167,168]
    for x in r["rows"]:
        c=at(d["catalogue"],x["catalogue_pointer"])
        g=at(d["gap"],x["gap_pointer"])
        s=at(d["selected"],x["selected_pointer"])
        m=c["candidate_comparisons"][0]
        assert c["name"]==g["name"]==x["name"]
        assert m["template_id"]==g["template_id"]==s["template_id"]==x["template_id"]
        assert m["row_sha256"]==g["row_sha256"]==s["row_sha256"]==x["template_sha256"]
        assert c["reported_acquisition_context"]["quest"]==x["reported_quest"]=="勇闖怪物島II"
        assert s["positive_route_count"]==g["selected_positive_route_count"]==x["saved_positive_route_count"]==0
        assert len(g["quest_reward_exact_row_indices"])==x["saved_exact_quest_reward_count"]==0
        assert s["saved_reward_instance_id"] is None
        assert not x["official_acquisition_verified"] and not g["official_acquisition_verified"]
    q=r["reported_reward_context"]
    assert not q["random_selection_verified"] and not q["reward_box_verified"] and not q["actual_grant_verified"]
    assert all(q[k] is None for k in ("exact_monkey_variant_selection","probability","native_reward_item_id"))
    assert r["summary"]=={"existing_source_reused":1,"new_independent_sources":0,"existing_catalogue_template_links":4,"saved_positive_route_templates":0,"saved_exact_reward_templates":0,"official_closures":0}
    assert r["original_assets_published"] is False
    print("PET_MONKEY_YEAR_REWARD_ROLE_PASS 4 existing catalogue links; 1 reused indexed witness; no official closure")
if __name__=="__main__":
    main()
