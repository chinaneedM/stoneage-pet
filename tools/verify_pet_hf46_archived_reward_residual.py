"""Verify HF46 archived reward references and remaining historical cohort."""
import hashlib
import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def load(path,blob):
    raw=path.read_bytes()
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==blob,path
    return json.loads(raw)
def main():
    r=json.loads((ROOT/"evidence/asset-comparison/HF46-acquisition-archived-reward-residual-r1.json").read_bytes())
    prev=load(ROOT/r["prior"]["path"],r["prior"]["blob"])
    old={x["template_id"]:x for x in prev["residual"]}
    docs={path:load(ROOT/"governance"/path,blob) for path,blob in r["source_pins"].items()}
    variants={x["template_id"]:x for x in docs["research/pets/PET-HIGH-FIRST-85-STARTER-VARIANT-ACQUISITION-R1.json"]["starter_variants"]}
    assert len(old)==35
    seen=set()
    for x in r["rows"]:
        t=x["template_id"]
        assert t in old and t not in seen
        seen.add(t)
        section,i=x["pointer"]
        v=docs[x["path"]][section][i]
        assert v["template_id"]==t and v["row_sha256"]==x["row_sha256"]==old[t]["row_sha256"]
        assert x["name"]==old[t]["name"] and v["official_acquisition_verified"] is False and x["official_acquisition_verified"] is False
        k=x["kind"]
        if k=="SAVED_TRAINER_SCRIPT_LITERAL":
            e=variants[t]
            assert v["category"]==k and e["row_sha256"]==v["row_sha256"]
            assert e["ordinary"]["template_id"]==t+30
            assert v["selected_instances"]==[dict(instance_id=t+2320,level=[1,1],pet_flag=1)]
            assert len(v["original_npc_candidates"])==3 and all(n["path"]=="npc/sa60/newbie/m_tiger" for n in v["original_npc_candidates"])
            assert x["detail"]==dict(selected_instances=v["selected_instances"],original_npc_candidates=v["original_npc_candidates"],ordinary_template_id=e["ordinary"]["template_id"],family_context=e["evidence"])
        elif k=="EXISTING_COMPATIBLE_DOCUMENTARY_REFERENCE":
            assert v["category"]==k and x["detail"]==v["prior_documentary_references"]
            assert all(w["ratio_matches"] for w in x["detail"]["witnesses"])
        elif k=="CONDITIONAL_ENCOUNTER_REFERENCE":
            assert v["kind"]=="WILD_CONDITIONAL" and x["detail"]==v["conditions"]
            assert v["master_elements"]==v["source_elements"]
        else:
            assert k=="DATED_EVENT_REWARD_REFERENCE" and v["master_elements"]==v["source_elements"]
            assert x["detail"]==v["acquisition"] and not v["acquisition"]["actual_transaction_log_verified"]
    assert seen=={161,162,163,164,90,96,55,56,993,994,1133}
    assert r["residual"]==[x for x in prev["residual"] if x["template_id"] not in seen]
    assert len(r["residual"])==24
    assert sum(x["kind"]=="SAVED_TRAINER_SCRIPT_LITERAL" for x in r["rows"])==4
    assert r["summary"]==dict(historical_cohort=102,prior_links=67,additional_links=11,saved_trainer_script_links=4,documentary_links=7,cumulative_links=78,residual=24,new_independent_sources=0,official_closures=0)
    assert r["original_assets_published"] is False
    print("PET_HF46_ARCHIVED_REWARD_RESIDUAL_PASS")
if __name__=="__main__":
    main()
