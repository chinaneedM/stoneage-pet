"""Replay HF46 snake variant documentary scope against pinned prior and plan."""
import hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def load(p):
    raw=(ROOT/p["path"]).read_bytes()
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==p["blob"]
    return json.loads(raw)
def main():
    r=json.loads((ROOT/"evidence/asset-comparison/HF46-snake-variant-reference-r1.json").read_bytes())
    old,plan=load(r["prior"]),load(r["plan"])
    assert r["master"]==plan["master"] and r["variants"]==plan["variants"]
    assert [s["forum_id"] for s in r["sources"]]==["178","4571"]
    for s,p in zip(r["sources"],plan["sources"]):
        assert s["url"]==p["url"] and s["preflight_pet_paths"]==s["preflight_governance_paths"]==[]
        assert all(len(a["line_sha256"])==64 for a in s["anchors"])
    assert [[a["line"] for a in s["anchors"]] for s in r["sources"]]==[[0,12,17,18,19,20,22,64],[0,12,17,18,20,25,26,27,94]]
    row=r["rows"][0]
    for k,v in plan["rows"][0].items(): assert row[k]==v
    assert row["template_id"]==135 and row["elements"]==[90,10,0,0] and row["catalogue_number"]==382
    assert row["skill_slot_capacity"]==7 and row["source_skill_ids"]==[1,2]
    assert len(row["reported_acquisition"])==2 and not row["official_acquisition_verified"] and not row["official_deployment_verified"]
    for c,p in zip(r["negative_controls"],plan["rows"][1:]):
        assert all(c[k]==v for k,v in p.items())
    assert r["negative_controls"][2]["elements"]==[30,70,0,0]
    assert r["residual"]==[x for x in old["residual"] if x["template_id"]!=135]
    assert r["role_candidates"]==old["role_candidates"]
    assert 136 in {x["template_id"] for x in r["residual"]}
    assert r["summary"]==dict(historical_cohort=102,prior_links=81,additional_links=1,cumulative_links=82,residual=20,special_role_candidates=7,other_residual=13,new_distinct_url_receipts=2,new_independent_primary_sources=0,official_closures=0)
    assert not r["original_assets_published"] and not r["execution"]["artifact_zip_independently_verified"]
    print("PET_HF46_SNAKE_VARIANT_REFERENCE_PASS")
if __name__=="__main__":
    main()
