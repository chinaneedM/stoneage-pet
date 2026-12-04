"""Replay HF46 adjacent historical catalogue reference scope."""
import hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def load(p):
    raw=(ROOT/p["path"]).read_bytes()
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==p["blob"]
    return json.loads(raw)
def main():
    r=json.loads((ROOT/"evidence/asset-comparison/HF46-adjacent-2004-catalogue-reference-r1.json").read_bytes())
    old,plan=load(r["prior"]),load(r["plan"])
    assert r["master"]==plan["master"]
    assert [s["forum_id"] for s in r["sources"]]==["176","177","179"]
    for s,p in zip(r["sources"],plan["sources"]):
        assert s["url"]==p["url"] and s["preflight_pet_paths"]==s["preflight_governance_paths"]==[]
        assert all(len(a["line_sha256"])==64 for a in s["anchors"])
        assert [a["line"] for a in s["anchors"]]==[0,12,17,18,19,20,22,64]
    row=r["rows"][0]
    for k,v in next(x for x in plan["rows"] if x["template_id"]==136).items(): assert row[k]==v
    assert row["template_id"]==136 and row["elements"]==[0,0,90,10] and row["catalogue_number"]==381
    assert row["skill_slot_capacity"]==7 and row["source_skill_ids"]==[1,2]
    assert row["source_ids"]==["179"] and len(row["reported_acquisition"])==2 and not row["official_acquisition_verified"] and not row["official_deployment_verified"]
    assert [x["source_id"] for x in r["context_only"]]==["176","177"]
    assert all(x["no_template_assignment"] for x in r["context_only"])
    assert r["residual"]==[x for x in old["residual"] if x["template_id"]!=136]
    assert r["role_candidates"]==old["role_candidates"]
    assert r["summary"]==dict(historical_cohort=102,prior_links=82,additional_links=1,cumulative_links=83,residual=19,special_role_candidates=7,other_residual=12,new_distinct_url_receipts=3,new_independent_primary_sources=0,official_closures=0)
    assert not r["original_assets_published"] and not r["execution"]["artifact_zip_independently_verified"]
    print("PET_HF46_ADJACENT_2004_CATALOGUE_REFERENCE_PASS")
if __name__=="__main__":
    main()
