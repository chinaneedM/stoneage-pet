"""Replay the bounded Mera documentary reference and remaining historical cohort."""
import hashlib
import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def load(p):
    raw=(ROOT/p["path"]).read_bytes()
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==p["blob"]
    return json.loads(raw)
def main():
    r=json.loads((ROOT/"evidence/asset-comparison/HF46-mera-task-reference-r1.json").read_bytes())
    pl,old,cw=[load(r[k]) for k in ("plan","prior","crosswalk")]
    assert [s["forum_id"] for s in r["sources"]]==["4630","4352","5284"]
    for s,p in zip(r["sources"],pl["sources"]):
        assert s["url"]==p["url"] and s["sha256"]==p["sha256"] and s["bytes"]==p["bytes"]
        assert s["preflight_pet_paths"]==s["preflight_governance_paths"]==[]
        assert all(len(a["line_sha256"])==64 for a in s["anchors"])
    assert [[a["line"] for a in s["anchors"]] for s in r["sources"]]==[[18,20,30],[42,68],[49,65,80,82,84,87,88,89,90,91,92]]
    x=r["rows"][0]
    q=next(y for y in old["residual"] if y["template_id"]==1140)
    assert x["template_id"]==1140 and x["row_sha256"]==q["row_sha256"]==cw["mera"]["row_sha256"]
    assert x["source_elements"]==cw["mera"]["elements"]==[100,0,0,0]
    assert x["operator_route"]==cw["mera"]["operator_route"] and x["reported_reward_level"]==1
    assert not x["official_acquisition_verified"] and not x["official_deployment_verified"]
    assert r["residual"]==[y for y in old["residual"] if y["template_id"]!=1140]
    assert r["role_candidates"]==[y for y in old["role_candidates"] if y["template_id"]!=1140]
    assert {1045,1145}<={y["template_id"] for y in r["role_candidates"]}
    assert len(r["residual"])==21 and len(r["role_candidates"])==7
    assert r["summary"]==dict(historical_cohort=102,prior_links=80,additional_links=1,cumulative_links=81,residual=21,special_role_candidates=7,other_residual=14,new_distinct_url_receipts=3,new_independent_primary_sources=0,official_closures=0)
    assert not r["original_assets_published"] and not r["execution"]["artifact_zip_independently_verified"]
    print("PET_HF46_MERA_TASK_REFERENCE_PASS")
if __name__=="__main__":
    main()
