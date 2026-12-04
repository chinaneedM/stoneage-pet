"""Verify historical Molasi acquisition reference and nonqualifying context boundaries."""
import hashlib
import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def load(path,blob):
    raw=path.read_bytes()
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==blob,path
    return json.loads(raw)
def main():
    r=json.loads((ROOT/"evidence/asset-comparison/HF46-molasi-context-residual-r1.json").read_bytes())
    prev=load(ROOT/r["prior"]["path"],r["prior"]["blob"])
    docs={path:load(ROOT/"governance"/path,blob) for path,blob in r["governance_pins"].items()}
    x=r["rows"][0]
    q=next(y for y in prev["residual"] if y["template_id"]==908)
    section,i=x["pointer"]
    v=docs[x["path"]][section][i]
    assert v["template_id"]==x["template_id"]==908
    assert x["row_sha256"]==q["row_sha256"]==v["row_sha256"]
    assert v["kind"]==x["kind"]=="QUEST_INTERMEDIATE"
    assert v["master_elements"]==v["source_elements"]==[0,70,30,0]
    assert x["refs"]==v["refs"] and x["acquisition_summary"]==v["acquisition_summary"]
    assert not v["official_acquisition_verified"] and not x["official_acquisition_verified"] and not x["permanent_acquisition_verified"]
    assert r["residual"]==[y for y in prev["residual"] if y["template_id"]!=908]
    assert r["role_candidates"]==prev["role_candidates"]
    rest={y["template_id"]:y for y in r["residual"]}
    ids=set()
    for c in r["context_only"]:
        section,i=c["pointer"]
        v=docs[c["path"]][section][i]
        t=c["template_id"]
        assert t==v["template_id"] and t in rest and t not in ids
        ids.add(t)
        assert c["qualification"]==v["qualification"] and c["note"]==v["note"]
        assert c["retain_residual"] and not v["official_acquisition_verified"]
        if "row_sha256" in v:
            assert rest[t]["row_sha256"]==v["row_sha256"]
    assert ids=={131,132,1075,1076,797,809,822}
    assert len(rest)==22 and len(r["role_candidates"])==8
    assert r["summary"]==dict(historical_cohort=102,prior_links=79,additional_links=1,cumulative_links=80,residual=22,prior_special_role_candidates=8,other_residual=14,context_only_rows=7,new_independent_sources=0,official_closures=0)
    assert all(not x["prior_url_preflight_completed"] for x in r["unaccepted_search_leads"])
    assert r["original_assets_published"] is False
    print("PET_HF46_MOLASI_CONTEXT_RESIDUAL_PASS")
if __name__=="__main__":
    main()
