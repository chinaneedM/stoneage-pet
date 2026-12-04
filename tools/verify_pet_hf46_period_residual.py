"""Verify exact historical acquisition references and residual queue."""
import hashlib
import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def load(path,blob):
    raw=path.read_bytes()
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==blob,path
    return json.loads(raw)
def main():
    r=json.loads((ROOT/"evidence/asset-comparison/HF46-acquisition-period-residual-r1.json").read_bytes())
    gap=load(ROOT/"governance"/r["gap"]["path"],r["gap"]["blob"])
    cohort={x["template_id"]:x for x in gap["rows"] if x["gap_state"]=="NO_QUALIFIED_ACQUISITION_REFERENCE_IN_THIS_BATCH"}
    prior={x["template_id"] for path,blob in r["prior_pins"].items() for x in load(ROOT/path,blob)["rows"]}
    assert len(cohort)==102 and len(prior)==62 and prior<=cohort.keys()
    p,s=[load(ROOT/path,blob) for path,blob in r["source_pins"].items()]
    rows=[]
    def add(c,path,pointer,claim):
        t=c["template_id"]
        g=cohort[t]
        assert t not in prior and g["row_sha256"]==c.get("row_sha256",c.get("source_row_sha256"))
        rows.append(dict(template_id=t,name=g["name"],row_sha256=g["row_sha256"],path=path,pointer=pointer,claim=claim,official_acquisition_verified=False))
    a=p["advertised_acquisition"][1]
    assert a["name"]==p["panels"][1]["name"] and a["actual_grant_verified"] is False
    add(p["panels"][1]["taiwan_candidate"],"evidence/source-screen/CN85-2012-panda-honor-panels.json",["advertised_acquisition",1],dict(venue=a["venue"],point_price=a["point_price"],actual_grant_verified=False))
    for i,x in enumerate(s["legacy_rows"]):
        assert x["collection_claim"]["award_verified"] is False and x["collection_claim"]["count_per_pet_verified"] is False
        add(x["candidate_reference"],"evidence/source-screen/TW-CN-sheep-year-and-honor-shop.json",["legacy_rows",i],x["collection_claim"])
    assert rows==r["rows"] and len(rows)==5
    seen=prior|{x["template_id"] for x in rows}
    residual=[dict(template_id=x["template_id"],name=x["name"],row_sha256=x["row_sha256"],selected_table_status=x["selected_table"]["status"],later_comparison_status=x["later_comparison"]["status"],later_positive_reference_count=x["later_comparison"]["positive_reference_count"]) for x in cohort.values() if x["template_id"] not in seen]
    assert residual==r["residual"] and len(residual)==35 and len(seen)==67
    assert r["summary"]==dict(historical_cohort=102,prior_links=62,additional_links=5,cumulative_links=67,residual=35,official_closures=0,new_independent_sources=0)
    assert r["original_assets_published"] is False
    print("PET_HF46_PERIOD_RESIDUAL_PASS")
if __name__=="__main__":
    main()
