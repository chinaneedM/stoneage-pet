"""Verify bounded HF46 acquisition-reference index against pinned sources."""
import hashlib
import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def load(path,blob):
    raw=path.read_bytes()
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==blob,path
    return json.loads(raw)
def main():
    r=json.loads((ROOT/"evidence/asset-comparison/HF46-acquisition-reference-family-01-09.json").read_bytes())
    gap=load(ROOT/"governance"/r["gap"]["path"],r["gap"]["blob"])
    gaps={x["template_id"]:x for x in gap["rows"] if x["gap_state"]=="NO_QUALIFIED_ACQUISITION_REFERENCE_IN_THIS_BATCH"}
    assert len(gaps)==102
    prior={x["template_id"] for path,blob in r["prior_pins"].items() for x in load(ROOT/path,blob)["rows"]}
    assert len(prior)==12
    rows,old=[],[]
    for path,blob in r["source_pins"].items():
        d=load(ROOT/path,blob)
        for i,x in enumerate(d["rows"]):
            for j,c in enumerate(x["candidate_comparisons"]):
                g=gaps.get(c["template_id"])
                if not g or g["row_sha256"]!=c["row_sha256"] or not x.get("reported_level1_acquisition_context"):
                    continue
                record=dict(template_id=g["template_id"],name=g["name"],row_sha256=g["row_sha256"],path=path,row_index=i,candidate_index=j,reported_acquisition=x["reported_level1_acquisition_context"],reported_habitat=x.get("reported_habitat"),official_acquisition_verified=False)
                (old if g["template_id"] in prior else rows).append(record)
    assert rows==r["rows"] and old==r["previously_linked"]
    assert len({x["template_id"] for x in rows+old})==8
    s=r["summary"]
    assert len(rows)==s["additional_reference_links"]==6 and len(old)==s["previous_special_skill_links"]==2
    assert len(r["source_pins"])==s["families_screened"]==9
    assert s["official_closures"]==s["new_independent_sources"]==0
    assert r["original_assets_published"] is False
    print("PET_HF46_ACQUISITION_FAMILY_01_09_PASS",len(rows))
if __name__=="__main__":
    main()
