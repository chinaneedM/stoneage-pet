"""Verify a pinned HF46 acquisition-reference batch."""
import argparse
import hashlib
import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def load(path,blob):
    raw=path.read_bytes()
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==blob,path
    return json.loads(raw)
def verify(path):
    r=json.loads(path.read_bytes())
    assert r["schema"]=="stoneage.pet.hf46_acquisition_reference_batch.r1"
    gap=load(ROOT/"governance"/r["gap"]["path"],r["gap"]["blob"])
    gaps={x["template_id"]:x for x in gap["rows"] if x["gap_state"]=="NO_QUALIFIED_ACQUISITION_REFERENCE_IN_THIS_BATCH"}
    seen={x["template_id"] for path,blob in r["prior_pins"].items() for x in load(ROOT/path,blob)["rows"]}
    assert seen<=gaps.keys()
    prior_count=len(seen)
    rows,old,blank=[],[],[]
    for path,blob in r["source_pins"].items():
        d=load(ROOT/path,blob)
        for i,x in enumerate(d["rows"]):
            field="master_exact_label_candidates" if "master_exact_label_candidates" in x else "candidate_comparisons"
            for c in x.get(field,[]):
                g=gaps.get(c["template_id"])
                if not g or g["row_sha256"]!=c["row_sha256"]:
                    continue
                acq=x.get("reported_level1_acquisition_context",x.get("reported_acquisition_context",x.get("reported_acquisition")))
                record=dict(template_id=g["template_id"],name=g["name"],path=path,row_index=i,reported_acquisition=acq,official_acquisition_verified=False)
                if not acq:
                    blank.append(record)
                elif g["template_id"] in seen:
                    old.append(record)
                else:
                    rows.append(record)
                    seen.add(g["template_id"])
    assert rows==r["rows"] and old==r["previously_linked"] and blank==r["blank_acquisition_matches"]
    s=r["summary"]
    assert s==dict(historical_cohort=len(gaps),source_files_screened=len(r["source_pins"]),prior_unique_links=prior_count,exact_reference_matches=len(rows)+len(old),additional_reference_links=len(rows),previously_linked_matches=len(old),blank_acquisition_matches=len(blank),cumulative_unique_links=len(seen),new_independent_sources=0,official_closures=0)
    assert r["original_assets_published"] is False
    print("PET_HF46_ACQUISITION_BATCH_PASS",len(rows),len(seen))
if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("receipt",type=Path)
    verify(p.parse_args().receipt)
