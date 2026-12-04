"""Exact earlier-client portrait byte references; never resolve native selector."""
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PINS = {
    "cn50": ("PET-HIGH-FIRST-CN50-NATIVE-SPR-ALBUM-R1.json", "98fea71c051dfa887b91154a8a72d17c67b57744"),
    "cn85": ("PET-HIGH-FIRST-124-CN85-NATIVE-ALBUM-R1.json", "17a42f4de1d9e508b580c88de70bb012d7e03c9b"),
    "crosswalk": ("PET-CN50-CN85-NATIVE-NAME-CROSSWALK-R1.json", "74c0c112fed4597ee8135228625b7c3fea81a245"),
}

def build(archive):
    docs = {}
    for key, (filename, expected) in PINS.items():
        raw = (archive / "research/pets" / filename).read_bytes()
        assert hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest() == expected, filename
        docs[key] = json.loads(raw)
    def source(key, pointer):
        filename, digest = PINS[key]
        return {"repository":"chinaneedM/stoneage-rebuild","path":"research/pets/"+filename,
                "blob":digest,"pointer":pointer}
    old = {r["ordinal"]:(i,r) for i,r in enumerate(docs["cn50"]["records"])}
    native = docs["cn85"]["analysis"]
    a,b = native["programs"]
    assert native["table_full_span_equal"] and a["entries"] == b["entries"]
    rows = []
    for i,r in enumerate(native["resource_links"]["rows"]):
        candidates = r["face_map_number_candidates"]
        length_errors = [j for j,c in enumerate(candidates) if c["rd_size_field"] != c["size"]]
        if len(candidates) == 1 and not length_errors:
            continue
        o = r["ordinal"]
        j, earlier = old[o]
        cross = docs["crosswalk"]["rows"][o]
        assert cross["exact_same_ordinal"] and earlier["compiled_name"] == r["compiled_label"]
        assert all(cross["cn50"][k] == cross["cn85_same_ordinal"][k] == r[k] for k in ("ordinal","slot","face"))
        assert cross["cn50"]["name"] == cross["cn85_same_ordinal"]["name"] == r["compiled_label"]
        assert all(a["entries"][o][k] == r[k] for k in ("ordinal","slot","face","compiled_label"))
        matches = [k for k,c in enumerate(candidates) if c["rd_sha256"] == earlier["portrait_lookup_rd_sha256"]]
        rows.append({"name":r["compiled_label"],"ordinal":o,"slot":r["slot"],"face":r["face"],
                     "cn50":source("cn50",["records",j]),"cn85":source("cn85",["analysis","resource_links","rows",i]),
                     "crosswalk":source("crosswalk",["rows",o]),"earlier_rd_sha256":earlier["portrait_lookup_rd_sha256"],
                     "candidate_count":len(candidates),"exact_candidate_indices":matches,
                     "length_discrepancy_indices":length_errors,
                     "candidates":[{k:c[k] for k in ("adrn_index","rd_sha256","size","rd_size_field")} for c in candidates],
                     "qualification":"EXACT_EARLIER_RD_BYTES_NOT_CN85_RUNTIME_SELECTION",
                     "runtime_selected_candidate":None,"original_portrait_verified":False})
    assert {r["ordinal"] for r in rows} == {108,139,140,141,142} and len(rows)==5
    for r in rows:
        assert r["exact_candidate_indices"] == ([0] if r["ordinal"]==108 else [1])
        assert r["length_discrepancy_indices"] == ([0] if r["ordinal"]==108 else [])
    return rows

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive", type=Path, default=ROOT/"governance")
    p.add_argument("--ordinal",type=int)
    p.add_argument("--verify",action="store_true")
    args=p.parse_args()
    rows=build(args.archive)
    if args.verify:
        print("PET_CN85_PORTRAIT_EXCEPTIONS_PASS 5 exact earlier byte references; no native selector")
    else:
        print(json.dumps({"official_closures":0,"results":[r for r in rows if args.ordinal is None or r["ordinal"]==args.ordinal]},ensure_ascii=False,indent=2))

if __name__ == "__main__":
    main()
