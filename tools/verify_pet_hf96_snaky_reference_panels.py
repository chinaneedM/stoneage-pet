"""Replay indexed 2004 reference panels; not direct-source or official verification."""
import hashlib
import json
import sys
from itertools import product
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
GOV=ROOT/"governance"
def main():
    o=json.loads((ROOT/"evidence/asset-comparison/HF96-snaky-135-993-reference-panel-crosscheck-r1.json").read_bytes())
    for root,pins in ((GOV,o["governance_pins"]),(ROOT,o["pet_pins"])):
        for path,sha in pins.items():
            raw=(root/path).read_bytes()
            assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==sha,path
    prior=json.loads((ROOT/"evidence/asset-comparison/HF46-snake-variant-reference-r1.json").read_bytes())
    s=o["source"]
    q=prior["sources"][0]
    assert (s["url"],s["display_date"],s["previous_body_sha256"])==(q["url"],q["display_date"],q["sha256"])
    assert s["current_access"]=="SEARCH_INDEX_ONLY_DIRECT_OPEN_UNAVAILABLE" and s["rebirth_status"] is None
    assert s["elements"]==prior["rows"][0]["elements"]==[90,10,0,0]
    assert s["catalogue_number"]==prior["rows"][0]["catalogue_number"]==382
    sys.path.insert(0,str(GOV))
    from tools.stoneage_pet_detail30_base_panel import project_pet_source_base_panel
    master={r["template_id"]:r for r in json.loads((GOV/"research/pets/PET-HIGH-FIRST-15-TW75-MASTER-FIELD-CATALOG-R1.json").read_bytes())["pet_flag_1_field_projections"]}
    pairs=json.loads((ROOT/"evidence/asset-comparison/HF96-joint-birth-collision-support-r1.json").read_bytes())["rows"]
    pair=next(p for p in pairs if [p["left"],p["right"]]==[135,993])
    assert pair["grade"]=="JOINT_ONLY_DISJOINT"
    panels=o["panels"]
    assert len(panels)==5
    assert [sum(p[k] for p in panels)/5 for k in range(4)]==o["arithmetic_mean"]
    assert all(a!=b for a,b in zip(o["arithmetic_mean"],s["printed_average"]))
    offsets=tuple(product(range(-2,3),repeat=4))
    allocations=[(a,b,c,10-a-b-c) for a in range(11) for b in range(11-a) for c in range(11-a-b)]
    vectors={tuple(x+y for x,y in zip(a,b)) for a in offsets for b in allocations}
    assert len(vectors)==14270
    supports=[]
    for e in o["models"]:
        m=master[e["template_id"]]
        assert all(m[k]==e[k] for k in ("row_sha256","elements","graphic"))
        assert all(2<=x<=253 for x in m["base"])
        z=set()
        for v in vectors:
            p=project_pet_source_base_panel(tuple(m["initnum"]*(x+y) for x,y in zip(m["base"],v)))
            z.add((p.max_hp,p.attack,p.defense,p.quick))
        assert len(z)==e["distinct_panels"]
        assert [tuple(p) in z for p in panels]==e["panel_matches"]
        supports.append(z)
    assert not supports[0]&supports[1]
    assert [sum(tuple(p) in z for p in panels) for z in supports]==[5,0]
    assert o["summary"]==dict(reference_rows=5,compatible_135=5,compatible_993=0,new_independent_sources=0,new_verified_observed_specimens=0,official_closures=0)
    assert o["original_assets_published"] is False
    print("PET_HF96_SNAKY_REFERENCE_PASS 5/5 vs 0/5; index only")
if __name__=="__main__":
    main()
