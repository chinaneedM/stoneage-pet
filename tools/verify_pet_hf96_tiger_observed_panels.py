"""Independently replay five tiger catalogue pages against HF96 related templates."""
import hashlib
import json
import sys
from itertools import product
from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]
GOV = ROOT / "governance"
def pinned(root, path, sha):
    raw = (root / path).read_bytes()
    assert hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == sha, path
    return raw

def main():
    o = json.loads((ROOT / "evidence/asset-comparison/HF96-tiger-observed-panel-crosscheck-r1.json").read_bytes())
    for root, pins in ((GOV,o["governance_pins"]),(ROOT,o["pet_pins"])):
        for path, sha in pins.items():
            pinned(root,path,sha)
    sys.path.insert(0,str(GOV))
    from tools.stoneage_pet_detail30_base_panel import project_pet_source_base_panel
    master = {r["template_id"]:r for r in json.loads((GOV / "research/pets/PET-HIGH-FIRST-15-TW75-MASTER-FIELD-CATALOG-R1.json").read_bytes())["pet_flag_1_field_projections"]}
    cat = {r["web_id"]:r for r in json.loads((ROOT / "evidence/source-screen/TW-catalogue-16-tigers.json").read_bytes())["rows"]}
    collision = json.loads((ROOT / "evidence/asset-comparison/HF96-joint-birth-collision-support-r1.json").read_bytes())
    pairs = {frozenset((p["left"],p["right"])) for p in collision["rows"]}
    offsets = tuple(product(range(-2,3),repeat=4))
    allocations = [(a,b,c,10-a-b-c) for a in range(11) for b in range(11-a) for c in range(11-a-b)]
    vectors = {tuple(x+y for x,y in zip(a,b)) for a in offsets for b in allocations}
    assert len(vectors)==14270
    support={}
    for row in o["models"]:
        i = row["template_id"]
        m=master[i]
        assert m["row_sha256"]==row["row_sha256"] and all(2<=v<=253 for v in m["base"])
        z=set()
        for v in vectors:
            p=project_pet_source_base_panel(tuple(m["initnum"]*(x+y) for x,y in zip(m["base"],v)))
            z.add((p.max_hp,p.attack,p.defense,p.quick))
        assert len(z)==row["distinct_panels"]
        support[i]=z
    totals=Counter(dict(eligible=0,primary_matches=0,no_candidate=0,starter_compatible=0,new_observations=0,official_closures=0))
    expected={121:[161,191],122:[162,192],123:[163,193,524],124:[164,194],1000:[163,193,524]}
    assert [r["web_id"] for r in o["rows"]]==list(expected)
    for r in o["rows"]:
        x=cat[r["web_id"]]
        ids=expected[r["web_id"]]
        assert ids==r["candidate_ids"] and r["name"]==x["name"]
        assert all(frozenset((ids[i],ids[j])) in pairs for i in range(len(ids)) for j in range(i+1,len(ids)))
        primary=x["candidate_comparisons"][0]["template_id"]
        assert primary==r["primary"]
        counts=Counter()
        examples={}
        zero=0
        for z in x["sample_groups"]:
            if z["values"][:2]!=[0,1]:
                continue
            n=z["lines"][1]-z["lines"][0]+1
            p=z["values"][2:6]
            if not any(p):
                zero+=n
                continue
            key="+".join(str(i) for i in ids if tuple(p) in support[i]) or "NONE"
            counts[key]+=n
            examples.setdefault(key,dict(lines=z["lines"],panel=p))
        eligible=sum(counts.values())
        matches=sum(v for k,v in counts.items() if str(primary) in k.split("+"))
        assert matches==x["eligible_candidate_match_patterns"].get(str(primary),0)
        assert eligible-matches==x["eligible_candidate_match_patterns"].get("NONE",0)
        assert dict(counts)==r["counts"] and examples==r["examples"] and zero==r["excluded_zero"]
        assert eligible==r["eligible"] and matches==r["primary_matches"]
        totals.update(eligible=eligible,primary_matches=matches,no_candidate=counts["NONE"],starter_compatible=sum(v for k,v in counts.items() if str(ids[0]) in k.split("+")))
    assert dict(totals)==o["summary"] and o["original_assets_published"] is False
    print("PET_HF96_TIGER_OBSERVATIONS_PASS",dict(totals))

if __name__=="__main__":
    main()
