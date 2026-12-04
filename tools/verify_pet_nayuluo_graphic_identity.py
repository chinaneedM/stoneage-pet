"""Replay cross-label birth compatibility without merging identities."""
import hashlib
import json
import sys
from collections import Counter
from itertools import product
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
GOV=ROOT/"governance"
def load(path,blob):
    raw=path.read_bytes()
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==blob,path
    return raw
def main():
    r=json.loads((ROOT/"evidence/asset-comparison/TW-nayuluo-graphic-identity-boundary.json").read_bytes())
    for path,blob in r["governance_pins"].items():
        load(GOV/path,blob)
    c=json.loads(load(ROOT/r["catalogue"]["path"],r["catalogue"]["blob"]))
    g=json.loads((GOV/"research/pets/PET-HIGH-FIRST-46-ACQUISITION-GAP-MATRIX-R1.json").read_bytes())
    m=json.loads((GOV/"research/pets/PET-HIGH-FIRST-15-TW75-MASTER-FIELD-CATALOG-R1.json").read_bytes())
    cap=json.loads((GOV/"research/pets/PET-HIGH-FIRST-20-CAPSULE-AND-GALLERY-R1.json").read_bytes())
    missing=[x for x in g["rows"] if x["selected_table"]["status"]=="NO_SAME_ID"]
    assert len(missing)==1 and missing[0]["template_id"]==1187
    assert missing[0]["alternate_table"]["status"]=="NO_SAME_ID"
    assert missing[0]["selected_positive_route_count"]==0 and not missing[0]["quest_reward_exact_row_indices"]
    assert missing[0]["capsule_refs"]==[{"row_index":3,"acquisition":"第二重抽奖"}]
    assert cap["rows"][3]["master"][0]["row_sha256"]==missing[0]["row_sha256"]
    assert not cap["rows"][3]["official_award_verified"]
    sys.path.insert(0,str(GOV))
    from tools.stoneage_pet_growth_model import project_pet_birth
    from tools.stoneage_pet_detail30_base_panel import project_pet_source_base_panel
    rolls=[tuple([0]*a+[1]*b+[2]*d+[3]*(10-a-b-d)) for a in range(11) for b in range(11-a) for d in range(11-a-b)]
    assert len(rolls)==286
    counters=[]
    for e in r["models"]:
        a=next(x for x in m["pet_flag_1_field_projections"] if x["template_id"]==e["template_id"])
        assert a["base"]==e["base"] and a["initnum"]==e["initnum"] and a["graphic"]==e["graphic"]
        assert set(a["tw85_native_graphic_names"].values())=={e["other_native_name"]}
        cnt=Counter()
        for offsets in product(range(-2,3),repeat=4):
            for roll in rolls:
                b=project_pet_birth(template_base=e["base"],init_num=e["initnum"],lvup_point=0,level=1,offsets=offsets,birth_rolls=roll)
                p=project_pet_source_base_panel(b.internal_stats)
                cnt[(p.max_hp,p.attack,p.defense,p.quick)]+=1
        assert sum(cnt.values())==178750 and len(cnt)==e["distinct_panels"]
        counters.append(cnt)
    for i,(row,e) in enumerate(zip(c["rows"],r["rows"])):
        assert row["name"]==e["name"]
        assert {x["face"] for x in row["cn_compiled_positions"]+row["tw_compiled_positions"]}=={e["portrait_alias"]}
        eligible=[s for s in row["samples"] if s["rebirth"]==0 and s["level"]==1]
        matches=[sum(bool(k[tuple(s["panel"])]) for s in eligible) for k in counters]
        both=sum(all(k[tuple(s["panel"])] for k in counters) for s in eligible)
        assert len(eligible)==e["eligible"] and matches==[e["match_1186"],e["match_1187"]] and both==e["both"]
        if i<2:
            assert all(counters[i][tuple(s["panel"])]==s["conditional_matches"] for s in eligible)
        else:
            assert not row["candidate_comparisons"]
    assert len(c["rows"])==len(r["rows"])==4
    assert len({x["portrait_alias"] for x in r["rows"]})==4
    assert sum(x["eligible"] for x in r["rows"])==r["summary"]["eligible"]==75
    assert r["summary"]["compositions"]==2*178750
    assert all(r["summary"][k]==0 for k in ("independent_new_sources","new_observations","official_closures"))
    assert r["original_assets_published"] is False
    print("PET_NAYULUO_IDENTITY_BOUNDARY_PASS")
if __name__=="__main__":
    main()
