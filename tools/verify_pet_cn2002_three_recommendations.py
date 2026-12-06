"""Recheck prior recommendations against exact name candidate models."""
import hashlib
import itertools
import json
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
GOV=ROOT/"governance"
o=json.loads((ROOT/"evidence/asset-comparison/CN2002-three-recommended-panels-crosscheck.json").read_bytes())
def pin(path,sha):
    raw=path.read_bytes()
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+bytes(1)+raw).hexdigest()==sha,path
    return raw
for path,sha in o["pins"].items():
    pin(GOV/path,sha)
prior=json.loads(pin(ROOT/o["parent"]["path"],o["parent"]["blob"]))
sys.path.insert(0,str(GOV))
from tools.stoneage_pet_growth_model import project_pet_birth
from tools.stoneage_pet_detail30_base_panel import project_pet_source_base_panel
master=json.loads((GOV/"research/pets/PET-HIGH-FIRST-15-TW75-MASTER-FIELD-CATALOG-R1.json").read_bytes())["pet_flag_1_field_projections"]
birth={r["template_id"]:r for r in json.loads((GOV/"research/pets/PET-HIGH-FIRST-16-TW75-CONDITIONAL-BIRTH-GROWTH-R1.json").read_bytes())["rows"]}
alloc=[(i,j,k,10-i-j-k) for i in range(11) for j in range(11-i) for k in range(11-i-j)]
assert len(alloc)==286
cache={}
assert [g["name"] for g in o["groups"]]==["威威","奇宝","克克洛斯"]
for g in o["groups"]:
    r=g["source_row"]
    assert r==prior["rows"][g["source_row_index"]]
    assert r["name"]==g["name"] and r["panel_semantics"]=="AUTHOR_RECOMMENDED_FAVORABLE_PANEL_NOT_INDIVIDUAL_OBSERVATION"
    assert not g["official_identity_verified"]
    candidates=[m for m in master if m["name"]==g["traditional"]]
    assert [m["template_id"] for m in candidates]==[c["id"] for c in g["candidates"]]
    for c,m in zip(g["candidates"],candidates):
        assert (c["base"],c["init"],c["source_row_sha256"])==(m["base"],m["initnum"],m["row_sha256"])
        assert c["conditional_marginals"]==birth[c["id"]]["level1_unmodified_work_panel_marginal_ranges"]
        key=(tuple(c["base"]),c["init"],tuple(r["suggested_level1_panel"]))
        if key not in cache:
            hits=0
            vectors=set()
            for offsets in itertools.product(range(-2,3),repeat=4):
                for counts in alloc:
                    rolls=tuple(i for i,n in enumerate(counts) for _ in range(n))
                    core=project_pet_birth(template_base=c["base"],init_num=c["init"],lvup_point=4,level=1,offsets=offsets,birth_rolls=rolls)
                    panel=project_pet_source_base_panel(core.internal_stats)
                    if [panel.max_hp,panel.attack,panel.defense,panel.quick]==r["suggested_level1_panel"]:
                        hits+=1
                        vectors.add(core.internal_stats)
            cache[key]=(hits,len(vectors))
        assert cache[key]==(c["matching_compositions"],c["distinct_internal_vectors"])
assert len(cache)==3
assert o["summary"]==dict(reused_recommendations=3,new_observed_panels=0,candidate_rows=5,distinct_parameter_models=3,enumerated_compositions_per_model=178750,enumerated_compositions=536250,compatible_candidate_rows=5,official_closures=0)
print("CN2002_RECOMMENDATIONS_PASS three recommendations, five candidate positions; no new observations")
