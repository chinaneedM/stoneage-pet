"""Recompute exact joint conditional extrema using pinned reference functions."""
import hashlib,json,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
O=json.loads((ROOT/"evidence/asset-comparison/HF16-joint-aggregate-bounds-r1.json").read_bytes())
G=O["governance"]
for p,s in G["pins"].items():
    b=subprocess.check_output(["git","-C",str(ROOT/"governance"),"show",G["commit"]+":"+p])
    assert hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==s,p
    assert (ROOT/"governance"/p).read_bytes()==b
sys.path.insert(0,str(ROOT/"governance"))
from tools.stoneage_pet_growth_model import project_pet_birth,pet_level_increments,RANK_ROLL_RANGES,pet_rank_from_template_base
from tools.stoneage_pet_detail30_base_panel import project_pet_source_base_panel
C=json.loads((ROOT/"governance"/"research/pets/PET-HIGH-FIRST-15-TW75-MASTER-FIELD-CATALOG-R1.json").read_bytes())["pet_flag_1_field_projections"]
H={r["template_id"]:r for r in json.loads((ROOT/"governance"/"research/pets/PET-HIGH-FIRST-16-TW75-CONDITIONAL-BIRTH-GROWTH-R1.json").read_bytes())["rows"]}
comps=[(a,b,c,10-a-b-c) for a in range(11) for b in range(11-a) for c in range(11-a-b)]
assert len(comps)==286
def rolls(k):return tuple(i for i,n in enumerate(k) for _ in range(n))
def ps(p):return p.max_hp+p.attack+p.defense+p.quick
bn=gn=0;maxb=maxg=0
assert len(C)==len(O["rows"])==467
for x,q in zip(C,O["rows"]):
    r=H[x["template_id"]]
    assert x["template_id"]==q["template_id"] and x["row_sha256"]==q["source_row_sha256"]==r["source_row_sha256"]
    rank=pet_rank_from_template_base(*x["base"])
    assert rank==q["rank"]==r["rank"]
    assert min(x["base"])>=2 and max(x["base"])<=253 and x["initnum"]>=0
    pm=[sum(v[i] for v in r["level1_unmodified_work_panel_marginal_ranges"]) for i in (0,1)]
    gm=[sum(v[i] for v in r["per_level_internal_increment_marginal_ranges"]) for i in (0,1)]
    assert pm==q["birth_marginal_sum_outer"] and gm==q["growth_marginal_sum_outer"]
    for i,sign in enumerate((-1,1)):
        def birth(k):
            v=project_pet_birth(template_base=x["base"],init_num=x["initnum"],lvup_point=0,level=1,offsets=(sign*2,)*4,birth_rolls=rolls(k))
            return ps(project_pet_source_base_panel(v.internal_stats))
        def growth(k):
            return sum(pet_level_increments(tuple(v+2*sign for v in x["base"]),rank,rolls(k),RANK_ROLL_RANGES[rank][i]))
        extremum=min if i==0 else max
        bv=extremum(map(birth,comps));gv=extremum(map(growth,comps))
        assert bv==q["birth_work_panel_sum"][i]==birth(q["birth_endpoint_allocations"][i])
        assert gv==q["per_level_internal_increment_sum"][i]==growth(q["growth_endpoint_allocations"][i])
    bv=q["birth_work_panel_sum"];gv=q["per_level_internal_increment_sum"]
    assert pm[0]<=bv[0]<=bv[1]<=pm[1] and gm[0]<=gv[0]<=gv[1]<=gm[1]
    bn+=bv!=pm;gn+=gv!=gm
    maxb=max(maxb,pm[1]-bv[1]);maxg=max(maxg,gm[1]-gv[1])
assert O["summary"]==dict(templates=467,birth_strictly_narrower=bn,growth_strictly_narrower=gn,max_birth_upper_reduction=maxb,max_growth_upper_reduction=maxg,official_closures=0)
print("HF16_JOINT_AGGREGATE_BOUNDS_PASS",O["summary"])
