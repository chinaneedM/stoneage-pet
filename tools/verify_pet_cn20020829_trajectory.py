"""Bounded trajectory exclusion using pinned governance reference functions."""
import hashlib, itertools, json, math, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
GROOT=ROOT/"governance"
R=json.loads((ROOT/"evidence/source-screen/CN20020829-blue-dragon-conditional-trajectory-exclusion.json").read_bytes())
def blob(b):
    return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
for p,s in R["governance"]["pins"].items():
    b=subprocess.check_output(["git","-C",str(GROOT),"show",R["governance"]["commit"]+":"+p])
    assert blob(b)==s and (GROOT/p).read_bytes()==b,p
b=(ROOT/R["source"]["path"]).read_bytes()
assert blob(b)==R["source"]["blob"]
W=json.loads(b)
sys.path.insert(0,str(GROOT))
from tools.stoneage_pet_growth_model import project_pet_birth, pet_level_increments, pet_rank_from_template_base, RANK_ROLL_RANGES
from tools.stoneage_pet_detail30_base_panel import project_pet_source_base_panel
C=json.loads((GROOT/"research/pets/PET-HIGH-FIRST-15-TW75-MASTER-FIELD-CATALOG-R1.json").read_bytes())["pet_flag_1_field_projections"]
x=next(t for t in C if t["template_id"]==R["template_id"])
assert x["row_sha256"]==R["source_row_sha256"]
P=[r["panel"] for r in W["rows"]]
assert len(P)==30 and [r["level"] for r in W["rows"]]==list(range(1,31))
comps=[(a,b,c,10-a-b-c) for a in range(11) for b in range(11-a) for c in range(11-a-b)]
def rolls(k): return tuple(i for i,n in enumerate(k) for _ in range(n))
def panel(v):
    p=project_pet_source_base_panel(v)
    return [p.max_hp,p.attack,p.defense,p.quick]
offs=list(itertools.product(range(-2,3),repeat=4))
n=m=0
for off in offs:
    count=0
    for k in comps:
        v=project_pet_birth(template_base=x["base"],init_num=x["initnum"],lvup_point=0,level=1,offsets=off,birth_rolls=rolls(k))
        count+=panel(v.internal_stats)==P[0]
    n+=count
    m+=bool(count)
B=R["birth"]
assert (len(offs),len(comps),len(offs)*len(comps),n,m)==(B["offset_tuples"],B["allocation_compositions"],B["cases"],B["matching_cases"],B["matching_offset_tuples"])
w=B["witness"]
v=project_pet_birth(template_base=x["base"],init_num=x["initnum"],lvup_point=0,level=1,offsets=w["offsets"],birth_rolls=rolls(w["allocation"]))
assert list(v.internal_stats)==w["internal"] and panel(v.internal_stats)==P[0]
rank=pet_rank_from_template_base(*x["base"])
dmax=max(pet_level_increments(tuple(v+o for v,o in zip(x["base"],off)),rank,(3,)*10,RANK_ROLL_RANGES[rank][1])[3] for off in offs)
step=math.ceil(dmax/100)
bad=[i+1 for i in range(1,len(P)) if P[i][3]-P[i-1][3]>step]
upper=P[0][3]+math.ceil((len(P)-1)*dmax/100)
assert R["growth"]==dict(max_internal_dexterity_increment=dmax,max_displayed_agility_step=step,excluded_arrival_levels=bad,level30_agility_outer_upper=upper,reported_level30_agility=P[-1][3],full_trajectory_compatible=False)
assert bad and P[-1][3]>upper and R["official_closures"]==0
print("CN20020829_TRAJECTORY_EXCLUSION_PASS",n,m,dmax,bad,upper)
