"""Source-bound pressure census for native skill dispatch exceptions.

Count raw enemy templates/variants and actual positively weighted encounter
references independently; a defined but refused callback is not an executable
skill, and an unreferenced row is not an official closure.
"""
import argparse,json
from pathlib import Path
from collections import Counter,defaultdict
from tools.pet_recovered25_zero_skill_native import EXPECTED,digest
from tools.stoneage_encount_chain_probe import configured_file,setup_values,parse_enemy,parse_group
from tools.stoneage_enemy_ai_model import parse_normal_enemy_ai_options
from tools.stoneage_recovered25_enemybase_runtime import load_recovered25_enemybase_runtime,_active_enemybase_path
from tools.stoneage_recovered25_petskill_runtime import load_recovered25_petskill_runtime,_active_petskill_path
IDS=(0,-1,502,580,582,614,622,633,634,642,643,647,600)

def derive(data,setup):
    cfg=setup_values(setup)
    paths={"enemy":configured_file(data,cfg,"enemyfile",["enemy*.txt"]),
           "group":configured_file(data,cfg,"groupfile",["group*.txt"]),
           "enemybase":_active_enemybase_path(data,setup),"skill":_active_petskill_path(data,setup)}
    assert {k:digest(v) for k,v in paths.items()}==EXPECTED
    _,rows,bad,_,_=parse_enemy(paths["enemy"]);_,groups,gbad,_=parse_group(paths["group"])
    assert not bad and not gbad
    master=load_recovered25_enemybase_runtime(data_dir=data,setup=setup)
    skills=load_recovered25_petskill_runtime(data_dir=data,setup=setup).skills
    active={};gs={}
    for row in rows:active.setdefault(row["id"],row)
    for row in groups:gs.setdefault(row["id"],row)
    refs={eid for row in gs.values() for eid,w in zip(row["enemyids"],row["enemyprobs"]) if eid>=0 and w>0}
    assert len(active)==2087 and len(skills)==147
    counts={sid:Counter() for sid in IDS};templates=defaultdict(set);variants=defaultdict(set)
    weighted=defaultdict(set);rnweighted=defaultdict(set);examples=defaultdict(list)
    for tid,t in master.templates.items():
        for index,sid in enumerate(t.skill_slot_ids):
            if sid in counts:
                counts[sid]["template_slots"]+=1
                templates[sid].add(tid)
    for eid,row in active.items():
        t=master.templates.get(row["tempno"])
        if t is None:continue
        opt=parse_normal_enemy_ai_options(row["tactics_option"]) if row["tactics"]==1 else None
        for slot,sid in enumerate(t.skill_slot_ids):
            if sid not in counts:continue
            c=counts[sid];c["variant_slots"]+=1;variants[sid].add(eid)
            if opt is None or slot>=len(opt.skill_weights) or opt.skill_weights[slot]<=0:continue
            c["weighted_slots"]+=1;weighted[sid].add(eid)
            if opt.enemy_attack_ai_random_override is not None:
                c["rn_weighted_slots"]+=1;rnweighted[sid].add(eid)
            if len(examples[sid])<8:
                examples[sid].append({"enemy":eid,"template":row["tempno"],"slot":slot,
                    "weight":opt.skill_weights[slot],"group_referenced":eid in refs})
    result={}
    for sid in IDS:
        result[str(sid)]={"defined":sid in skills,"callback":skills[sid].function_name if sid in skills else None,
            "counts":dict(counts[sid]),"templates":len(templates[sid]),"variants":len(variants[sid]),
            "weighted_variants":len(weighted[sid]),"weighted_group_referenced_variants":len(weighted[sid]&refs),
            "rn_weighted_variants":len(rnweighted[sid]),"rn_weighted_group_referenced_variants":len(rnweighted[sid]&refs),
            "examples":examples[sid]}
    return {"schema":"stoneage.pet.recovered25.skill_exception_source_census.r1","source_hashes":EXPECTED,
        "source_enemy_rows":len(active),"source_skill_rows":len(skills),"ids":result,
        "classification_only":True,"production_skill_gate_relaxed":False,"official_closures":0,"npc_locked":True}

if __name__=="__main__":
    p=argparse.ArgumentParser()
    for k in ("data","setup"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.data,a.setup),sort_keys=True))
