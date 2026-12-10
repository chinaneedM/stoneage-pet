"""Native normal AI -> real loaded PETSKILL_Use -> bounded return.

Use authenticated enemy, enemybase, group and skill tables. Controlled
character and RNG fixtures; actual native lookup, hash and basic callback
instructions. Failure logging remains a boundary until separately admitted.
"""
import argparse,json
from pathlib import Path
from collections import defaultdict,Counter
from tools.pet_recovered25_native_skill_loader import derive as load
from tools.pet_recovered25_ai_rn_native_target import derive as native_ai
from tools.pet_recovered25_rn_selector import parse_candidate,DENOM,PROFILE,select_recovered25
from tools.stoneage_enemy_ai_model import EnemyAiTarget
from tools.stoneage_encount_chain_probe import configured_file,setup_values,parse_enemy,parse_group
from tools.stoneage_recovered25_enemybase_runtime import load_recovered25_enemybase_runtime,_active_enemybase_path
from tools.pet_recovered25_zero_skill_native import EXPECTED,digest

IDS=(0,1,2,-1,580)
TARGETS=(EnemyAiTarget(0,"owner","player",40),EnemyAiTarget(5,"pet","pet",20))
LOW=DENOM//4;HIGH=3*DENOM//4
def derive(archive,exe,data,setup):
    cfg=setup_values(setup)
    ep=configured_file(data,cfg,"enemyfile",["enemy*.txt"])
    gp=configured_file(data,cfg,"groupfile",["group*.txt"])
    assert digest(ep)==EXPECTED["enemy"] and digest(gp)==EXPECTED["group"]
    assert digest(_active_enemybase_path(data,setup))==EXPECTED["enemybase"]
    _,rows,bad,_,_=parse_enemy(ep);_,groups,gbad,_=parse_group(gp)
    assert not bad and not gbad
    master=load_recovered25_enemybase_runtime(data_dir=data,setup=setup)
    active={};gs={}
    for row in rows:active.setdefault(row["id"],row)
    for row in groups:gs.setdefault(row["id"],row)
    refs={eid for row in gs.values() for eid,w in zip(row["enemyids"],row["enemyprobs"]) if eid>=0 and w>0}
    options={};excluded=Counter();eligible=defaultdict(list)
    for eid,row in sorted(active.items()):
        t=master.templates.get(row["tempno"])
        if t is None or row["tactics"]!=1 or row["act_condition_nonempty"]:continue
        from tools.stoneage_enemy_ai_model import parse_normal_enemy_ai_options
        orig=parse_normal_enemy_ai_options(row["tactics_option"])
        relevant=[(slot,sid) for slot,sid in enumerate(t.skill_slot_ids) if sid in IDS and orig.skill_weights[slot]>0]
        if not relevant:continue
        try:o=parse_candidate(row["tactics_option"])
        except ValueError as e:
            for slot,sid in relevant:excluded[f"{sid}:{e}"]+=1
            continue
        if not o.total_weight:continue
        options[eid]=o
        for slot,sid in relevant:
            eligible[sid].append((eid,slot))
    cases={}
    def add(key,option,slot,sid,draws,**meta):
        selected=select_recovered25(option,TARGETS,raw_draws=draws,profile=PROFILE)
        assert selected.decision.kind=="skill" and selected.decision.skill_slot==slot
        cases[key]={"option":option,"slot":slot,"skill_id":sid,"draws":draws,
                    "expected_target":selected.decision.target_slot,**meta}
    for sid in IDS:
        for slot in (0,6):
            w=["0"]*7;w[slot]="1"
            for label,target in (("low",LOW),("high",HIGH)):
                add(f"control:{sid}:{slot}:{label}","at:0;1;1|wa:"+";".join(w),slot,sid,(LOW,target),source_bound=False)
        # All group-referenced eligible slots for zero, -1 and 580; basic
        # positive skills use up to two referenced source slots each.
        ranked=sorted(eligible[sid],key=lambda x:(x[0] not in refs,x))
        chosen=[x for x in ranked if x[0] in refs]
        if sid in (1,2):chosen=chosen[:2]
        if not chosen:chosen=ranked[:1]
        for eid,slot in chosen:
            o=options[eid]
            start=o.attack_weight+o.guard_weight+o.magic_weight+o.escape_weight+sum(o.skill_weights[:slot])
            lo=(start*DENOM+o.total_weight-1)//o.total_weight
            hi=((start+o.skill_weights[slot])*DENOM+o.total_weight-1)//o.total_weight-1
            draw=(lo+hi)//2
            # Exact source profile and selector. Avoid floating endpoints.
            draws=(draw,LOW) if o.target_selection==1 else (draw,0,LOW)
            row=active[eid]
            add(f"source:{eid}:{slot}",row["tactics_option"],slot,sid,draws,source_bound=True,
                enemy=eid,template=row["tempno"],group_referenced=eid in refs)
    def continuation(cpu,obs,window,skills,records,ptr,stride):
        r=native_ai(archive,exe,ep,libc_adapters=True,loaded_skill_session=(cpu,cases))
        counts=Counter();mismatch=[]
        for key,v in r["cases"].items():
            e=cases[key];sid=e["skill_id"]
            used=v["use_calls"]
            if len(used)!=1 or used[0]["actor"]!=1 or used[0]["slot"]!=e["slot"] or used[0]["target"]!=e["expected_target"]:
                counts["caller_or_target_boundary"]+=1;mismatch.append(key);continue
            if sid in (0,1,2):
                want=[[3,sid],[4,e["expected_target"]],[0,3]]
                writes=[[x["field"],x["value"]] for x in v["skill_work_writes"]]
                ok=used[0].get("eax")==1 and v["returned"] and v["eax"]==1 and v["command"]==sid and v["target"]==e["expected_target"] and writes==want
                counts["success_complete" if ok else "success_boundary"]+=1
                if not ok:mismatch.append(key)
            elif used[0].get("eax")==0 and not v["skill_work_writes"]:
                if v["returned"] and v["eax"]==0:counts["refusal_complete"]+=1
                else:counts["refusal_caller_tail_boundary"]+=1
            else:counts["refusal_unresolved"]+=1;mismatch.append(key)
        r.update(classification=dict(counts),mismatch_keys=mismatch,
            source_eligible_slots={str(k):len(v) for k,v in eligible.items()},
            source_excluded_slots=dict(excluded),case_count=len(cases),
            source_case_count=sum(c["source_bound"] for c in cases.values()))
        return r
    return load(archive,exe,data,setup,continuation=continuation)
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for k in ("archive","exe","data","setup"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe,a.data,a.setup),sort_keys=True))
