"""Run candidate selector on exact recovered25 profiles; no production admission."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
from tools.stoneage_encount_chain_probe import configured_file, setup_values, parse_enemy, parse_group
from tools.stoneage_enemy_ai_model import parse_normal_enemy_ai_options, EnemyAiTarget
from tools.stoneage_recovered25_enemybase_runtime import load_recovered25_enemybase_runtime
from tools.stoneage_recovered25_petskill_runtime import load_recovered25_petskill_runtime
from tools.pet_recovered25_ai_runtime_census import digest
from tools.pet_recovered25_rn_selector import PROFILE,DENOM,SOURCE_ENEMY_SHA,parse_candidate,select_recovered25

GROUP_SHA="4a02f2a3fa3d2dcf5589d8a2a560313c35d5a0a7e5e0589cc8df5f7df159ea8f"
TARGETS=(EnemyAiTarget(0,"owner","player",40),EnemyAiTarget(5,"pet","pet",20))

def raw_interval(k,span):
    lo=(k*DENOM+span-1)//span
    hi=((k+1)*DENOM+span-1)//span-1
    assert 0<=lo<=hi<DENOM
    return lo,hi

def exercise(raw,opt):
    """Per distinct profile, not per row. Compare independent branch expectations."""
    actions=[("attack",None,opt.attack_weight),("guard",None,opt.guard_weight),
             ("magic",None,opt.magic_weight),("escape",None,opt.escape_weight),
             *(("skill",i,w) for i,w in enumerate(opt.skill_weights))]
    count=0
    def check(draws,targets,kind,slot,target,reason):
        nonlocal count
        s=select_recovered25(raw,targets,raw_draws=draws,profile=PROFILE)
        if kind is None:
            assert s.decision is None and s.reason==reason,(raw,draws,s,reason)
        else:
            assert (s.decision.kind,s.decision.skill_slot,s.decision.target_slot,s.reason)==(kind,slot,target,reason),(raw,draws,s)
        assert tuple(v[1] for v in s.draws)==tuple(draws)
        count+=1
    if not opt.total_weight:
        check((),TARGETS,None,None,None,"zero_weight")
        return count
    cursor=0
    for kind,slot,w in actions:
        if not w:continue
        lo=raw_interval(cursor,opt.total_weight)[0]
        hi=raw_interval(cursor+w-1,opt.total_weight)[1]
        for mode in sorted({lo,hi}):
            if kind=="magic":
                check((mode,),TARGETS,None,None,None,"magic_unverified")
            elif kind in ("guard","escape"):
                check((mode,),TARGETS,kind,None,None,"basic_command")
            else:
                reason="skill_intent_only" if kind=="skill" else "basic_command"
                check((mode,),(),None,None,None,"no_target")
                for visible in (TARGETS,TARGETS[:1],TARGETS[1:]):
                    # All slots are in ascending order and have strictly descending HP.
                    if opt.target_selection==1:
                        for index,t in enumerate(visible):
                            d=raw_interval(index,len(visible))[0]
                            check((mode,d),visible,kind,slot,t.slot,reason)
                    else:
                        rn=1 if opt.enemy_attack_ai_random_override is None else opt.enemy_attack_ai_random_override
                        for index,t in enumerate(visible):
                            d=raw_interval(index,len(visible))[0]
                            check((mode,0,d),visible,kind,slot,t.slot,reason)
                        if rn:
                            preferred=visible[0 if opt.target_selection==2 else -1]
                            check((mode,raw_interval(rn,rn+1)[0]),visible,kind,slot,preferred.slot,reason)
        cursor+=w
    assert cursor==opt.total_weight
    return count

def derive(data,setup):
    config=setup_values(setup)
    ep=configured_file(data,config,"enemyfile",["enemy*.txt"])
    gp=configured_file(data,config,"groupfile",["group*.txt"])
    assert digest(ep)==SOURCE_ENEMY_SHA and digest(gp)==GROUP_SHA
    _,rows,bad,_,_=parse_enemy(ep)
    _,groups,gbad,_=parse_group(gp)
    assert not bad and not gbad
    master=load_recovered25_enemybase_runtime(data_dir=data,setup=setup)
    skills=load_recovered25_petskill_runtime(data_dir=data,setup=setup)
    active={}
    for row in rows:active.setdefault(row["id"],row)
    gs={}
    for row in groups:gs.setdefault(row["id"],row)
    refs={eid for row in gs.values() for eid,w in zip(row["enemyids"],row["enemyprobs"]) if eid>=0 and w>0}
    assert len(active)==2087
    by_profile=defaultdict(list)
    absent_hp=0
    for eid,row in active.items():
        opt=parse_normal_enemy_ai_options(row["tactics_option"])
        if opt.enemy_attack_ai_random_override is not None:
            by_profile[(row["tactics"],row["tactics_option"],row["act_condition_nonempty"])].append(eid)
        elif opt.target_selection in (2,3) and (opt.attack_weight or any(opt.skill_weights)):
            absent_hp+=1
    assert sum(map(len,by_profile.values()))==546
    partition=Counter(); referenced=Counter(); rejects=Counter(); rn=Counter()
    scopes=Counter(); selectors=Counter(); profiles=Counter()
    examples=defaultdict(list); candidate_ids=[]; checks=0
    for (mode,raw,condition),ids in sorted(by_profile.items()):
        original=parse_normal_enemy_ai_options(raw)
        rn[str(original.enemy_attack_ai_random_override)]+=len(ids)
        scopes[str(original.target_scope)]+=len(ids)
        selectors[str(original.target_selection)]+=len(ids)
        try:
            if mode!=1:raise ValueError("unsupported tactics")
            if condition:raise ValueError("unverified action condition")
            opt=parse_candidate(raw)
        except ValueError as exc:
            reject=str(exc)
            rejects[reject]+=len(ids)
            category="selector_scope_or_syntax_open"
            partition[category]+=len(ids);referenced[category]+=len(set(ids)&refs)
            profiles[category]+=1
            examples[category].extend(ids[:max(0,8-len(examples[category]))])
            continue
        checks+=exercise(raw,opt)
        profile_categories=set()
        for eid in ids:
            row=active[eid]
            template=master.templates.get(row["tempno"])
            if not opt.total_weight:category="zero_weight"
            elif opt.magic_weight:category="magic_branch_open"
            elif template is None:category="missing_template"
            elif any(opt.skill_weights):
                unresolved=any(w and (template.skill_slot_ids[i]<=0 or template.skill_slot_ids[i] not in skills.skills)
                               for i,w in enumerate(opt.skill_weights))
                category="skill_binding_open" if unresolved else "skill_execution_open"
            else:
                category="basic_selector_candidate"
                candidate_ids.append(eid)
            profile_categories.add(category)
            partition[category]+=1;referenced[category]+=eid in refs
            if len(examples[category])<8:examples[category].append(eid)
        for category in profile_categories:profiles[category]+=1
    assert sum(partition.values())==546
    assert rn=={"0":537,"2":2,"3":7}
    assert len(candidate_ids)==partition["basic_selector_candidate"]
    return {"schema":"stoneage.pet.recovered25.rn_selector_census.r1","profile":PROFILE,
            "enemy_sha256":digest(ep),"group_sha256":digest(gp),"source_enemy_rows":len(active),
            "rn_rows":546,"rn_value_counts":dict(rn),"rn_scope_counts":dict(scopes),
            "rn_selector_counts":dict(selectors),"distinct_rn_profiles":len(by_profile),
            "partition":dict(partition),"positive_group_reference_partition":dict(referenced),
            "profile_category_counts_nonadditive":dict(profiles),"rejected_reasons":dict(rejects),
            "candidate_basic_enemy_ids":sorted(candidate_ids),"examples":dict(examples),
            "model_scenario_checks":checks,"absent_rn_hp_profiles_row_count":absent_hp,
            "candidate_selector_only":True,"production_gate_relaxed":False,
            "full_combat_verified":False,"official_closures":0,"npc_locked":True}

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--data",required=True,type=Path);p.add_argument("--setup",required=True,type=Path)
    a=p.parse_args();print(json.dumps(derive(a.data,a.setup),sort_keys=True))
