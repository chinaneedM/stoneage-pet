"""Audit active recovered25 AI configuration against executable selection seams.

Count source variants, not unique playable pets or official deployment. No
source rows are modified; no full combat execution is claimed.
"""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path

from tools.stoneage_encount_chain_probe import configured_file, setup_values, parse_enemy, parse_group
from tools.stoneage_recovered25_enemybase_runtime import load_recovered25_enemybase_runtime
from tools.stoneage_recovered25_petskill_runtime import load_recovered25_petskill_runtime
from tools.stoneage_enemy_ai_model import (parse_normal_enemy_ai_options,
    resolve_common_normal_enemy_ai, EnemyAiTarget, SELECT_RANDOM, TARGET_PLAYER,
    TARGET_PET, ATTACK, GUARD, MAGIC, ESCAPE, SKILL)

def digest(path):
    return sha256(path.read_bytes()).hexdigest()

def derive(data, setup):
    config=setup_values(setup)
    enemy_path=configured_file(data,config,"enemyfile",["enemy*.txt"])
    group_path=configured_file(data,config,"groupfile",["group*.txt"])
    assert enemy_path and group_path
    _,rows,bad,_,_=parse_enemy(enemy_path)
    _,groups,group_bad,_=parse_group(group_path)
    assert rows and groups and not bad and not group_bad
    master=load_recovered25_enemybase_runtime(data_dir=data,setup=setup)
    skills=load_recovered25_petskill_runtime(data_dir=data,setup=setup)
    active={}
    for row in rows:
        active.setdefault(row["id"],row)
    active_groups={}
    for row in groups:
        active_groups.setdefault(row["id"],row)
    referenced={eid for row in active_groups.values() for eid,w in zip(row["enemyids"],row["enemyprobs"]) if eid>=0 and w>0}
    profiles=defaultdict(list)
    for eid,row in active.items():
        profiles[(row["tactics"],row["tactics_option"])].append(eid)
    # Distinct profile selection is exercised only once. Retain source row
    # counts separately from interval and callback counts.
    mode_counts=Counter()
    branch_counts=Counter()
    callback_counts=Counter()
    group_callback_counts=Counter()
    failure_examples=defaultdict(list)
    callback_examples=defaultdict(list)
    variants_with_unresolved=set()
    variants_with_skills=set()
    variants_without_template=set()
    executed_profiles=0
    boundary_checks=0
    scenario_checks=0
    targets=(EnemyAiTarget(0,"owner","player",40),EnemyAiTarget(5,"pet","pet",34))
    def issue(kind,eids):
        variants_with_unresolved.update(eids)
        failure_examples[kind].extend(eids[:max(0,8-len(failure_examples[kind]))])
    for (mode,raw),eids in sorted(profiles.items()):
        mode_counts[str(mode)]+=len(eids)
        if mode!=1:
            issue("unsupported_tactics_"+str(mode),eids)
            continue
        if not raw:
            issue("empty_tactics_option",eids)
            continue
        try:
            opt=parse_normal_enemy_ai_options(raw)
        except ValueError:
            issue("parse_rejected",eids)
            continue
        if opt.enemy_attack_ai_random_override is not None:
            issue("rn_extension",eids)
            continue
        if opt.total_weight<=0:
            issue("no_positive_weight",eids)
            continue
        cursor=0
        executed_profiles+=1
        for kind,slot,weight in [(ATTACK,None,opt.attack_weight),(GUARD,None,opt.guard_weight),
            (MAGIC,None,opt.magic_weight),(ESCAPE,None,opt.escape_weight),
            *((SKILL,i,w) for i,w in enumerate(opt.skill_weights))]:
            if not weight:
                continue
            branch_counts[kind]+=len(eids)
            rolls=(cursor,) if weight==1 else (cursor,cursor+weight-1)
            for roll in rolls:
                for visible in (targets,targets[:1],targets[1:]):
                    if kind in (ATTACK,SKILL) and opt.target_selection==SELECT_RANDOM:
                        scope=[x for x in visible if x.kind==("player" if opt.target_scope==TARGET_PLAYER else "pet")] if opt.target_scope in (TARGET_PLAYER,TARGET_PET) else list(visible)
                        draws=range(len(scope or visible))
                    else:
                        draws=(None,)
                    for draw in draws:
                        decision=resolve_common_normal_enemy_ai(raw,visible,mode_roll=roll,target_roll=draw)
                        scenario_checks+=1
                        if kind==MAGIC or (kind in (ATTACK,SKILL) and opt.target_selection not in (1,2,3)):
                            assert decision is None
                            issue("selector_no_executable_decision",eids)
                        else:
                            assert decision is not None and decision.kind==kind and decision.skill_slot==slot
                            if kind in (ATTACK,SKILL):
                                assert decision.target_slot in {x.slot for x in visible}
                boundary_checks+=1
            cursor+=weight
            if kind==SKILL:
                for eid in eids:
                    variants_with_skills.add(eid)
                    template=master.templates.get(active[eid]["tempno"])
                    if template is None:
                        variants_without_template.add(eid)
                        issue("missing_template_for_skill",(eid,))
                        continue
                    sid=template.skill_slot_ids[slot]
                    entry=skills.skills.get(sid)
                    if sid<=0 or entry is None:
                        issue("empty_or_missing_selected_skill",(eid,))
                        continue
                    cb=entry.function_name
                    callback_counts[cb]+=1
                    if eid in referenced: group_callback_counts[cb]+=1
                    if len(callback_examples[cb])<5:
                        callback_examples[cb].append({"enemy_id":eid,"template":template.tempno,"skill_slot":slot,"skill_id":sid})
        assert cursor==opt.total_weight
        try:
            resolve_common_normal_enemy_ai(raw,targets,mode_roll=opt.total_weight,target_roll=0)
        except ValueError as exc:
            assert "mode_roll must be" in str(exc)
        else:
            raise AssertionError("out-of-range AI mode accepted")
    missing_templates=sorted(eid for eid,row in active.items() if row["tempno"] not in master.templates)
    assert sum(mode_counts.values())==len(active)
    assert set(active[119][key] for key in ("tactics",))=={1}
    assert active[119]["tactics_option"]=="at:20;1;1|gu:0|es:1|wa:0;0;0;0;0;0;0;"
    return {"schema":"stoneage.pet.recovered25.ai_runtime_census.r1",
        "source":{"enemy_file":enemy_path.name,"enemy_sha256":digest(enemy_path),
            "group_file":group_path.name,"group_sha256":digest(group_path)},
        "source_enemy_rows":len(rows),"loader_first_enemy_ids":len(active),
        "duplicate_enemy_rows":len(rows)-len(active),"loader_first_group_ids":len(active_groups),
        "positive_group_referenced_variants":len(referenced&set(active)),
        "positive_group_missing_variant_ids":sorted(referenced-set(active)),
        "distinct_tactics_profiles":len(profiles),"mode_variant_counts":dict(mode_counts),
        "selector_exercised_profiles":executed_profiles,"interval_endpoint_checks":boundary_checks,
        "target_scenario_checks":scenario_checks,"positive_branch_variant_counts":dict(branch_counts),
        "skill_selecting_variants":len(variants_with_skills),
        "selected_skill_callback_branch_counts":dict(callback_counts),
        "group_referenced_skill_callback_branch_counts":dict(group_callback_counts),
        "callback_examples":dict(callback_examples),
        "unresolved_selector_or_binding_variants":len(variants_with_unresolved),
        "unresolved_examples":dict(failure_examples),"missing_template_variant_ids":missing_templates,
        "missing_template_for_selected_skill_count":len(variants_without_template),
        "action_condition_nonempty_rows":sum(row["act_condition_nonempty"] for row in rows),
        "variant119_configuration_matches_accepted":True,
        "full_combat_execution_verified":False,"native_ai_verified":False,
        "official_closures":0,"npc_locked":True}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--data",type=Path,required=True)
    p.add_argument("--setup",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.data,a.setup),sort_keys=True))
