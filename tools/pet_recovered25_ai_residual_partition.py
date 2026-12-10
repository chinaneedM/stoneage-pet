"""Partition source AI residuals without changing production rules or re-running combat."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
from tools.stoneage_encount_chain_probe import configured_file, setup_values, parse_enemy, parse_group, parse_tactics_option
from tools.stoneage_enemy_ai_model import parse_normal_enemy_ai_options
from tools.stoneage_recovered25_enemybase_runtime import load_recovered25_enemybase_runtime
from tools.stoneage_recovered25_petskill_runtime import load_recovered25_petskill_runtime
from tools.pet_recovered25_ai_runtime_census import digest

def derive(data,setup):
    config=setup_values(setup)
    ep=configured_file(data,config,"enemyfile",["enemy*.txt"])
    gp=configured_file(data,config,"groupfile",["group*.txt"])
    _,rows,bad,_,_=parse_enemy(ep)
    _,groups,gbad,_=parse_group(gp)
    assert not bad and not gbad
    assert digest(ep)=="cc7418d3b6726f1c458fef9e44a24696d05f076b67c62a56ed2293e26ae63bb6"
    assert digest(gp)=="4a02f2a3fa3d2dcf5589d8a2a560313c35d5a0a7e5e0589cc8df5f7df159ea8f"
    master=load_recovered25_enemybase_runtime(data_dir=data,setup=setup)
    skills=load_recovered25_petskill_runtime(data_dir=data,setup=setup)
    active={}
    for row in rows: active.setdefault(row["id"],row)
    gs={}
    for row in groups: gs.setdefault(row["id"],row)
    refs={eid for row in gs.values() for eid,w in zip(row["enemyids"],row["enemyprobs"]) if eid>=0 and w>0}
    primary=defaultdict(set)
    all_issues=defaultdict(set)
    rn_values=Counter()
    rn_projection=Counter()
    missing_skill_slots=Counter()
    missing_skill_examples=defaultdict(list)
    condition=[]
    for eid,row in active.items():
        raw=row["tactics_option"]
        if row["act_condition_nonempty"]: condition.append(eid)
        reason=None
        if row["tactics"]!=1: reason="unsupported_tactics"
        elif not raw: reason="empty_tactics_option"
        else:
            opt=parse_normal_enemy_ai_options(raw)
            src=parse_tactics_option(raw)
            if opt.enemy_attack_ai_random_override is not None:
                assert src["rn_present"]
                reason="rn_nonempty" if src["rn_nonempty"] else "rn_empty"
                rn_values[str(opt.enemy_attack_ai_random_override)]+=1
                # Counterfactual common subset only. The actual production
                # selector continues rejecting every rn-bearing option.
                projection="no_positive_weight" if opt.total_weight<=0 else "positive_common_weights"
                rn_projection[reason+":"+projection]+=1
            elif opt.total_weight<=0: reason="no_positive_weight"
            if reason is None and opt.magic_weight>0: reason="magic_no_decision"
            if reason is None and (opt.attack_weight>0 or any(opt.skill_weights)) and opt.target_selection not in (1,2,3):
                reason="invalid_selector"
            # Audit configured skill slots even behind an independent rn
            # gate; counts can overlap and never override primary reason.
            template=master.templates.get(row["tempno"])
            for slot,weight in enumerate(opt.skill_weights):
                if weight<=0: continue
                sid=None if template is None else template.skill_slot_ids[slot]
                if sid is None or sid<=0 or sid not in skills.skills:
                    issue="missing_template" if sid is None else ("empty_skill_slot" if sid<=0 else "missing_skill_id")
                    all_issues[issue].add(eid)
                    missing_skill_slots[issue]+=1
                    if len(missing_skill_examples[issue])<8:
                        missing_skill_examples[issue].append({"enemy_id":eid,"template":row["tempno"],"slot":slot,"skill_id":sid})
                    if reason is None: reason=issue
        primary[reason or "common_selector_and_binding_admitted"].add(eid)
        if reason: all_issues[reason].add(eid)
    counts={k:len(v) for k,v in primary.items()}
    assert sum(counts.values())==len(active)==2087
    assert counts["rn_empty"]==537 and counts["rn_nonempty"]==9
    assert len(active)-counts["common_selector_and_binding_admitted"]==642
    assert len(condition)==1
    return {"schema":"stoneage.pet.recovered25.ai_residual_partition.r1",
        "source_enemy_rows":len(active),"primary_disjoint_counts":counts,
        "primary_positive_group_reference_counts":{k:len(v&refs) for k,v in primary.items()},
        "overlapping_issue_counts":{k:len(v) for k,v in all_issues.items()},
        "overlapping_group_reference_counts":{k:len(v&refs) for k,v in all_issues.items()},
        "primary_examples":{k:sorted(v)[:8] for k,v in primary.items()},
        "rn_parsed_values":dict(rn_values),"rn_common_weight_counterfactual":dict(rn_projection),
        "missing_skill_slot_branch_counts":dict(missing_skill_slots),
        "missing_skill_slot_examples":dict(missing_skill_examples),
        "nonempty_action_condition_enemy_ids":condition,
        "missing_positive_group_variant_ids":sorted(refs-set(active)),
        "rn_gate_relaxed":False,"runtime_rules_changed":False,"native_ai_verified":False,
        "official_closures":0,"npc_locked":True}
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--data",type=Path,required=True);p.add_argument("--setup",type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.data,a.setup),sort_keys=True))
