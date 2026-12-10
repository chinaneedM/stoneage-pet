"""Prioritize source-referenced weighted skills against existing runtime seams.

No callback admission or original execution claim. Group/area reference is
structural, not proof of encounter reachability under events/items/maps.
Keep group-only, area-referenced, qualified selector and registry refusal
separate. Do not count template-only skill presence as AI reachability.
"""
from argparse import ArgumentParser
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from tools.pet_recovered25_unified_bound_ai import UnifiedBoundAI
from tools.pet_recovered25_bound_skill_readiness import SOURCE_HASHES
from tools.pet_recovered25_rn_selector import parse_candidate
from tools.stoneage_enemy_ai_model import parse_normal_enemy_ai_options
from tools.stoneage_encount_chain_probe import configured_file, setup_values, parse_enemy, parse_group, parse_encount
from tools.stoneage_recovered25_petskill_runtime import load_recovered25_petskill_runtime
from tools.stoneage_enemy_ai_battlemodel_bridge import EXPECTED_TEMPLATE_IDENTITIES
from tools.stoneage_enemy_ai_petskill_bridge import (
    BASIC_AI_CALLBACKS, GUARDIAN, GUARD_BREAK, CONTINUATION_ATTACK, CHARGE_ATTACK,
    NO_GUARD, MIGHTY, POWER_BALANCE, STATUS_CHANGE, EARTH_ROUND, ABDUCT, STEAL,
)

ROOT=Path(__file__).resolve().parents[1]
REGISTRY=ROOT/"evidence/source-screen/recovered25-native-skill-registry-audit-r1.json"
REGISTRY_SHA="65789eada03539d383bf431c1ee3a8082209e7b8aed452a22ee54a60c64190ef"
COMMON=frozenset(BASIC_AI_CALLBACKS)|{GUARDIAN,GUARD_BREAK,CONTINUATION_ATTACK,CHARGE_ATTACK,
    NO_GUARD,MIGHTY,POWER_BALANCE,STATUS_CHANGE,EARTH_ROUND,ABDUCT,STEAL}
# Explicit shared bridge families only; not a claim that every ID/option/role
# or downstream action is runnable. Native registry refusal takes precedence.
TYPED=frozenset("PETSKILL_"+x for x in (
    "2BattleTimid","AttackCrazed","AttackMagic","Barrier","BatFly","BattleTearDamage",
    "BattleModel","BattleTimid","BecomeFox","Combined","DamageToHp","FallGround",
    "GuardBreak2","Lighttakeed","Mdfyattack","Modifyattack","MpDamage","Nocast",
    "Refresh","SetMagicPet","Vary","Weaken","WildViolentAttack"
))|{"ENEMYSKILL_ReHP","ENEMYSKILL_ReLife"}

def digest(path):return sha256(Path(path).read_bytes()).hexdigest()

def derive(data,setup):
    bound=UnifiedBoundAI(data=data,setup=setup)
    cfg=setup_values(setup)
    ep=configured_file(data,cfg,"enemyfile",["enemy*.txt"])
    gp=configured_file(data,cfg,"groupfile",["group*.txt"])
    ap=configured_file(data,cfg,"encountfile",["encount*.txt"])
    if digest(ep)!=SOURCE_HASHES["enemy"] or digest(gp)!=SOURCE_HASHES["group"]:
        raise ValueError("source table drift")
    if digest(REGISTRY)!=REGISTRY_SHA:raise ValueError("native registry receipt drift")
    registry=json.loads(REGISTRY.read_bytes())["continuation"]["source_registry"]
    runtime=load_recovered25_petskill_runtime(data_dir=data,setup=setup)
    assert len(registry)==len(runtime.skills)==147
    assert all(registry[str(sid)]["callback"]==entry.function_name for sid,entry in runtime.skills.items())
    _,enemy,ebad,_,_=parse_enemy(ep)
    _,groups,gbad,_=parse_group(gp)
    _,areas,abad,_=parse_encount(ap)
    assert not (ebad or gbad or abad)
    byid,gs={},{}
    for row in enemy:byid.setdefault(row["id"],row)
    for row in groups:gs.setdefault(row["id"],row)
    assert len(byid)==2087
    area_refs=defaultdict(set)
    for row in areas:
        for gid,w in zip(row["groupids"],row["groupprobs"]):
            if gid>=0 and w>0:area_refs[gid].add(row["index"])
    group_refs=defaultdict(set)
    for gid,row in gs.items():
        for eid,w in zip(row["enemyids"],row["enemyprobs"]):
            if eid>=0 and w>0:group_refs[eid].add(gid)
    rows=[]; unresolved=[]; by_skill=defaultdict(Counter)
    for eid,row in sorted(byid.items()):
        try:opt=parse_normal_enemy_ai_options(row["tactics_option"])
        except ValueError:
            unresolved.append({"enemy":eid,"reason":"common parse refusal"})
            continue
        if not any(w>0 for w in opt.skill_weights):continue
        t=bound.templates.get(row["tempno"])
        if t is None:
            unresolved.append({"enemy":eid,"reason":"missing template"})
            continue
        try:parse_candidate(row["tactics_option"]); selector=True
        except ValueError:selector=False
        gids=group_refs[eid]
        maps=set().union(*(area_refs[g] for g in gids)) if gids else set()
        qualified=selector and row["tactics"]==1 and not row["act_condition_nonempty"]
        for slot,w in enumerate(opt.skill_weights):
            if w<=0:continue
            sid=t.skill_slot_ids[slot]
            entry=runtime.skills.get(sid)
            callback=entry.function_name if entry is not None else None
            registered=entry is not None and registry[str(sid)]["status"]=="registered_exact"
            accepted=(eid,slot) in bound.slots
            if accepted:
                assert bound.slots[eid,slot]==sid and qualified and gids
                tier="accepted_bounded_slot"
            elif not registered:tier="registry_refusal_or_missing"
            elif callback in COMMON:tier="existing_common_bridge"
            elif callback in TYPED:tier="existing_typed_bridge"
            else:tier="other_callback"
            c=by_skill[sid];c["weighted"]+=1
            if gids:c["group_referenced"]+=1
            if maps:c["area_referenced"]+=1
            if qualified:c["selector_qualified"]+=1
            if qualified and gids:c["qualified_group"]+=1
            if qualified and maps:c["qualified_area"]+=1
            if accepted:c["accepted"]+=1
            rows.append({"enemy":eid,"template":row["tempno"],"slot":slot,"skill":sid,
                "weight":w,"callback":callback,"registered":registered,"tier":tier,
                "selector_qualified":qualified,"group_count":len(gids),"area_count":len(maps),
                "capacity_positive":row["create_max"]>0,"normal_or_big_size":t.size_class in (0,1)})
    assert sum(x["tier"]=="accepted_bounded_slot" for x in rows)==36
    eligible=[x for x in rows if x["selector_qualified"] and x["area_count"] and
              x["capacity_positive"] and x["normal_or_big_size"] and
              x["tier"] in ("existing_common_bridge","existing_typed_bridge")]
    # Candidate list, never admission. Exact BattleModel placement gate is
    # checked separately from configuration-level weighted references.
    battlemodel=[x for x in rows if x["callback"]=="PETSKILL_BattleModel"]
    for x in battlemodel:
        assert x["skill"]==638 and x["slot"]==2 and x["template"] in EXPECTED_TEMPLATE_IDENTITIES
    tier_counts=Counter(x["tier"] for x in rows)
    priority=Counter(x["callback"] for x in eligible)
    return {"schema":"stoneage.pet.recovered25.weighted_skill_integration_census.r1",
        "source_sha256":{**SOURCE_HASHES,"encount":digest(ap)},
        "source_enemy_variants":len(byid),"source_area_rows":len(areas),"source_group_ids":len(gs),
        "weighted_slots":len(rows),"tier_counts":dict(tier_counts),
        "qualified_area_existing_bridge_slots":len(eligible),"priority_by_callback":dict(priority),
        "skill_counts":{str(k):dict(v) for k,v in sorted(by_skill.items())},
        "priority_candidates":eligible,"battlemodel_weighted_slots":battlemodel,
        "unresolved_rows":unresolved,"structural_references_only":True,"new_admissions":0,
        "production_coordinator_changed":False,"official_closures":0,"npc_locked":True}

if __name__=="__main__":
    p=ArgumentParser();p.add_argument("--data",type=Path,required=True);p.add_argument("--setup",type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.data,a.setup),sort_keys=True))
