"""Original table-bound commands and persistent round regression.

The source rows/templates are authentic recovered25; the map and one-variant
encounter envelope are controlled, using the existing shared fixture stack.
No claim of original map encounter or historical full-process execution.
"""
from argparse import ArgumentParser
from collections import Counter
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace,MappingProxyType
import json
from test_stoneage_local_runtime_session_coordinator import _FakeStack,_battle_player_state
from tools.pet_recovered25_rn_round import BoundBasicAI
from tools.pet_recovered25_rn_selector import DENOM,parse_candidate
from tools.stoneage_encount_chain_probe import configured_file,setup_values,parse_group
from tools.stoneage_local_runtime_core import load_runtime_bootstrap_file,LocalRuntimeSessionState
from tools.stoneage_local_runtime_session_coordinator import LocalRuntimeSessionCoordinator,InMemoryLocalPersistenceStore
from tools.stoneage_singleplayer_domain import HistoricalStaticData,MapPosition,PetActor,PetSlot,EnemyVariantId,PetTemplateId
from tools.stoneage_tw10_25_encounter_bridge import GroupBridge
from tools.stoneage_enemy_spawn_model import EnemyBirthRolls
from tools.stoneage_recovered25_local_runtime_stack import Recovered25LocalRuntimeStack
from tools.stoneage_recovered25_enemy_exp_runtime import load_recovered25_enemy_exp_runtime
from tools.stoneage_battle_round_model import (BattleCommand,BattleCombatProfile,OrdinaryAttackRolls,
    OrdinaryEscapeRolls,BATTLE_COM_WAIT,BATTLE_COM_ATTACK,BATTLE_COM_GUARD,BATTLE_COM_ESCAPE)
ROOT=Path(__file__).resolve().parents[1]
SHARED=ROOT/".shared-governance"

def lower(k,span):
    return (k*DENOM+span-1)//span

def reject(fn,needle):
    try:fn()
    except ValueError as exc:
        if needle not in str(exc):raise
    else:raise AssertionError("expected refusal: "+needle)

def derive(data,setup,exe):
    bound=BoundBasicAI(data=data,setup=setup)
    profile=load_runtime_bootstrap_file(SHARED/"game/RUNTIME-BOOTSTRAP-RECOVERED25-R1.json")
    gp=configured_file(data,setup_values(setup),"groupfile",["group*.txt"])
    from tools.pet_recovered25_rn_round import digest
    assert digest(gp)=="4a02f2a3fa3d2dcf5589d8a2a560313c35d5a0a7e5e0589cc8df5f7df159ea8f"
    _,groups,bad,_=parse_group(gp)
    assert not bad
    gs={}
    for row in groups:gs.setdefault(row["id"],row)
    referenced={eid for row in gs.values() for eid,w in zip(row["enemyids"],row["enemyprobs"]) if eid>=0 and w>0}
    assert len(referenced&set(bound.variants))==279
    class SourceSpawnStack(_FakeStack):
        spawn_group_enemies=Recovered25LocalRuntimeStack.spawn_group_enemies
    stack=SourceSpawnStack(profile)
    stack.enemy_exp_runtime=load_recovered25_enemy_exp_runtime(exe)
    area=stack.encounter_runtime.encounter_areas[0]
    stack.enemybase_runtime=SimpleNamespace(templates=bound.templates)
    coordinator=LocalRuntimeSessionCoordinator(stack=stack,persistence=InMemoryLocalPersistenceStore())
    checks=Counter(); round_checks=Counter(); examples={}; blocked={}; executed_profiles=set()
    first=None
    sequence=[]
    round_preflight_blocked={}; implicit_exp_variants=0
    for eid,variant in sorted(bound.variants.items()):
        template=bound.templates[variant.tempno]
        if variant.create_max<1 or template.size_class not in (0,1):
            blocked[str(eid)]="source capacity or size"
            continue
        opt=parse_candidate(variant.tactics_option)
        group=GroupBridge.from_group({"GROUP_ID":7,"ENEMY_ID1":eid,"CREATE_PROB1":100})
        stack.encounter_runtime=SimpleNamespace(encounter_areas=(area,),groups={7:group},enemies={eid:variant},
            static_data=HistoricalStaticData(encounter_areas=(area,),encounter_groups={7:group},enemy_variants={eid:variant}))
        session=LocalRuntimeSessionState(contract_id=profile.contract_id,world_profile=profile.runtime_world_profile,
            hometown_ordinal=1,player_position=MapPosition(1,0,0),player_state=_battle_player_state(),
            world_flags=frozenset({"source-bound-rn-test"}))
        req=stack.request_encounter_group(session,group_roll=0)
        ctx=coordinator.start_group_battle(session,req,entry_count_roll=1,selection_rolls=(0,),
            birth_rolls=(EnemyBirthRolls(0,(0,0,0,0),(0,1,2,3,0,1,2,3,0,1)),))
        spawn,=ctx.spawned_enemies;pid=spawn.participant.participant_id
        assert spawn.variant==variant and spawn.template==template
        if variant.exp_override==-1 and variant.duel_point<=0:
            assert spawn.participant.reward_exp==stack.enemy_exp_runtime.spawn_reward(spawn)>0
            implicit_exp_variants+=1
        ctx=coordinator.begin_persistent_group_battle(ctx,slots={"player":0,pid:10})
        state=ctx.persistent_battle_state
        if first is None:first=(ctx,pid)
        cursor=0
        for kind,weight,com in (("attack",opt.attack_weight,BATTLE_COM_ATTACK),
                ("guard",opt.guard_weight,BATTLE_COM_GUARD),("escape",opt.escape_weight,BATTLE_COM_ESCAPE)):
            if not weight:continue
            for mode in sorted({lower(cursor,opt.total_weight),lower(cursor+weight,opt.total_weight)-1}):
                rng=(mode,)
                if kind=="attack":
                    rng+=(0,) if opt.target_selection==1 else (0,0)
                commands,traces,opponents=bound.derive(coordinator,ctx,draws={pid:rng})
                assert set(commands)=={pid} and opponents=={"player"}
                assert commands[pid].command1==com
                assert commands[pid].command2==(0 if kind=="attack" else -1)
                assert tuple(x[1] for x in traces[pid].draws)==rng
                checks[kind]+=1
            cursor+=weight
            if spawn.participant.reward_exp is None or spawn.participant.reward_exp<0:
                round_preflight_blocked[str(eid)]={"raw_exp":variant.exp_override,"duelpoint":variant.duel_point,"reward_exp":spawn.participant.reward_exp}
                continue
            key=(variant.tactics_option,kind)
            if key in executed_profiles:continue
            executed_profiles.add(key)
            profile_map={"player":BattleCombatProfile(50,0,0,0,0,0),
                pid:BattleCombatProfile(spawn.participant.quick,0,template.earth,template.water,template.fire,template.wind)}
            rolls=OrdinaryAttackRolls(dodge_roll_1_10000=10000,critical_roll_1_10000=10000,
                damage_roll=0,guard_roll_1_100=1,minimum_damage_roll_0_1=1)
            rng=(lower(cursor-weight,opt.total_weight),)
            if kind=="attack":rng+=(0,) if opt.target_selection==1 else (0,0)
            kw={"enemy_escape_rolls":{pid:OrdinaryEscapeRolls(escape_roll_1_100=1)},
                "opponent_abio":{"player":False}} if kind=="escape" else {}
            updated,result,trace=bound.round(coordinator,ctx,draws={pid:rng},
                player_commands={"player":BattleCommand(BATTLE_COM_WAIT)},
                initiative_random_subtracts={"player":0,pid:0},profiles=profile_map,
                attack_rolls={pid:rolls} if kind=="attack" else {},defense_profile="newpower_70pct",**kw)
            assert result.after.turn==1 and updated.persistent_battle_state==result.after
            events=[e for e in result.round.events if e.participant_id==pid]
            assert len(events)==1 and ctx.persistent_battle_state==state
            round_checks[kind]+=1
            if kind=="guard" and not sequence:
                assert result.after.vary_overlay is not None and not result.after.vary_overlay.runtime_by_participant_id
                assert result.after.becomefox_overlay is not None and not result.after.becomefox_overlay.runtime_by_participant_id
                current=updated
                before=dict(state.hp_by_participant_id)
                for turn in (1,2,3):
                    if turn==1:
                        rr=result
                    else:
                        current,rr,_=bound.round(coordinator,current,draws={pid:rng},
                            player_commands={"player":BattleCommand(BATTLE_COM_WAIT)},
                            initiative_random_subtracts={"player":0,pid:0},profiles=profile_map,
                            attack_rolls={},defense_profile="newpower_70pct")
                    assert rr.after.turn==turn and dict(rr.after.hp_by_participant_id)==before
                    ev,=[ev for ev in rr.round.events if ev.participant_id==pid]
                    assert ev.result=="guard" and rr.after.last_commands[pid].command1==BATTLE_COM_GUARD
                    sequence.append({"turn":turn,"enemy":eid,"event":ev.result})
                assert ctx.persistent_battle_state.turn==0
            examples.setdefault(kind,{"enemy":eid,"template":variant.tempno,"event":events[0].result,
                "after_player_hp":result.after.hp_by_participant_id.get("player"),"phase":result.after.phase})
        assert cursor==opt.total_weight
    assert first is not None and all(round_checks.get(k,0)>0 for k in checks)
    ctx,pid=first
    reject(lambda:bound.derive(coordinator,ctx,draws={}),"exactly living enemies")
    reject(lambda:bound.derive(coordinator,ctx,draws={pid:(0,), "unknown":(0,)}),"exactly living enemies")
    s=ctx.spawned_enemies[0]
    badctx=replace(ctx,spawned_enemies=(replace(s,variant=replace(s.variant,tactics_option="gu:1")),))
    reject(lambda:bound.derive(coordinator,badctx,draws={pid:(0,)}),"changed source variant")
    badctx=replace(ctx,spawned_enemies=(replace(s,variant=replace(s.variant,tempno=-1)),))
    reject(lambda:bound.derive(coordinator,badctx,draws={pid:(0,)}),"changed source variant")
    reject(lambda:bound.derive(coordinator,replace(ctx,world_profile="tw10"),draws={pid:(0,)}),"recovered25")
    assert ctx.persistent_battle_state.turn==0
    # Two visible opponents in the real persistent battle state. The allied
    # pet's stats are controlled; the enemy row, template, birth and EXP are
    # the exact source-bound candidate. Select separate targets, not a
    # mutation of the resolved enemy command.
    dual=[]
    for selector in (1,2,3):
        choices=[v for v in bound.variants.values() if v.create_max>0 and
            bound.templates[v.tempno].size_class in (0,1) and
            parse_candidate(v.tactics_option).target_selection==selector and
            parse_candidate(v.tactics_option).attack_weight>0]
        if not choices:continue
        v=min(choices,key=lambda v:v.enemy_id);opt=parse_candidate(v.tactics_option)
        g=GroupBridge.from_group({"GROUP_ID":7,"ENEMY_ID1":v.enemy_id,"CREATE_PROB1":100})
        stack.encounter_runtime=SimpleNamespace(encounter_areas=(area,),groups={7:g},enemies={v.enemy_id:v},
          static_data=HistoricalStaticData(encounter_areas=(area,),encounter_groups={7:g},enemy_variants={v.enemy_id:v}))
        player=_battle_player_state()
        slot=PetSlot(0)
        pet=PetActor(slot=slot,variant_id=EnemyVariantId(v.enemy_id),template_id=PetTemplateId(v.tempno),
          runtime_object_id=None,state=MappingProxyType({"name":"controlled-ally","level":5,"hp":40,"max_hp":40,
          "attack":20,"defense":20,"quick":30,"ai":79,"exp":0,"max_exp":500}),skills=(),growth=None)
        player.pets[slot]=pet
        session=LocalRuntimeSessionState(contract_id=profile.contract_id,world_profile=profile.runtime_world_profile,
            hometown_ordinal=1,player_position=MapPosition(1,0,0),player_state=player,world_flags=frozenset({"dual-target"}))
        req=stack.request_encounter_group(session,group_roll=0)
        b=coordinator.start_group_battle(session,req,entry_count_roll=1,selection_rolls=(0,),
            birth_rolls=(EnemyBirthRolls(0,(0,0,0,0),(0,1,2,3,0,1,2,3,0,1)),),allied_pet_slots=(0,))
        spawn,=b.spawned_enemies;pid=spawn.participant.participant_id
        b=coordinator.begin_persistent_group_battle(b,slots={"player":0,"pet:0":5,pid:10})
        rngs=[((0,0) if selector==1 else (0,0,0),0),
              ((0,DENOM//2) if selector==1 else (0,0,DENOM//2),5)]
        if selector!=1 and opt.enemy_attack_ai_random_override:
            rngs.append(((0,DENOM-1),0 if selector==2 else 5))
        for draws,want in rngs:
            cmd,trace,opponents=bound.derive(coordinator,b,draws={pid:draws})
            assert opponents=={"player","pet:0"} and cmd[pid].command2==want
            prof={"player":BattleCombatProfile(50,0,0,0,0,0),"pet:0":BattleCombatProfile(30,0,0,0,0,0),
                  pid:BattleCombatProfile(spawn.participant.quick,0,spawn.template.earth,spawn.template.water,spawn.template.fire,spawn.template.wind)}
            rolls=OrdinaryAttackRolls(dodge_roll_1_10000=10000,critical_roll_1_10000=10000,
              damage_roll=0,guard_roll_1_100=1,minimum_damage_roll_0_1=1)
            result_ctx,res,_=bound.round(coordinator,b,draws={pid:draws},
                player_commands={"player":BattleCommand(BATTLE_COM_WAIT),"pet:0":BattleCommand(BATTLE_COM_WAIT)},
                initiative_random_subtracts={"player":0,"pet:0":0,pid:0},profiles=prof,
                attack_rolls={pid:rolls},defense_profile="newpower_70pct")
            assert res.after.turn==1 and res.after.last_commands[pid].command2==want
            assert result_ctx.persistent_battle_state==res.after and b.persistent_battle_state.turn==0
            dual.append({"selector":selector,"enemy":v.enemy_id,"target":want,"raw_draws":draws,
              "player_hp":res.after.hp_by_participant_id.get("player"),"pet_hp":res.after.hp_by_participant_id.get("pet:0")})
    assert len(dual)>=2 and {x["target"] for x in dual}=={0,5}
    assert len(sequence)==3
    from tools.stoneage_enemy_ai_model import parse_normal_enemy_ai_options
    absent=Counter()
    for row in bound.source_rows.values():
        opt=parse_normal_enemy_ai_options(row["tactics_option"])
        if opt.enemy_attack_ai_random_override is not None or opt.target_selection not in (2,3) or not (opt.attack_weight or any(opt.skill_weights)):continue
        absent["rows"]+=1
        try:parse_candidate(row["tactics_option"])
        except ValueError:absent["scope_or_syntax_open"]+=1;continue
        if row["act_condition_nonempty"] or row["tactics"]!=1:absent["condition_or_tactics_open"]+=1
        elif any(opt.skill_weights) or opt.magic_weight:absent["skill_magic_open"]+=1
        elif row["tempno"] not in bound.templates:absent["missing_template"]+=1
        else:absent["basic_future_candidate"]+=1
    assert absent["rows"]==76
    return {"schema":"stoneage.pet.recovered25.rn_bound_round.r1","source_bound_candidates":len(bound.variants),
        "group_referenced_candidates":279,"candidate_spawned_count":len(bound.variants)-len(blocked),
        "spawn_preflight_blocked":blocked,"round_preflight_blocked":round_preflight_blocked,
        "implicit_exp_source_variants":implicit_exp_variants,"command_endpoint_checks":dict(checks),"round_cases":dict(round_checks),
        "distinct_profile_action_rounds":len(executed_profiles),"round_examples":examples,
        "negative_checks":5,"same_source_guard_sequence":sequence,"dual_target_round_cases":dual,"absent_rn_hp_partition":dict(absent),"controlled_encounter_envelope":True,
        "shared_runtime_round_engine":True,"production_coordinator_changed":False,
        "full_original_game_verified":False,"official_closures":0,"npc_locked":True}

if __name__=="__main__":
    p=ArgumentParser();p.add_argument("--data",type=Path,required=True);p.add_argument("--setup",type=Path,required=True);p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.data,a.setup,a.exe),sort_keys=True))
