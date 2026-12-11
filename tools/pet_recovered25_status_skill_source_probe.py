"""StatusChange source placement to reconstructed first-round preflight.
No new unified admission: original callback work mutation and active-status AI
continuation remain separate acceptance gates. Controlled combat inputs.
"""
from argparse import ArgumentParser
from collections import Counter
from dataclasses import replace
import json
from pathlib import Path
from types import SimpleNamespace, MappingProxyType

from test_stoneage_local_runtime_session_coordinator import _FakeStack, _battle_player_state
from tools.pet_recovered25_extended_basic_skill_ai import ExtendedBasicSkillAI, draws_for
from tools.stoneage_encount_chain_probe import configured_file, setup_values, parse_enemy
from tools.stoneage_recovered25_encounter_runtime import _enemy
from tools.stoneage_recovered25_petskill_runtime import load_recovered25_petskill_runtime
from tools.stoneage_enemy_ai_petskill_bridge import resolve_enemy_ai_statuschange_petskill_command
from tools.stoneage_enemy_ai_model import EnemyAiTarget
from tools.stoneage_battle_state_model import resolve_persistent_ordinary_round
from tools.pet_recovered25_rn_selector import PROFILE, select_recovered25
from tools.pet_recovered25_extended_basic_skill_ai import CENSUS
from zipfile import ZipFile
from tools.pet_recovered25_rn_selector import DENOM
from tools.stoneage_local_runtime_core import load_runtime_bootstrap_file, LocalRuntimeSessionState
from tools.stoneage_local_runtime_session_coordinator import LocalRuntimeSessionCoordinator, InMemoryLocalPersistenceStore
from tools.stoneage_singleplayer_domain import (
    HistoricalStaticData, MapPosition, PetActor, PetSlot, EnemyVariantId, PetTemplateId,
)
from tools.stoneage_tw10_25_encounter_bridge import GroupBridge
from tools.stoneage_enemy_spawn_model import EnemyBirthRolls
from tools.stoneage_battle_status_model import BaseBattleStatusState, BaseStatusCombatProfile, BaseStatusTurnRolls, BASE_STATUS_NAME_BY_INDEX
from tools.stoneage_recovered25_local_runtime_stack import Recovered25LocalRuntimeStack
from tools.stoneage_recovered25_enemy_exp_runtime import load_recovered25_enemy_exp_runtime
from tools.stoneage_battle_round_model import (
    BattleCommand, BattleCombatProfile, OrdinaryAttackRolls,
    BATTLE_COM_WAIT, BATTLE_COM_ATTACK, BATTLE_COM_S_STATUSCHANGE, battle_command3_low, battle_command3_high,
)

ROOT = Path(__file__).resolve().parents[1]
SHARED = ROOT / ".shared-governance"


def derive(data, setup, exe, *, continuation=False):
    bound = ExtendedBasicSkillAI(data=data, setup=setup)
    boot = load_runtime_bootstrap_file(SHARED / "game/RUNTIME-BOOTSTRAP-RECOVERED25-R1.json")
    class SourceSpawnStack(_FakeStack):
        spawn_group_enemies = Recovered25LocalRuntimeStack.spawn_group_enemies
    stack = SourceSpawnStack(boot)
    stack.enemy_exp_runtime = load_recovered25_enemy_exp_runtime(exe)
    area = stack.encounter_runtime.encounter_areas[0]
    stack.enemybase_runtime = SimpleNamespace(templates=bound.templates)
    coordinator = LocalRuntimeSessionCoordinator(stack=stack, persistence=InMemoryLocalPersistenceStore())
    with ZipFile(CENSUS) as z:
        census=json.loads(z.read(z.namelist()[0]))
    candidates=[x for x in census["priority_candidates"] if x["callback"]=="PETSKILL_StatusChange"]
    assert Counter(x["skill"] for x in candidates)=={60:20,61:4,80:17,90:25,100:8,110:6}
    assert len({x["enemy"] for x in candidates})==73
    runtime=load_recovered25_petskill_runtime(data_dir=data,setup=setup)
    ep=configured_file(data,setup_values(setup),"enemyfile",["enemy*.txt"])
    _,rows,bad,_,_=parse_enemy(ep);assert not bad
    byid={}
    for row in rows:byid.setdefault(row["id"],row)
    counts, outcomes, blocked=Counter(), Counter(), {}
    case_results=[];negative_checks=[];continuations=[];continuation_keys=set()
    for e in candidates:
        eid,sid,slot=e["enemy"],e["skill"],e["slot"]
        key=f"{eid}:{slot}"
        v=_enemy(byid[eid]);template=bound.templates[v.tempno]
        assert e["template"]==v.tempno and template.skill_slot_ids[slot]==sid
        assert runtime.skills[sid].function_name=="PETSKILL_StatusChange"
        if v.create_max < 1 or template.size_class not in (0, 1):
            blocked[key] = "source capacity/size outside controlled spawn"
            continue
        # Group membership was verified from the original group table. This
        # single-variant encounter envelope itself is controlled, not original geography.
        group = GroupBridge.from_group({"GROUP_ID": 7, "ENEMY_ID1": eid, "CREATE_PROB1": 100})
        stack.encounter_runtime = SimpleNamespace(encounter_areas=(area,), groups={7: group},
            enemies={eid: v}, static_data=HistoricalStaticData(encounter_areas=(area,),
            encounter_groups={7: group}, enemy_variants={eid: v}))
        player = _battle_player_state()
        player.character = replace(player.character, fields=MappingProxyType({**player.character.fields, 'hp':100000, 'max_hp':100000}))
        slot = PetSlot(0)
        player.pets[slot] = PetActor(slot=slot, variant_id=EnemyVariantId(eid),
            template_id=PetTemplateId(v.tempno), runtime_object_id=None,
            state=MappingProxyType({"name": "controlled-ally", "level": 5, "hp": 100000,
              "max_hp": 100000, "attack": 20, "defense": 20, "quick": 30, "ai": 79,
              "exp": 0, "max_exp": 500}), skills=(), growth=None)
        live = LocalRuntimeSessionState(contract_id=boot.contract_id,
            world_profile=boot.runtime_world_profile, hometown_ordinal=1,
            player_position=MapPosition(1, 0, 0), player_state=player,
            world_flags=frozenset({"source-bound-basic-skill"}))
        req = stack.request_encounter_group(live, group_roll=0)
        ctx = coordinator.start_group_battle(live, req, entry_count_roll=1,
            selection_rolls=(0,), birth_rolls=(EnemyBirthRolls(0, (0,0,0,0),
            (0,1,2,3,0,1,2,3,0,1)),), allied_pet_slots=(0,))
        spawn, = ctx.spawned_enemies
        pid = spawn.participant.participant_id
        assert spawn.variant == v and spawn.template == template
        if spawn.participant.reward_exp is None or spawn.participant.reward_exp < 0:
            blocked[key] = "source reward EXP outside current persistent seam"
            continue
        ctx = coordinator.begin_persistent_group_battle(ctx, slots={"player":0, "pet:0":5, pid:10})
        state = ctx.persistent_battle_state
        targets=(EnemyAiTarget(0,"player","player",100000),EnemyAiTarget(5,"pet:0","pet",100000))
        for target in (0,5):
            draw=draws_for(v.tactics_option,e["slot"],target)
            decision=select_recovered25(v.tactics_option,targets,raw_draws=draw,profile=PROFILE).decision
            assert decision.kind=="skill" and decision.skill_slot==e["slot"] and decision.target_slot==target
            submission=resolve_enemy_ai_statuschange_petskill_command(spawn,skill_slot=e["slot"],
                target_slot=target,petskill_runtime=runtime)
            command=submission.command
            assert submission.participant_id==pid and submission.skill_id==sid
            assert command.command1==BATTLE_COM_S_STATUSCHANGE and command.command2==target and command.input_complete
            name=BASE_STATUS_NAME_BY_INDEX[battle_command3_low(command.command3)]
            turn=battle_command3_high(command.command3)
            victim={0:"player",5:"pet:0"}[target]
            # Controlled fixed luck 60 ensures eligible success even at the
            # worst admitted level delta; no claim of source fixed luck.
            profiles={"player":BattleCombatProfile(50,0,0,0,0,0),
                "pet:0":BattleCombatProfile(30,0,0,0,0,0),
                pid:BattleCombatProfile(spawn.participant.quick,60,template.earth,template.water,template.fire,template.wind)}
            rolls=OrdinaryAttackRolls(dodge_roll_1_10000=10000,critical_roll_1_10000=10000,
                damage_roll=0,guard_roll_1_100=1,minimum_damage_roll_0_1=1)
            kwargs=dict(commands={"player":BattleCommand(BATTLE_COM_WAIT),"pet:0":BattleCommand(BATTLE_COM_WAIT),pid:command},
                initiative_random_subtracts={"player":0,"pet:0":0,pid:0},
                profiles=profiles,attack_rolls={pid:rolls},defense_profile="newpower_70pct",
                tie_break_order=("player","pet:0",pid),
                command_setup_effects_by_participant_id={pid:submission.setup_effects},
                base_status_combat_profiles_by_participant_id={victim:BaseStatusCombatProfile(25,25,25,25)},
                base_status_rolls_by_participant_id={victim:BaseStatusTurnRolls(confusion_action_roll_1_100=100)} if name=="confusion" else {})
            before=dict(state.hp_by_participant_id)
            if not negative_checks:
                try:resolve_persistent_ordinary_round(state,**kwargs)
                except ValueError as exc:
                    assert "eligible base status check requires RAND" in str(exc),str(exc)
                    negative_checks.append("missing_eligible_status_rng")
                else:raise AssertionError("missing status draw admitted")
            for rng in (1,100):
                result=resolve_persistent_ordinary_round(state,**kwargs,status_application_rolls_by_attack_id={pid:rng})
                event,=[ev for ev in result.round.events if ev.participant_id==pid and ev.command1==BATTLE_COM_S_STATUSCHANGE]
                assert event.damage>0 and event.resolved_target_slot==target
                app=event.status_application_resolution
                assert app is not None and app.check.eligible and app.check.rng_consumed and app.check.roll_1_100==rng
                assert app.check.status==name and app.check.success==(rng<app.check.source_probability_value)
                assert app.check.success==(rng==1)
                want_turn=((turn+1)//2 if name=="drunk" else turn+1) if rng==1 else None
                assert app.turn_written==want_turn
                assert result.after.turn==1 and state.turn==0 and dict(state.hp_by_participant_id)==before
                assert result.after.hp_by_participant_id[victim]<before[victim]
                assert all(result.after.hp_by_participant_id[k]==hp for k,hp in before.items() if k!=victim)
                assert result.after.last_commands[pid]==command
                final=result.after.base_status_runtime_by_participant_id[victim].status
                assert all(getattr(final,n)==0 for n in BASE_STATUS_NAME_BY_INDEX.values() if n!=name)
                counter=getattr(final,name)
                assert counter==0 if rng==100 else 0<=counter<=want_turn
                if continuation and rng==1 and (sid,target) not in continuation_keys:
                    # Only the authenticated six attack-only options enter this
                    # probe. Keep the prior first-round report unchanged.
                    corrected=replace(submission.setup_effects,defense_power=None)
                    first_kwargs={**kwargs,"command_setup_effects_by_participant_id":{pid:corrected}}
                    first=resolve_persistent_ordinary_round(state,**first_kwargs,
                        status_application_rolls_by_attack_id={pid:1})
                    assert first.after.hp_by_participant_id==result.after.hp_by_participant_id
                    assert first.after.base_status_runtime_by_participant_id==result.after.base_status_runtime_by_participant_id
                    current=first.after
                    steps=[]
                    initial_count=getattr(current.base_status_runtime_by_participant_id[victim].status,name)
                    assert 0<initial_count<=want_turn
                    wait_kwargs=dict(commands={k:BattleCommand(BATTLE_COM_WAIT) for k in ("player","pet:0",pid)},
                        initiative_random_subtracts=kwargs["initiative_random_subtracts"],
                        profiles=profiles,attack_rolls={},defense_profile="newpower_70pct",
                        tie_break_order=kwargs["tie_break_order"],
                        base_status_rolls_by_participant_id=kwargs["base_status_rolls_by_participant_id"])
                    # Branch from the exact same immutable post-hit state.
                    # Existing non-sleep status blocks another application;
                    # a positive physical hit clears sleep before status check.
                    extra={}
                    if name!="sleep":
                        repeat_hit=resolve_persistent_ordinary_round(current,**first_kwargs)
                        rev,=[ev for ev in repeat_hit.round.events if ev.participant_id==pid and ev.command1==BATTLE_COM_S_STATUSCHANGE]
                        app2=rev.status_application_resolution
                        assert rev.damage>0 and app2 is not None
                        assert app2.check.blocked_by_existing_status and not app2.check.eligible
                        assert not app2.check.rng_consumed and not app2.check.success and app2.turn_written is None
                        assert app2.status_before==app2.status_after
                        extra["repeat_hit"]={"blocked":True,"rng_consumed":False,
                            "damage":rev.damage,"counter_before":getattr(app2.status_before,name),
                            "counter_after":getattr(app2.status_after,name)}
                    else:
                        wake_kwargs={**wait_kwargs,"commands":{**wait_kwargs["commands"],
                            pid:BattleCommand(BATTLE_COM_ATTACK,command2=target)},
                            "attack_rolls":{pid:rolls}}
                        wake=resolve_persistent_ordinary_round(current,**wake_kwargs)
                        wev,=[ev for ev in wake.round.events if ev.participant_id==pid and ev.command1==BATTLE_COM_ATTACK]
                        assert wev.damage>0
                        assert wake.after.base_status_runtime_by_participant_id[victim].status.sleep==0
                        assert wake.after.base_status_runtime_by_participant_id[victim].damage_count>current.base_status_runtime_by_participant_id[victim].damage_count
                        extra["sleep_positive_hit_wake"]={"damage":wev.damage,"after":0}
                        # The status payload is evaluated after wakeup, hence
                        # another sleep attack requires a new application RNG.
                        sleep_again=resolve_persistent_ordinary_round(current,**first_kwargs,
                            status_application_rolls_by_attack_id={pid:1})
                        sev,=[ev for ev in sleep_again.round.events if ev.participant_id==pid and ev.command1==BATTLE_COM_S_STATUSCHANGE]
                        app2=sev.status_application_resolution
                        assert sev.damage>0 and app2.check.eligible and app2.check.rng_consumed and app2.check.success
                        assert app2.status_before.sleep==0 and app2.turn_written==want_turn
                        extra["sleep_reapply_after_wake"]={"rng_consumed":True,"turn_written":app2.turn_written}
                    if name=="confusion":
                        rewrite_kwargs={**wait_kwargs,"attack_rolls":{victim:rolls},
                            "base_status_rolls_by_participant_id":{victim:BaseStatusTurnRolls(
                                confusion_action_roll_1_100=1,confusion_side_roll_0_1=1,
                                confusion_pos_roll_0_9=9)}}
                        rewrite=resolve_persistent_ordinary_round(current,**rewrite_kwargs)
                        ct,=[ev.status_tick_resolution for ev in rewrite.round.events
                             if ev.participant_id==victim and ev.status_tick_resolution is not None]
                        attack,=[ev for ev in rewrite.round.events if ev.participant_id==victim and ev.command1==BATTLE_COM_ATTACK and ev.status_tick_resolution is None]
                        assert ct.confusion_rewrote_command and ct.target_override==10
                        assert attack.resolved_target_slot==10 and attack.damage>0
                        extra["confusion_rewrite"]={"target":10,"damage":attack.damage}
                    for expected in range(initial_count-1,-1,-1):
                        prior=current
                        runtime_before=prior.base_status_runtime_by_participant_id[victim]
                        follow=resolve_persistent_ordinary_round(prior,**wait_kwargs)
                        current=follow.after
                        tick,=[ev.status_tick_resolution for ev in follow.round.events
                            if ev.participant_id==victim and ev.status_tick_resolution is not None]
                        assert tick.status_before==runtime_before.status
                        assert tick.status_after==current.base_status_runtime_by_participant_id[victim].status
                        assert getattr(tick.status_after,name)==expected
                        assert current.turn==prior.turn+1
                        assert tick.can_move_before_decrement==(name not in ("stone","sleep"))
                        assert tick.can_move_after_tick==(name not in ("stone","sleep") or expected==0)
                        assert tick.command_override==("none" if name in ("stone","sleep") else None)
                        assert tick.poison_damage==(1 if name=="poison" and expected>0 else 0)
                        assert current.hp_by_participant_id[victim]==prior.hp_by_participant_id[victim]-tick.poison_damage
                        assert (name in tick.expired_statuses)==(expected==0)
                        if name=="drunk" and expected==0:
                            assert tick.work_quick_after==2*runtime_before.work_quick
                        steps.append({"before":expected+1,"after":expected,"turn":current.turn,
                            "can_move_before":tick.can_move_before_decrement,
                            "can_move_after":tick.can_move_after_tick,"override":tick.command_override,
                            "poison_damage":tick.poison_damage,"expired":list(tick.expired_statuses)})
                    assert getattr(current.base_status_runtime_by_participant_id[victim].status,name)==0
                    again=resolve_persistent_ordinary_round(current,**first_kwargs,
                        status_application_rolls_by_attack_id={pid:1})
                    ev,=[ev for ev in again.round.events if ev.participant_id==pid and ev.command1==BATTLE_COM_S_STATUSCHANGE]
                    assert ev.status_application_resolution.check.success
                    assert ev.status_application_resolution.turn_written==want_turn
                    continuations.append({"skill":sid,"enemy":eid,"target":target,"status":name,
                        "first_counter":initial_count,"steps":steps,"reapplied_after_expiry":True,
                        "attack_only_callback_setup":True,**extra})
                    continuation_keys.add((sid,target))
                counts[str(sid)]+=1;outcomes["success" if rng==1 else "failure"]+=1
                case_results.append({"enemy":eid,"slot":e["slot"],"skill":sid,"target":target,
                    "draws":draw,"status":name,"source_turn":turn,"status_roll":rng,
                    "probability":app.check.source_probability_value,"damage":event.damage,
                    "turn_written":app.turn_written,"final_counter":counter,
                    "command3":command.command3,"attack_setup":submission.setup_effects.attack_power,
                    "defense_setup":submission.setup_effects.defense_power})
    assert not blocked and len(case_results)==320 and outcomes=={"success":160,"failure":160}
    if continuation:assert len(continuations)==12 and len(continuation_keys)==12
    return {"schema":"stoneage.pet.recovered25.status_skill_source_preflight.r1",
        "persistent_status_continuation_cases":continuations,
        "persistent_status_continuation_checked":continuation,
        "candidate_slots":80,"candidate_variants":73,"rounds":case_results,
        "round_counts":dict(counts),"outcomes":dict(outcomes),"negative_checks":negative_checks,
        "controlled_combat_profile":True,"native_callback_setup_verified":False,
        "active_status_ai_continuation_verified":False,"new_admissions":0,
        "official_closures":0,"npc_locked":True}

if __name__=="__main__":
    p=ArgumentParser()
    for k in ("data","setup","exe"):p.add_argument("--"+k,type=Path,required=True)
    p.add_argument("--continuation",action="store_true")
    a=p.parse_args();print(json.dumps(derive(a.data,a.setup,a.exe,continuation=a.continuation),sort_keys=True))
