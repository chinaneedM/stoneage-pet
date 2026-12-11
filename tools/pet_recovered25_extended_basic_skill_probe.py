"""Actual original-table spawn to persistent skill readiness, controlled world."""
from argparse import ArgumentParser
from collections import Counter
from dataclasses import replace
import json
from pathlib import Path
from types import SimpleNamespace, MappingProxyType

from test_stoneage_local_runtime_session_coordinator import _FakeStack, _battle_player_state
from tools.pet_recovered25_extended_basic_skill_ai import ExtendedBasicSkillAI, draws_for
from tools.pet_recovered25_native_skill_loader import derive as load_native
from tools.pet_recovered25_ai_rn_native_target import derive as native_ai
from tools.stoneage_encount_chain_probe import configured_file, setup_values
from tools.pet_recovered25_rn_selector import DENOM
from tools.stoneage_local_runtime_core import load_runtime_bootstrap_file, LocalRuntimeSessionState
from tools.stoneage_local_runtime_session_coordinator import LocalRuntimeSessionCoordinator, InMemoryLocalPersistenceStore
from tools.stoneage_singleplayer_domain import (
    HistoricalStaticData, MapPosition, PetActor, PetSlot, EnemyVariantId, PetTemplateId,
)
from tools.stoneage_tw10_25_encounter_bridge import GroupBridge
from tools.stoneage_enemy_spawn_model import EnemyBirthRolls
from tools.stoneage_battle_status_model import BaseBattleStatusState
from tools.stoneage_recovered25_local_runtime_stack import Recovered25LocalRuntimeStack
from tools.stoneage_recovered25_enemy_exp_runtime import load_recovered25_enemy_exp_runtime
from tools.stoneage_battle_round_model import (
    BattleCommand, BattleCombatProfile, OrdinaryAttackRolls,
    BATTLE_COM_WAIT, BATTLE_COM_ATTACK, BATTLE_COM_GUARD, BATTLE_COM_NONE,
)

ROOT = Path(__file__).resolve().parents[1]
SHARED = ROOT / ".shared-governance"


def derive(data, setup, exe, archive):
    bound = ExtendedBasicSkillAI(data=data, setup=setup)
    boot = load_runtime_bootstrap_file(SHARED / "game/RUNTIME-BOOTSTRAP-RECOVERED25-R1.json")
    class SourceSpawnStack(_FakeStack):
        spawn_group_enemies = Recovered25LocalRuntimeStack.spawn_group_enemies
    stack = SourceSpawnStack(boot)
    stack.enemy_exp_runtime = load_recovered25_enemy_exp_runtime(exe)
    area = stack.encounter_runtime.encounter_areas[0]
    stack.enemybase_runtime = SimpleNamespace(templates=bound.templates)
    coordinator = LocalRuntimeSessionCoordinator(stack=stack, persistence=InMemoryLocalPersistenceStore())
    counts, target_counts, blocked = Counter(), Counter(), {}
    first = None
    case_results = []
    hp_differentials = 0
    for key, e in sorted(bound.extra_cases.items()):
        eid, sid = e["enemy"], e["skill_id"]
        v = bound.variants[eid]
        template = bound.templates[v.tempno]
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
        if first is None:
            first = ctx, pid, tuple(e["draws"])
        for target in (0,5):
            draw=draws_for(e["option"],e["slot"],target)
            cmds, traces, allies = bound.derive(coordinator, ctx, draws={pid:draw}, prior_targets={pid:-1})
            command = cmds[pid]
            skill, selection = traces[pid]
            assert skill == sid and selection.decision.skill_slot == e["slot"]
            assert selection.decision.target_slot == target and allies == {"player", "pet:0"}
            profiles = {"player":BattleCombatProfile(50,0,0,0,0,0),
                "pet:0":BattleCombatProfile(30,0,0,0,0,0),
                pid:BattleCombatProfile(spawn.participant.quick,0,template.earth,
                                      template.water,template.fire,template.wind)}
            rolls = OrdinaryAttackRolls(dodge_roll_1_10000=10000, critical_roll_1_10000=10000,
                damage_roll=0, guard_roll_1_100=1, minimum_damage_roll_0_1=1)
            before = dict(state.hp_by_participant_id)
            updated, result, _ = bound.round(coordinator, ctx, draws={pid:draw}, prior_targets={pid:-1},
                player_commands={"player":BattleCommand(BATTLE_COM_WAIT), "pet:0":BattleCommand(BATTLE_COM_WAIT)},
                initiative_random_subtracts={"player":0,"pet:0":0,pid:0},
                profiles=profiles, attack_rolls={pid:rolls} if sid == 1 else {},
                defense_profile="newpower_70pct", tie_break_order=("player","pet:0",pid))
            assert updated.persistent_battle_state == result.after
            assert result.after.turn == 1 and state.turn == 0 and dict(state.hp_by_participant_id) == before
            assert result.after.last_commands[pid] == command
            event, = [ev for ev in result.round.events if ev.participant_id == pid]
            if sid in (-1, 580):
                assert not command.input_complete and command.command1 == BATTLE_COM_NONE
                assert command.command2 == -1 and event.result == "skipped_incomplete"
                assert dict(result.after.hp_by_participant_id) == before
            elif sid == 0:
                assert command.input_complete and command.command1 == BATTLE_COM_NONE
                assert command.command2 == target and event.result == "status_no_action"
                assert dict(result.after.hp_by_participant_id) == before
            elif sid == 2:
                assert command.input_complete and command.command1 == BATTLE_COM_GUARD
                assert command.command2 == target and event.result == "guard"
                assert dict(result.after.hp_by_participant_id) == before
            else:
                assert command.input_complete and command.command1 == BATTLE_COM_ATTACK
                assert command.command2 == target and event.resolved_target_slot == target
                victim = {0:"player",5:"pet:0"}[target]
                assert event.damage > 0 and result.after.hp_by_participant_id[victim] < before[victim]
                assert all(result.after.hp_by_participant_id[k] == value
                           for k, value in before.items() if k != victim)
                hp_differentials += 1
                target_counts[str(target)] += 1
            counts[str(sid)] += 1
            case_results.append({"enemy":eid,"slot":e["slot"],"skill":sid,"target":target,
                "draws":draw,"event":event.result,"damage":event.damage})
    assert not blocked and counts=={"1":76,"2":32}
    assert hp_differentials==76 and target_counts=={"0":38,"5":38}
    ep=configured_file(data,setup_values(setup),"enemyfile",["enemy*.txt"])
    cases={}
    for key,e in sorted(bound.extra_cases.items()):
        for target in (0,5):
            cases[f"{key}:{target}"]={**e,"draws":draws_for(e["option"],e["slot"],target),
                "expected_target":target,"outer":{"function":"all","side":1,
                    "initial_work":{"0":2,"3":1,"4":9}}}
    def continuation(cpu,obs,window,skills,records,ptr,stride):
        raw=native_ai(archive,exe,ep,libc_adapters=True,loaded_skill_session=(cpu,cases))
        receipts=[]; failures=[]
        for key,v in sorted(raw["cases"].items()):
            e=cases[key];sid=e["skill_id"];target=e["expected_target"]
            n=v["normal_calls"];u=v["use_calls"]
            skill=[[w["field"],w["value"]] for w in v["skill_work_writes"]]
            outer=[[w["field"],w["value"]] for w in v["outer_work_writes"]]
            want=[[3,sid],[4,target],[0,3]]
            ok=(v["returned"] and v["eax"]==1 and not v["boundary"] and
                len(n)==len(u)==1 and n[0].get("eax")==u[0].get("eax")==1 and
                n[0].get("command")==sid and n[0].get("target")==target and
                u[0]["slot"]==e["slot"] and u[0]["target"]==target and
                skill==outer==want and v["final_work"]=={0:3,3:sid,4:target} and
                len(v["raw_draws_used"])==len(e["draws"]))
            if not ok:failures.append({"key":key,"actual":v})
            receipts.append({"key":key,"matched":ok,"draws":e["draws"],"skill_writes":skill,
                             "outer_writes":outer,"final_work":v["final_work"]})
        return {"cases":receipts,"failures":failures,"matches":len(receipts)-len(failures)}
    result=load_native(archive,exe,data,setup,continuation=continuation)
    assert result["original_loader_returned"] and result["lookup_matrix_verified"]
    native=result["continuation"]
    return {"schema":"stoneage.pet.recovered25.extended_basic_skill_ai.r1",
        "new_slots":len(bound.extra_cases),"total_slots":len(bound.slots),
        "new_slot_variants":len({x["enemy"] for x in bound.extra_cases.values()}),
        "total_variants":len(bound.variants),"round_counts":dict(counts),
        "damage_differentials":hp_differentials,"rounds":case_results,"native":native,
        "controlled_encounter_envelope":True,"explicit_controlled_tie_order":True,"original_full_round_executed":False,
        "production_coordinator_changed":False,"official_closures":0,"npc_locked":True}

if __name__=="__main__":
    p=ArgumentParser()
    for k in ("archive","exe","data","setup"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.data,a.setup,a.exe,a.archive),sort_keys=True))
