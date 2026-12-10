"""Actual original-table spawn to persistent skill readiness, controlled world."""
from argparse import ArgumentParser
from collections import Counter
from dataclasses import replace
import json
from pathlib import Path
from types import SimpleNamespace, MappingProxyType

from test_stoneage_local_runtime_session_coordinator import _FakeStack, _battle_player_state
from tools.pet_recovered25_bound_skill_readiness import BoundSkillReadinessAI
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


def derive(data, setup, exe):
    bound = BoundSkillReadinessAI(data=data, setup=setup)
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
    mixed = None
    sequential = []
    hp_differentials = 0
    for key, e in sorted(bound.cases.items()):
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
        slot = PetSlot(0)
        player.pets[slot] = PetActor(slot=slot, variant_id=EnemyVariantId(eid),
            template_id=PetTemplateId(v.tempno), runtime_object_id=None,
            state=MappingProxyType({"name": "controlled-ally", "level": 5, "hp": 500,
              "max_hp": 500, "attack": 20, "defense": 20, "quick": 30, "ai": 79,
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
        if eid == 1886 and e["slot"] == 0:
            mixed = ctx, pid, spawn, template
        for draw, target in ((tuple(e["draws"]), 0),
                             ((*e["draws"][:-1], 3*DENOM//4), 5)):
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
                defense_profile="newpower_70pct")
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
    assert first is not None
    assert sum(counts.values()) == 2*(36-len(blocked))
    ctx, pid, draw = first
    failures = []
    def reject(label, fn, needle):
        try:
            fn()
        except ValueError as exc:
            assert needle in str(exc), str(exc)
            failures.append(label)
        else:
            raise AssertionError("unexpected acceptance: " + label)
    reject("missing_rng", lambda:bound.derive(coordinator,ctx,draws={},prior_targets={pid:-1}),"exact living")
    reject("missing_prior", lambda:bound.derive(coordinator,ctx,draws={pid:draw},prior_targets={}),"exact living")
    reject("cross_profile", lambda:bound.derive(coordinator,replace(ctx,world_profile="tw10"),
        draws={pid:draw},prior_targets={pid:-1}),"recovered25")
    s = ctx.spawned_enemies[0]
    forged = replace(ctx, spawned_enemies=(replace(s,variant=replace(s.variant,tactics_option="gu:1")),))
    reject("forged_variant", lambda:bound.derive(coordinator,forged,draws={pid:draw},
        prior_targets={pid:-1}),"changed source variant")
    forged_template = replace(ctx, spawned_enemies=(replace(s,template=replace(s.template,
        skill_slot_ids=tuple(99999 for _ in s.template.skill_slot_ids))),))
    reject("forged_template", lambda:bound.derive(coordinator,forged_template,draws={pid:draw},
        prior_targets={pid:-1}),"changed source template")
    st = ctx.persistent_battle_state
    statuses = dict(st.base_status_runtime_by_participant_id)
    statuses[pid] = replace(statuses[pid],status=BaseBattleStatusState(sleep=1))
    status_ctx = replace(ctx,persistent_battle_state=replace(st,base_status_runtime_by_participant_id=statuses))
    reject("active_status", lambda:bound.derive(coordinator,status_ctx,draws={pid:draw},
        prior_targets={pid:-1}),"active status")
    assert mixed is not None, "mixed source variant not admitted"
    mc, mp, ms, mt = mixed
    prof = {"player":BattleCombatProfile(50,0,0,0,0,0),
            "pet:0":BattleCombatProfile(30,0,0,0,0,0),
            mp:BattleCombatProfile(ms.participant.quick,0,mt.earth,mt.water,mt.fire,mt.wind)}
    old = -1
    before = dict(mc.persistent_battle_state.hp_by_participant_id)
    for slot_index, target in ((0,5),(1,0),(2,5),(3,0),(4,5),(5,0),(0,0),(1,5)):
        e = bound.cases[f"source:1886:{slot_index}"]
        rd = (*e["draws"][:-1], DENOM//4 if target == 0 else 3*DENOM//4)
        if sequential:
            reject("prior_target_drift" if len(sequential)==1 else "prior_target_drift_"+str(len(sequential)),
                lambda:bound.derive(coordinator,mc,draws={mp:rd},prior_targets={mp:10}),"prior target differs")
        prev = mc.persistent_battle_state
        mc, result, traces = bound.round(coordinator,mc,draws={mp:rd},prior_targets={mp:old},
            player_commands={"player":BattleCommand(BATTLE_COM_WAIT),"pet:0":BattleCommand(BATTLE_COM_WAIT)},
            initiative_random_subtracts={"player":0,"pet:0":0,mp:0},profiles=prof,attack_rolls={},
            defense_profile="newpower_70pct")
        cmd = result.after.last_commands[mp]
        event, = [ev for ev in result.round.events if ev.participant_id == mp]
        assert traces[mp][0] == e["skill_id"] and traces[mp][1].decision.target_slot == target
        assert cmd.command1 == BATTLE_COM_NONE and cmd.input_complete == (slot_index==0)
        assert cmd.command2 == (target if slot_index==0 else old)
        assert event.result == ("status_no_action" if slot_index==0 else "skipped_incomplete")
        assert result.after.turn == prev.turn+1 and dict(result.after.hp_by_participant_id)==before
        assert dict(prev.hp_by_participant_id)==before
        old = cmd.command2
        sequential.append({"turn":result.after.turn,"slot":slot_index,"selected_target":target,
                           "stored_target":old,"ready":cmd.input_complete,"result":event.result})
    return {"schema":"stoneage.pet.recovered25.bound_skill_readiness_round.r2",
        "same_variant_sequence":sequential,"hp_differentials":hp_differentials,
        "qualified_source_slots":36, "actual_spawn_rounds":sum(counts.values()),
        "skill_round_counts":dict(counts), "attack_target_counts":dict(target_counts),
        "blocked_source_slots":blocked, "negative_checks":failures,
        "controlled_encounter_envelope":True, "original_full_round_executed":False,
        "production_coordinator_changed":False, "official_closures":0, "npc_locked":True}


if __name__ == "__main__":
    p = ArgumentParser()
    for key in ("data", "setup", "exe"):
        p.add_argument("--"+key,type=Path,required=True)
    a = p.parse_args()
    print(json.dumps(derive(a.data,a.setup,a.exe),sort_keys=True))
