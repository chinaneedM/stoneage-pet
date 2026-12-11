"""Unified actual source-bound ordinary AI, controlled encounter envelope."""
from argparse import ArgumentParser
from collections import Counter
from dataclasses import replace
import json
from pathlib import Path
from types import SimpleNamespace, MappingProxyType

from test_stoneage_local_runtime_session_coordinator import _FakeStack, _battle_player_state
from tools.pet_recovered25_unified_bound_ai import UnifiedBoundAI
from tools.pet_recovered25_direct_outer_commit import verify_archive
from tools.pet_recovered25_rn_selector import DENOM, parse_candidate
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
    BATTLE_COM_ESCAPE, OrdinaryEscapeRolls,
)

ROOT = Path(__file__).resolve().parents[1]
SHARED = ROOT / ".shared-governance"


def derive(data, setup, exe):
    bound = UnifiedBoundAI(data=data, setup=setup)
    assert len(bound.basic_ids)==293 and len(bound.skill_ids)==27 and len(bound.variants)==320
    boot = load_runtime_bootstrap_file(SHARED / "game/RUNTIME-BOOTSTRAP-RECOVERED25-R1.json")
    class SourceSpawnStack(_FakeStack):
        spawn_group_enemies = Recovered25LocalRuntimeStack.spawn_group_enemies
    stack=SourceSpawnStack(boot)
    stack.enemy_exp_runtime=load_recovered25_enemy_exp_runtime(exe)
    area=stack.encounter_runtime.encounter_areas[0]
    stack.enemybase_runtime=SimpleNamespace(templates=bound.templates)
    coordinator=LocalRuntimeSessionCoordinator(stack=stack,persistence=InMemoryLocalPersistenceStore())
    birth=EnemyBirthRolls(0,(0,0,0,0),(0,1,2,3,0,1,2,3,0,1))
    def spawn(ids):
        vs={eid:bound.variants[eid] for eid in ids}
        cfg={"GROUP_ID":7}
        for i,eid in enumerate(ids,1):
            cfg[f"ENEMY_ID{i}"]=eid
            cfg[f"CREATE_PROB{i}"]=50
        group=GroupBridge.from_group(cfg)
        stack.encounter_runtime=SimpleNamespace(encounter_areas=(area,),groups={7:group},
            enemies=vs,static_data=HistoricalStaticData(encounter_areas=(area,),
                encounter_groups={7:group},enemy_variants=vs))
        player=_battle_player_state()
        slot=PetSlot(0)
        player.pets[slot]=PetActor(slot=slot,variant_id=EnemyVariantId(1886),
            template_id=PetTemplateId(bound.variants[1886].tempno),runtime_object_id=None,
            state=MappingProxyType({"name":"controlled-ally","level":5,"hp":500,"max_hp":500,
                "attack":20,"defense":20,"quick":30,"ai":79,"exp":0,"max_exp":500}),skills=(),growth=None)
        live=LocalRuntimeSessionState(contract_id=boot.contract_id,world_profile=boot.runtime_world_profile,
            hometown_ordinal=1,player_position=MapPosition(1,0,0),player_state=player,
            world_flags=frozenset({"unified-bound-ai"}))
        req=stack.request_encounter_group(live,group_roll=0)
        ctx=coordinator.start_group_battle(live,req,entry_count_roll=len(ids),
            selection_rolls=tuple(i*50 for i in range(len(ids))),birth_rolls=(birth,)*len(ids),
            allied_pet_slots=(0,))
        assert tuple(s.variant.enemy_id for s in ctx.spawned_enemies)==tuple(ids)
        slots={"player":0,"pet:0":5}
        for i,s in enumerate(ctx.spawned_enemies):
            assert s.variant==vs[s.variant.enemy_id] and s.template==bound.templates[s.variant.tempno]
            slots[s.participant.participant_id]=10+i
        return coordinator.begin_persistent_group_battle(ctx,slots=slots)
    def raw(eid,kind,target=0,slot=None):
        opt=parse_candidate(bound.variants[eid].tactics_option)
        weights=[opt.attack_weight,opt.guard_weight,opt.magic_weight,opt.escape_weight,*opt.skill_weights]
        k={"attack":0,"guard":1,"escape":3}.get(kind,4+(slot or 0))
        assert weights[k]>0
        draw=(sum(weights[:k])*DENOM+opt.total_weight-1)//opt.total_weight
        if kind in ("guard","escape"):return (draw,)
        return (draw,*(() if opt.target_selection==1 else (0,)),DENOM//4 if target==0 else 3*DENOM//4)
    rolls=OrdinaryAttackRolls(dodge_roll_1_10000=10000,critical_roll_1_10000=10000,
        damage_roll=0,guard_roll_1_100=1,minimum_damage_roll_0_1=1)
    records=[]
    negatives=[]
    def reject(name,fn,needle):
        try:fn()
        except ValueError as exc:
            assert needle in str(exc),str(exc)
            negatives.append(name)
        else:raise AssertionError("accepted "+name)
    def step(ctx,choices,prior,*,escape=False):
        state=ctx.persistent_battle_state
        pids={s.variant.enemy_id:s.participant.participant_id for s in ctx.spawned_enemies}
        draws={pids[eid]:rd for eid,rd in choices.items()}
        old={pids[eid]:target for eid,target in prior.items()}
        cmds,traces,allies=bound.derive(coordinator,ctx,draws=draws,prior_targets=old)
        assert allies=={"player","pet:0"}
        prof={"player":BattleCombatProfile(50,0,0,0,0,0),"pet:0":BattleCombatProfile(30,0,0,0,0,0)}
        for s in ctx.spawned_enemies:
            pid=s.participant.participant_id
            if pid in cmds:
                t=s.template
                prof[pid]=BattleCombatProfile(s.participant.quick,0,t.earth,t.water,t.fire,t.wind)
        er={pid:OrdinaryEscapeRolls(escape_roll_1_100=1) for pid,c in cmds.items() if c.command1==BATTLE_COM_ESCAPE}
        assert bool(er)==escape
        abio={pid:False for pid in allies} if er else {}
        kw=dict(draws=draws,prior_targets=old,player_commands={pid:BattleCommand(BATTLE_COM_WAIT) for pid in allies},
            initiative_random_subtracts={pid:0 for pid in prof},profiles=prof,
            attack_rolls={pid:rolls for pid,c in cmds.items() if c.command1==BATTLE_COM_ATTACK},
            defense_profile="newpower_70pct",enemy_escape_rolls=er,opponent_abio=abio)
        if er:
            reject("missing_escape_rng",lambda:bound.round(coordinator,ctx,**{**kw,"enemy_escape_rolls":{}}),"escape RNG")
            reject("missing_escape_abio",lambda:bound.round(coordinator,ctx,**{**kw,"opponent_abio":{}}),"opponent ABIO")
        before=dict(state.hp_by_participant_id)
        updated,result,trace=bound.round(coordinator,ctx,**kw)
        assert result.after.turn==state.turn+1 and updated.persistent_battle_state==result.after
        assert dict(state.hp_by_participant_id)==before
        events={eid:[e for e in result.round.events if e.participant_id==pid] for eid,pid in pids.items() if pid in cmds}
        out={}
        for eid,evs in events.items():
            pid=pids[eid]
            c=cmds[pid]
            assert result.after.last_commands[pid]==c
            event,=evs
            sid,selection=trace[pid]
            assert trace[pid]==traces[pid]
            if c.command1==BATTLE_COM_ATTACK:
                assert event.damage>0 and event.resolved_target_slot==c.command2
                assert result.after.hp_by_participant_id[{0:"player",5:"pet:0"}[c.command2]]<before[{0:"player",5:"pet:0"}[c.command2]]
            elif c.command1==BATTLE_COM_GUARD:assert event.result=="guard"
            elif c.command1==BATTLE_COM_NONE:assert event.result==("status_no_action" if c.input_complete else "skipped_incomplete")
            elif c.command1==BATTLE_COM_ESCAPE:assert event.result=="escape_success"
            out[eid]={"kind":selection.decision.kind,"skill":sid,"target":c.command2,"ready":c.input_complete,"event":event.result}
        records.append({"turn":result.after.turn,"actors":out})
        return updated,{eid:cmds[pids[eid]].command2 for eid in choices},out
    # One direct attack actor and one source skill actor in the same round;
    # the refused callback must not erase the other actor's attack.
    ctx=spawn((1,1886))
    ctx,old,x=step(ctx,{1:raw(1,"attack",0),1886:raw(1886,"skill",5,0)},{1:-1,1886:-1})
    assert x[1]["skill"] is None and x[1886]["skill"]==0 and old[1886]==5
    ctx,old,x=step(ctx,{1:raw(1,"attack",5),1886:raw(1886,"skill",0,1)},old)
    assert x[1886]["skill"]==-1 and not x[1886]["ready"] and old[1886]==5
    # Actual mixed-weight row: direct guard, attack, refusal and escape.
    ctx=spawn((1441,315))
    pids={s.variant.enemy_id:s.participant.participant_id for s in ctx.spawned_enemies}
    reject("unqualified_weighted_slot",lambda:bound.derive(coordinator,ctx,
        draws={pids[1441]:raw(1441,"skill",0,1),pids[315]:raw(315,"guard")},
        prior_targets={pid:-1 for pid in pids.values()}),"unqualified weighted source slot")
    ctx,old,x=step(ctx,{1441:raw(1441,"guard"),315:raw(315,"guard")},{1441:-1,315:-1})
    assert old=={1441:0,315:0}
    ctx,old,x=step(ctx,{1441:raw(1441,"skill",5,2),315:raw(315,"guard")},old)
    assert x[1441]["skill"]==-1 and not x[1441]["ready"] and old[1441]==0
    ctx,old,x=step(ctx,{1441:raw(1441,"attack",5),315:raw(315,"guard")},old)
    ctx,old,x=step(ctx,{1441:raw(1441,"skill",0,2),315:raw(315,"guard")},old)
    assert x[1441]["skill"]==-1 and old[1441]==5
    ctx,old,x=step(ctx,{1441:raw(1441,"escape"),315:raw(315,"guard")},old,escape=True)
    assert ctx.persistent_battle_state.phase=="active"
    ctx,old,x=step(ctx,{315:raw(315,"guard")},{315:old[315]})
    assert len(records)==8 and len(negatives)==3
    return {"schema":"stoneage.pet.recovered25.unified_bound_ai.r1","basic_source_variants":293,
        "skill_source_variants":27,"qualified_skill_slots":36,"native_direct_commit_checks":verify_archive(),"mixed_rounds":records,"negative_checks":negatives,
        "controlled_encounter_envelope":True,"original_full_round_executed":False,
        "production_coordinator_changed":False,"official_closures":0,"npc_locked":True}


if __name__=="__main__":
    p=ArgumentParser()
    for k in ("data","setup","exe"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.data,a.setup,a.exe),sort_keys=True))
