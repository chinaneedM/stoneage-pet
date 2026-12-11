"""Unified actual source-bound ordinary AI, controlled encounter envelope."""
from argparse import ArgumentParser
from collections import Counter
from dataclasses import replace
import json
from pathlib import Path
from types import SimpleNamespace, MappingProxyType

from test_stoneage_local_runtime_session_coordinator import _FakeStack, _battle_player_state
from tools.pet_recovered25_unified_bound_ai import UnifiedBoundAI,DirectImmobilityCandidateAI,SuccessfulSkillImmobilityCandidateAI
from tools.pet_recovered25_direct_outer_commit import verify_archive,direct_commit
from tools.pet_recovered25_rn_selector import DENOM, parse_candidate
from tools.stoneage_local_runtime_core import load_runtime_bootstrap_file, LocalRuntimeSessionState
from tools.stoneage_local_runtime_session_coordinator import LocalRuntimeSessionCoordinator, InMemoryLocalPersistenceStore
from tools.stoneage_singleplayer_domain import (
    HistoricalStaticData, MapPosition, PetActor, PetSlot, EnemyVariantId, PetTemplateId,
)
from tools.stoneage_tw10_25_encounter_bridge import GroupBridge
from tools.stoneage_enemy_spawn_model import EnemyBirthRolls
from tools.stoneage_battle_status_model import BaseBattleStatusState,base_status_can_move
from tools.stoneage_battle_state_model import resolve_persistent_ordinary_round
from tools.stoneage_recovered25_local_runtime_stack import Recovered25LocalRuntimeStack
from tools.stoneage_recovered25_enemy_exp_runtime import load_recovered25_enemy_exp_runtime
from tools.stoneage_battle_round_model import (
    BattleCommand, BattleCombatProfile, OrdinaryAttackRolls,
    BATTLE_COM_WAIT, BATTLE_COM_ATTACK, BATTLE_COM_GUARD, BATTLE_COM_NONE,
    BATTLE_COM_ESCAPE, OrdinaryEscapeRolls, OrdinaryEscapeContext,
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
    # Diagnostic composition only: source selector runs on a counter-free
    # selection projection; the actual round always receives the untouched
    # active state. The production admission gate remains strict.
    candidate=DirectImmobilityCandidateAI(data=data,setup=setup)
    status_episodes=[];status_rejections=0;candidate_matches=0;candidate_negative=[]
    def reject_candidate(ctx,rd,prior,needle):
        try:candidate.derive(coordinator,ctx,draws=rd,prior_targets=prior)
        except ValueError as exc:
            assert needle in str(exc),str(exc)
            candidate_negative.append(needle)
        else:raise AssertionError("candidate expanded beyond admitted scope")
    # Explicit outside-scope controls on real spawned contexts.
    for actor_name,status_name in (("player","paralysis"),("pet:0","sleep"),
                                   ("enemy","poison"),("enemy","drunk"),("enemy","confusion")):
        badctx=spawn((1,));bs=badctx.persistent_battle_state
        bpid=badctx.spawned_enemies[0].participant.participant_id
        bid=bpid if actor_name=="enemy" else actor_name
        rr=dict(bs.base_status_runtime_by_participant_id)
        rr[bid]=replace(rr[bid],status=BaseBattleStatusState(**{status_name:1}))
        badctx=replace(badctx,persistent_battle_state=replace(bs,base_status_runtime_by_participant_id=rr))
        reject_candidate(badctx,{bpid:raw(1,"attack",0)},{bpid:-1},"active status outside direct enemy immobility candidate scope")
    skillctx=spawn((1886,));spid=skillctx.spawned_enemies[0].participant.participant_id
    reject_candidate(skillctx,{spid:raw(1886,"skill",0,0)},{spid:-1},"selected action outside direct enemy immobility candidate scope")
    for name in ("paralysis","sleep","stone"):
        for eid,kind in ((1,"attack"),(315,"guard"),(1441,"escape")):
            ctx=spawn((eid,));state=ctx.persistent_battle_state
            spawn_enemy,=ctx.spawned_enemies;pid=spawn_enemy.participant.participant_id
            runtimes=dict(state.base_status_runtime_by_participant_id)
            assert all(v.status==BaseBattleStatusState() for v in runtimes.values())
            runtimes[pid]=replace(runtimes[pid],status=BaseBattleStatusState(**{name:2}))
            state=replace(state,base_status_runtime_by_participant_id=runtimes)
            ctx=replace(ctx,persistent_battle_state=state)
            rd={pid:raw(eid,kind,0)};prior={pid:-1};steps=[]
            try:bound.derive(coordinator,ctx,draws=rd,prior_targets=prior)
            except ValueError as e:assert "active status outside" in str(e);status_rejections+=1
            else:raise AssertionError("production active-status gate weakened")
            for expected in (2,1,0):
                state=ctx.persistent_battle_state
                status=state.base_status_runtime_by_participant_id[pid].status
                assert getattr(status,name)==expected
                assert all(v.status==BaseBattleStatusState() for k,v in
                    state.base_status_runtime_by_participant_id.items() if k!=pid)
                selection_state=replace(state,base_status_runtime_by_participant_id={
                    k:replace(v,status=BaseBattleStatusState()) for k,v in state.base_status_runtime_by_participant_id.items()})
                projected_ctx=replace(ctx,persistent_battle_state=selection_state)
                selected,trace,allies=bound.derive(coordinator,projected_ctx,draws=rd,prior_targets=prior)
                sid,choice=trace[pid];d=choice.decision
                assert sid is None and d.kind==kind and set(selected)=={pid}
                move=base_status_can_move(status)
                assert move==(expected==0)
                cmd,target,writes=direct_commit(kind,d.target_slot if kind=="attack" else None,
                    prior_target=prior[pid],side=1,wrapper="all",can_move=move)
                if move:assert (cmd,target)==(selected[pid].command1,selected[pid].command2)
                else:assert cmd==BATTLE_COM_NONE
                submission=BattleCommand(cmd,command2=target)
                actual_commands,actual_traces,actual_allies=candidate.derive(coordinator,ctx,draws=rd,prior_targets=prior)
                assert actual_commands=={pid:submission} and actual_traces==trace and actual_allies==allies
                prof={"player":BattleCombatProfile(50,0,0,0,0,0),"pet:0":BattleCombatProfile(30,0,0,0,0,0),
                    pid:BattleCombatProfile(spawn_enemy.participant.quick,0,spawn_enemy.template.earth,
                        spawn_enemy.template.water,spawn_enemy.template.fire,spawn_enemy.template.wind)}
                er={};ec={}
                if cmd==BATTLE_COM_ESCAPE:
                    assert spawn_enemy.template.rare is not None
                    er[pid]=OrdinaryEscapeRolls(escape_roll_1_100=1)
                    ec[pid]=OrdinaryEscapeContext(stored_escape_count_before=state.escape_count_by_participant_id[pid],
                        actor_rare=spawn_enemy.template.rare,opponent_abio_by_participant_id={k:False for k in allies},
                        pvp=False,forced_exit=False)
                before=dict(state.hp_by_participant_id)
                result=resolve_persistent_ordinary_round(state,
                    commands={**{k:BattleCommand(BATTLE_COM_WAIT) for k in allies},pid:submission},
                    initiative_random_subtracts={k:0 for k in prof},profiles=prof,
                    attack_rolls={pid:rolls} if cmd==BATTLE_COM_ATTACK else {},
                    defense_profile="newpower_70pct",escape_contexts=ec,escape_rolls=er)
                actual_ctx,actual_result,actual_trace=candidate.round(coordinator,ctx,
                    draws=rd,prior_targets=prior,player_commands={k:BattleCommand(BATTLE_COM_WAIT) for k in allies},
                    initiative_random_subtracts={k:0 for k in prof},profiles=prof,
                    attack_rolls={pid:rolls} if cmd==BATTLE_COM_ATTACK else {},
                    defense_profile="newpower_70pct",enemy_escape_rolls=er,
                    opponent_abio={k:False for k in allies} if er else {})
                assert actual_result==result and actual_ctx.persistent_battle_state==result.after and actual_trace==trace
                candidate_matches+=1
                assert result.after.turn==state.turn+1 and result.after.last_commands[pid]==submission
                if cmd==BATTLE_COM_ESCAPE:
                    # Successful departure removes the actor's runtime
                    # instead of persisting an inactive zero counter.
                    assert expected==0 and pid in result.round.escaped_participant_ids
                    assert pid not in {e.participant_id for e in result.after.session.enemies}
                    assert all(pid not in m for m in (result.after.base_status_runtime_by_participant_id,
                        result.after.slots,result.after.hp_by_participant_id,result.after.escape_count_by_participant_id))
                    assert pid not in result.after.battle_exited_participant_ids
                else:
                    assert getattr(result.after.base_status_runtime_by_participant_id[pid].status,name)==max(0,expected-1)
                assert dict(state.hp_by_participant_id)==before and getattr(state.base_status_runtime_by_participant_id[pid].status,name)==expected
                events=[e for e in result.round.events if e.participant_id==pid]
                ticks=[e.status_tick_resolution for e in events if e.status_tick_resolution is not None]
                if expected:
                    assert len(ticks)==1 and ticks[0].command_override=="none"
                    assert ticks[0].can_move_before_decrement is False
                    assert ticks[0].can_move_after_tick==(expected==1)
                    assert any(e.result=="status_no_action" for e in events)
                    assert dict(result.after.hp_by_participant_id)==before and not er
                elif kind=="attack":assert any(e.damage>0 and e.resolved_target_slot==target for e in events)
                elif kind=="guard":assert any(e.result=="guard" for e in events)
                else:assert any(e.result=="escape_success" for e in events)
                steps.append({"turn":result.after.turn,"before":expected,"after":max(0,expected-1),
                    "selected":kind,"submitted":cmd,"target":target,"mobility":move,
                    "selection_rng_count":len(rd[pid]),"escape_rng_count":len(er),
                    "events":[e.result for e in events]})
                prior={pid:submission.command2}
                ctx=replace(ctx,persistent_battle_state=result.after)
            status_episodes.append({"status":name,"enemy":eid,"mode":kind,"steps":steps})
    assert len(status_episodes)==9 and status_rejections==9
    assert candidate_matches==27 and len(candidate_negative)==6
    assert sum(len(v["steps"]) for v in status_episodes)==27
    # New explicit successful-skill seam: actual persistent state, with
    # another direct guard actor in every round to verify actor isolation.
    successful=SuccessfulSkillImmobilityCandidateAI(data=data,setup=setup)
    skill_episodes=[];refusal_controls=[]
    for eid,slot,sid in ((2249,5,580),(1441,2,-1)):
        badctx=spawn((eid,));st=badctx.persistent_battle_state
        pid=badctx.spawned_enemies[0].participant.participant_id
        assert successful.slots[eid,slot]==sid
        for counter in (0,2):
            rt=dict(st.base_status_runtime_by_participant_id)
            rt[pid]=replace(rt[pid],status=BaseBattleStatusState(paralysis=counter))
            bad=replace(badctx,persistent_battle_state=replace(st,base_status_runtime_by_participant_id=rt))
            try:successful.derive(coordinator,bad,draws={pid:raw(eid,"skill",0,slot)},prior_targets={pid:-1})
            except ValueError as exc:
                assert "refused callback outside" in str(exc)
                refusal_controls.append({"skill":sid,"counter":counter})
            else:raise AssertionError("unqualified callback refusal admitted")
    for name in ("paralysis","sleep","stone"):
        for eid,slot,sid in ((1043,0,0),(446,0,1),(877,1,2)):
            assert successful.slots[eid,slot]==sid
            ctx=spawn((eid,315));st=ctx.persistent_battle_state
            actor,guard=ctx.spawned_enemies
            pid=actor.participant.participant_id;gid=guard.participant.participant_id
            rt=dict(st.base_status_runtime_by_participant_id)
            rt[pid]=replace(rt[pid],status=BaseBattleStatusState(**{name:2}))
            ctx=replace(ctx,persistent_battle_state=replace(st,base_status_runtime_by_participant_id=rt))
            prior={pid:-1,gid:-1};steps=[]
            rd={pid:raw(eid,"skill",0,slot),gid:raw(315,"guard")}
            for expected in (2,1,0):
                st=ctx.persistent_battle_state
                assert getattr(st.base_status_runtime_by_participant_id[pid].status,name)==expected
                before=dict(st.hp_by_participant_id)
                cmds,traces,allies=successful.derive(coordinator,ctx,draws=rd,prior_targets=prior)
                skill,choice=traces[pid]
                assert skill==sid and choice.decision.kind=="skill" and choice.decision.skill_slot==slot
                target=choice.decision.target_slot
                assert target in (0,5)
                want=BattleCommand(sid if expected==0 else BATTLE_COM_NONE,command2=target)
                assert cmds=={pid:want,gid:BattleCommand(BATTLE_COM_GUARD,command2=0)}
                prof={"player":BattleCombatProfile(50,0,0,0,0,0),"pet:0":BattleCombatProfile(30,0,0,0,0,0)}
                for sp in (actor,guard):
                    t=sp.template
                    prof[sp.participant.participant_id]=BattleCombatProfile(sp.participant.quick,0,t.earth,t.water,t.fire,t.wind)
                pc={k:BattleCommand(BATTLE_COM_WAIT) for k in allies}
                init={k:0 for k in prof}
                ar={pid:rolls} if expected==0 and sid==1 else {}
                direct=resolve_persistent_ordinary_round(st,commands={**pc,pid:want,gid:BattleCommand(BATTLE_COM_GUARD,command2=0)},
                    initiative_random_subtracts=init,profiles=prof,attack_rolls=ar,defense_profile="newpower_70pct")
                new,result,trace=successful.round(coordinator,ctx,draws=rd,prior_targets=prior,
                    player_commands=pc,initiative_random_subtracts=init,profiles=prof,attack_rolls=ar,defense_profile="newpower_70pct")
                assert result==direct and new.persistent_battle_state==direct.after and trace==traces
                assert result.after.turn==st.turn+1 and result.after.last_commands[pid]==want
                assert getattr(result.after.base_status_runtime_by_participant_id[pid].status,name)==max(0,expected-1)
                assert dict(st.hp_by_participant_id)==before
                events=[e for e in result.round.events if e.participant_id==pid]
                other=[e.result for e in result.round.events if e.participant_id==gid]
                assert other==["guard"]
                if expected:
                    ticks=[e.status_tick_resolution for e in events if e.status_tick_resolution is not None]
                    assert len(ticks)==1 and ticks[0].command_override=="none"
                    assert any(e.result=="status_no_action" for e in events)
                    assert dict(result.after.hp_by_participant_id)==before and not ar
                elif sid==1:assert any(e.damage>0 and e.resolved_target_slot==target for e in events)
                elif sid==2:assert any(e.result=="guard" for e in events)
                else:assert any(e.result=="status_no_action" for e in events)
                steps.append({"before":expected,"after":max(0,expected-1),"command":want.command1,"target":target,
                    "input_complete":want.input_complete,"skill_rng_count":len(rd[pid]),"attack_rng_actors":len(ar),
                    "events":[e.result for e in events],"other_actor_events":other})
                prior={pid:want.command2,gid:0}
                ctx=new
            skill_episodes.append({"skill":sid,"enemy":eid,"status":name,"steps":steps})
    assert len(skill_episodes)==9 and len(refusal_controls)==4
    assert sum(len(v["steps"]) for v in skill_episodes)==27
    return {"schema":"stoneage.pet.recovered25.unified_bound_ai.r3",
        "successful_skill_status_episodes":skill_episodes,"successful_skill_status_rounds":27,
        "refused_skill_status_rejection_controls":refusal_controls,
        "direct_active_status_episodes":status_episodes,"direct_active_status_rounds":27,
        "explicit_immobility_adapter_round_matches":candidate_matches,"explicit_immobility_adapter_negative_checks":candidate_negative,
        "production_active_status_rejection_controls":status_rejections,
        "active_status_ai_continuation_verified":False,"basic_source_variants":293,
        "skill_source_variants":27,"qualified_skill_slots":36,"native_direct_commit_checks":verify_archive(),"mixed_rounds":records,"negative_checks":negatives,
        "controlled_encounter_envelope":True,"original_full_round_executed":False,
        "production_coordinator_changed":False,"official_closures":0,"npc_locked":True}


if __name__=="__main__":
    p=ArgumentParser()
    for k in ("data","setup","exe"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.data,a.setup,a.exe),sort_keys=True))
