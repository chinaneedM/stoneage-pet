"""First rebirth save to walked source encounter and battle entry.

Reuse the accepted source birth, controlled threshold growth and base
rebirth projection, then exercise the existing collision-qualified walk and
frequency trigger without directly relocating the loaded owner.
"""
import argparse
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import MappingProxyType

from tools.pet_recovered25_reward_rebirth_progression_probe import grow, DRAWS
from tools.pet_recovered25_quest_grant_candidate import apply_ordered_source_gate_candidate, fixture_flags
from tools.pet_recovered25_starter_owned import OwnedStarterPlayerFactory, verified_grant_evidence
from tools.pet_recovered25_starter_new_game_candidate import SourceStarterMasters
from tools.pet_recovered25_starter_selection import Recovered25StarterSelection
from tools.pet_recovered25_rebirth_shared_session import META, EVENT_71, read_owned_pet_loyalty
from tools.pet_recovered25_rebirth_base_projection import apply_rebirth_with_base_projection
from tools.pet_recovered25_starter_walk_encounter import _add_materializable_encounters, _encounter_candidates, plan_encounter_walk, _walk_to_ordinary_encounter, ROLL_MODULUS
from tools.pet_recovered25_owned_basic_skill import resolve_owned_basic_skill
from tools.stoneage_battle_round_model import BATTLE_COM_WAIT, BattleCombatProfile, BattleCommand, OrdinaryAttackRolls
from tools.stoneage_enemy_ai_petskill_bridge import NORMAL_ATTACK
from tools.stoneage_enemy_spawn_model import EnemyBirthRolls
from tools.stoneage_pet_growth_model import PetLevelGrowthRolls, RANK_ROLL_RANGES
from tools.stoneage_singleplayer_domain import MapPosition, PetSlot, PersistentPlayerState, PlayerState
from tools.stoneage_local_runtime_core import load_runtime_bootstrap_file, encode_local_runtime_session
from tools.stoneage_recovered25_local_runtime_stack import Recovered25LocalRuntimeStack
from tools.stoneage_local_runtime_session_coordinator import LocalRuntimeSessionCoordinator
from tools.stoneage_local_filesystem_persistence import LocalFilesystemPersistenceStore

ROOT=Path(__file__).resolve().parents[1]
SLOT=PetSlot(0)

def derive(archive,exe,client_map,client_adrn,*,settle_battle=False,source_ai=False,source_escape=False):
    verified_grant_evidence()
    masters=SourceStarterMasters.load(archive,exe,additional_status_templates=(718,))
    profile=load_runtime_bootstrap_file(ROOT/".shared-governance/game/RUNTIME-BOOTSTRAP-RECOVERED25-R1.json")
    owner=dict(index=1,key="post-rebirth-owner",name="post-rebirth")
    birth=EnemyBirthRolls(1,(0,0,0,0),DRAWS)
    def base(_):
        return PersistentPlayerState(character=PlayerState(MappingProxyType(dict(
            name=owner["name"],level=1,exp=0,max_exp=masters.exp.threshold(1),
            hp=40,max_hp=40,attack=10,defense=10,quick=10,mp=0,max_mp=0,
            transmigrations=0,charm=50,free_stat_points=0,duel_point_like_state=0))))
    factory=OwnedStarterPlayerFactory(masters,Recovered25StarterSelection(),base,
                                      lambda _:birth,lambda _:dict(owner))
    data=exe.parent/"data"
    stack=Recovered25LocalRuntimeStack.from_verified_bundle(
        profile=profile,player_state_factory=factory,client_dat_dir=client_map,client_adrn_path=client_adrn,
        npc_dir=data/"npc",setup=exe.parent/"setup.cf",server_map_root=data/"map",
        mapset_path=data/"map/mapset.txt",server_data_dir=data,server_exe=exe)
    stack=_add_materializable_encounters(stack,data)
    with TemporaryDirectory() as tmp:
        c=LocalRuntimeSessionCoordinator(stack,LocalFilesystemPersistenceStore(Path(tmp)))
        initial=c.new_game(1)
        ready=replace(initial,world_flags=initial.world_flags|fixture_flags({4,69},{70}))
        session,helper=apply_ordered_source_gate_candidate(ready,masters=masters,owner=owner,roll_factory=lambda _:birth)
        assert helper.template_id.value==718 and helper.slot==PetSlot(1)
        session,_=grow(session,SLOT,130,masters.exp)
        session,_=grow(session,PetSlot(1),79,masters.exp)
        reborn,ok,trace=apply_rebirth_with_base_projection(session,owner=owner,enemybase_runtime=masters.templates,
            exp_runtime=masters.exp,offsets=(0,0,0,0),destinations=DRAWS,pre_equipment_only=True)
        assert ok==1 and set(reborn.player_state.pets)=={SLOT} and EVENT_71 in reborn.world_flags
        c.save_game("reborn",reborn)
        old_save=c.persistence.load("reborn")
        loaded=c.continue_game("reborn")
        assert encode_local_runtime_session(loaded)==encode_local_runtime_session(reborn)
        start=loaded.player_position
        pet=loaded.player_state.pets[SLOT]
        assert pet.state[META]["count"]==1 and pet.state["level"]==1
        candidates=_encounter_candidates(stack)
        assert 21 in candidates
        path,trigger_steps,(area,group,variant,rolls)=plan_encounter_walk(c,loaded,{21:candidates[21]})
        assert area.index==21 and path
        session=loaded;warps=0;providers=set()
        for command,expected in path:
            old_position=session.player_position
            step=c.walk_one_cell_with_runtime_collision_and_encounter_frequency(
                session,destination=command,frequency_roll=ROLL_MODULUS-1,encounter_rolls=rolls)
            assert step.walk.resolution.moved and step.walk.session.player_position==expected
            assert step.group_encounter is None and step.encounter is None
            session=step.walk.session
            warps+=int(old_position.floor_id!=expected.floor_id)
            providers.add(step.walk.collision_provider_kind)
        assert warps>0 and session.player_position==trigger_steps[0]
        assert session.player_state.pets[SLOT]==pet
        session,request=_walk_to_ordinary_encounter(c,session,trigger_steps,rolls,area,group,variant.enemy_id,variant.choose_level(0))
        assert session.player_state.pets[SLOT]==pet
        assert request.area_index==area.index and request.group_id==group
        ctx=c.start_group_battle(session,request,entry_count_roll=1,selection_rolls=(rolls.enemy_roll,)*100,
            birth_rolls=(EnemyBirthRolls(0,(0,0,0,0),DRAWS),),allied_pet_slots=(0,))
        spawn,=ctx.spawned_enemies
        ally,=ctx.battle.allied_pets
        assert ally.source_pet_slot==0 and ally.hp==pet.state["hp"]
        assert (spawn.variant.enemy_id,spawn.birth.level)==(variant.enemy_id,variant.choose_level(0))
        assert session.player_position==trigger_steps[-1]
        assert c.persistence.load("reborn")==old_save
        assert session.world_flags==loaded.world_flags
        report={"schema":"stoneage.pet.recovered25.post_rebirth_walk_encounter.r1",
            "template":pet.template_id.value,"rebirth_count":pet.state[META]["count"],
            "start":[start.floor_id,start.x,start.y],
            "end":[session.player_position.floor_id,session.player_position.x,session.player_position.y],
            "approach_steps":len(path),"encounter_steps":2,"warps":warps,"collision_providers":sorted(providers),
            "area":area.index,"group":group,"enemy_variant":spawn.variant.enemy_id,"enemy_level":spawn.birth.level,
            "reborn_pet_battle_entry":True,"pet_identity_unchanged":True,"prior_save_unchanged":True,
            "direct_encounter_placement":False,"controlled_encounter_rolls":True,"controlled_pre_rebirth_exp":True,
            "native_full_process_verified":False,"official_closures":0,"npc_locked":True}
        if not settle_battle:
            assert not source_ai and not source_escape
            return report
        runtime=stack.petskill_runtime
        skill,=(item.template_id for item in pet.skills if runtime.skills[item.template_id].function_name==NORMAL_ATTACK)
        enemy=spawn.participant
        assert enemy.hp==enemy.max_hp
        actor,eid=ally.participant_id,enemy.participant_id
        ctx=c.begin_persistent_group_battle(ctx,slots={"player":0,actor:5,eid:10})
        profiles={"player":BattleCombatProfile(ctx.battle.player.quick,0,0,0,0,0),
                  actor:BattleCombatProfile(ally.quick,0,*(pet.state[k] for k in ("earth","water","fire","wind"))),
                  eid:BattleCombatProfile(enemy.quick,0,*(getattr(spawn.template,k) for k in ("earth","water","fire","wind")))}
        rolls=OrdinaryAttackRolls(dodge_roll_1_10000=10000,critical_roll_1_10000=10000,
            damage_roll=0,minimum_damage_roll_0_1=1)
        wait=BattleCommand(BATTLE_COM_WAIT)
        if source_escape:
            assert not source_ai
            from tools.stoneage_enemy_ai_model import parse_normal_enemy_ai_options
            from tools.stoneage_battle_round_model import BATTLE_COM_ATTACK, BATTLE_COM_ESCAPE, OrdinaryEscapeRolls
            from tools.stoneage_battle_core_model import BattleEscapeInputs, resolve_battle_escape_attempt
            options=parse_normal_enemy_ai_options(str(spawn.variant.tactics_option))
            assert spawn.variant.tactics==1 and options.attack_weight==20 and options.escape_weight==1
            assert options.total_weight==21 and options.target_scope==1 and options.target_selection==1
            baseline=ctx.persistent_battle_state
            for draw,target in ((0,0),(1,5)):
                cmd=c.build_persistent_enemy_attack_guard_commands(ctx,mode_rolls_by_enemy_id={eid:0},target_rolls_by_enemy_id={eid:draw})
                assert cmd[eid].command1==BATTLE_COM_ATTACK and cmd[eid].command2==target
            # Actual owner-target attack from the same initial state.
            _,owner_hit=c.resolve_persistent_attack_guard_wait_round_with_enemy_ai(
                ctx,player_side_commands={"player":wait,actor:wait},enemy_mode_rolls={eid:0},enemy_target_rolls={eid:0},
                profiles=profiles,initiative_random_subtracts=dict.fromkeys(profiles,0),attack_rolls={eid:rolls},defense_profile="newpower_70pct")
            owner_loss=owner_hit.before.hp_by_participant_id["player"]-owner_hit.after.hp_by_participant_id["player"]
            assert owner_loss>0 and owner_hit.after.hp_by_participant_id[actor]==pet.state["hp"]
            assert ctx.persistent_battle_state==baseline
            cmd=c.build_persistent_enemy_common_commands(ctx,mode_rolls_by_enemy_id={eid:20},allow_escape=True)
            assert cmd[eid].command1==BATTLE_COM_ESCAPE
            assert spawn.template.rare is not None
            rare=int(spawn.template.rare)
            abio={"player":False,actor:False}
            def expected(count,roll):
                return resolve_battle_escape_attempt(BattleEscapeInputs(
                    actor_level=enemy.level,actor_kind="enemy",actor_rare=rare,
                    stored_escape_count_before=count,opponent_levels=(ctx.battle.player.level,ally.level),
                    opponent_abio_flags=(False,False)),roll_1_100=roll)
            def attempt(current,roll):
                updated,res=c.resolve_persistent_attack_guard_escape_wait_round_with_enemy_ai(
                    current,player_side_commands={"player":wait,actor:wait},enemy_mode_rolls={eid:20},
                    enemy_target_rolls=None,enemy_escape_rolls={eid:OrdinaryEscapeRolls(escape_roll_1_100=roll)},
                    opponent_abio_by_participant_id=abio,initiative_random_subtracts=dict.fromkeys(profiles,0),
                    profiles=profiles,attack_rolls={},defense_profile="newpower_70pct")
                event,=(event for event in res.round.events if event.participant_id==eid)
                assert event.escape_resolution is not None
                count=current.persistent_battle_state.escape_count_by_participant_id[eid]
                assert event.escape_resolution==expected(count,roll)
                return updated,res,event.escape_resolution
            probability=expected(0,1).probability
            failure=None
            current=ctx
            if probability<=100:
                assert probability>1
                current,failed,failure=attempt(ctx,probability)
                assert not failure.exits_battle and failed.after.phase=="active"
                assert failed.after.escape_count_by_participant_id[eid]==1
                assert failed.after.hp_by_participant_id==baseline.hp_by_participant_id
            current,terminal,success=attempt(current,1)
            assert success.exits_battle and terminal.after.result=="victory"
            assert eid not in terminal.after.slots and eid not in terminal.after.hp_by_participant_id
            assert all(terminal.after.pending_exp_by_participant_id[pid]==0 for pid in ("player",actor))
            assert terminal.after.pending_pet_variable_ai_by_participant_id[actor]==0
            after=c.settle_persistent_group_battle_with_recovered25_exp(current)
            assert after.player_state.pets[SLOT]==pet
            assert after.player_state.character==session.player_state.character
            assert after.player_position==session.player_position and after.world_flags==session.world_flags
            c.save_game("walked-rebirth-enemy-escape",after)
            assert encode_local_runtime_session(c.continue_game("walked-rebirth-enemy-escape"))==encode_local_runtime_session(after)
            assert c.persistence.load("reborn")==old_save
            report.update(schema="stoneage.pet.recovered25.post_rebirth_walk_source_escape.r1",
                tactics_option=str(spawn.variant.tactics_option),rare=rare,attack_weight=20,escape_weight=1,
                owner_target_damage=owner_loss,pet_target_slot_verified=True,owner_target_slot_verified=True,
                first_escape_probability=probability,failure_verified=failure is not None,
                failure_boundary_roll=None if failure is None else probability,
                success_probability=success.probability,success_stored_escape_count=success.stored_escape_count_after,
                enemy_exit_verified=True,terminal_victory=True,zero_exp_loyalty_profit=True,
                actual_save_reload=True,source_configured_enemy_ai=True,controlled_ai_rolls=True,
                controlled_abio_inputs=True,native_ai_verified=False)
            return report
        damage=[]
        ai_rounds=[]
        if source_ai:
            from tools.stoneage_enemy_ai_model import parse_normal_enemy_ai_options, SELECT_RANDOM, TARGET_PET, TARGET_PLAYER, TARGET_ALL
            from tools.stoneage_battle_round_model import BATTLE_COM_ATTACK
            options=parse_normal_enemy_ai_options(str(spawn.variant.tactics_option))
            assert spawn.variant.tactics==1 and options.attack_weight>0
            assert options.enemy_attack_ai_random_override is None
            # Exercise both first and last valid attack weight rolls, and
            # reject the first out-of-range roll before any state mutation.
            def target_draw(state):
                if options.target_selection!=SELECT_RANDOM: return None
                # Player occupies 0, pet 5. Prefer the pet only when legal
                # under the actual source scope; no forced target command.
                return {eid:1 if options.target_scope==TARGET_ALL else 0}
            draws=target_draw(ctx.persistent_battle_state)
            first=c.build_persistent_enemy_attack_guard_commands(ctx,mode_rolls_by_enemy_id={eid:0},target_rolls_by_enemy_id=draws)
            last=c.build_persistent_enemy_attack_guard_commands(ctx,mode_rolls_by_enemy_id={eid:options.attack_weight-1},target_rolls_by_enemy_id=draws)
            assert first==last and first[eid].command1==BATTLE_COM_ATTACK
            before=ctx.persistent_battle_state
            try:
                c.build_persistent_enemy_attack_guard_commands(ctx,mode_rolls_by_enemy_id={eid:options.total_weight},target_rolls_by_enemy_id=draws)
            except ValueError as exc:
                assert 'mode_roll must be' in str(exc)
            else:
                raise AssertionError('out-of-range AI roll accepted')
            assert ctx.persistent_battle_state==before
            # A genuine enemy action before the pet attacks. Then use the
            # same source AI seam during each later round, not a WAIT enemy.
            ctx,opening=c.resolve_persistent_attack_guard_wait_round_with_enemy_ai(
                ctx,player_side_commands={'player':wait,actor:wait},enemy_mode_rolls={eid:0},enemy_target_rolls=draws,
                profiles=profiles,initiative_random_subtracts=dict.fromkeys(profiles,0),
                attack_rolls={eid:rolls},defense_profile='newpower_70pct')
            assert opening.after.last_commands[eid]==first[eid]
            target_id='player' if first[eid].command2==0 else actor
            assert first[eid].command2 in (0,5)
            assert opening.after.hp_by_participant_id[target_id]<opening.before.hp_by_participant_id[target_id]
            assert all(opening.after.hp_by_participant_id[pid]>0 for pid in profiles)
            ai_rounds.append({'target_slot':first[eid].command2,'hp_loss':opening.before.hp_by_participant_id[target_id]-opening.after.hp_by_participant_id[target_id]})
        for _ in range(enemy.hp):
            resolved,command=resolve_owned_basic_skill(ctx,pet_slot=SLOT,skill_id=skill,runtime=runtime,enemy_id=eid)
            assert resolved==actor
            if source_ai:
                draws=target_draw(ctx.persistent_battle_state)
                selected=c.build_persistent_enemy_attack_guard_commands(ctx,mode_rolls_by_enemy_id={eid:0},target_rolls_by_enemy_id=draws)
                ctx,result=c.resolve_persistent_attack_guard_wait_round_with_enemy_ai(
                    ctx,player_side_commands={"player":wait,actor:command},
                    enemy_mode_rolls={eid:0},enemy_target_rolls=draws,profiles=profiles,
                    initiative_random_subtracts=dict.fromkeys(profiles,0),
                    attack_rolls={actor:rolls,eid:rolls},defense_profile="newpower_70pct")
                assert result.after.last_commands[eid]==selected[eid]
                target_id="player" if selected[eid].command2==0 else actor
                ai_rounds.append({"target_slot":selected[eid].command2,"hp_loss":result.before.hp_by_participant_id[target_id]-result.after.hp_by_participant_id[target_id]})
                assert result.after.hp_by_participant_id[actor]>0 and result.after.hp_by_participant_id["player"]>0
            else:
                ctx,result=c.resolve_persistent_attack_wait_round(ctx,commands={"player":wait,actor:command,eid:wait},
                    profiles=profiles,initiative_random_subtracts=dict.fromkeys(profiles,0),
                    attack_rolls={actor:rolls},defense_profile="newpower_70pct")
            loss=result.before.hp_by_participant_id[eid]-result.after.hp_by_participant_id[eid]
            assert loss>0
            damage.append(loss)
            if result.after.result=="victory": break
        assert result.after.result=="victory" and sum(damage)==enemy.hp
        award=result.after.pending_exp_by_participant_id[actor]
        assert award==stack.enemy_exp_runtime.spawn_reward(spawn)==enemy.reward_exp
        assert result.after.pending_exp_by_participant_id["player"]==0
        ai_delta=result.after.pending_pet_variable_ai_by_participant_id[actor]
        from tools.stoneage_battle_core_model import PET_HIGHER_ENEMY_KILL_VARIABLE_AI_DELTA, PET_KILL_VARIABLE_AI_DELTA
        expected_ai_delta=(PET_HIGHER_ENEMY_KILL_VARIABLE_AI_DELTA if enemy.level>ally.level else PET_KILL_VARIABLE_AI_DELTA)
        assert ai_delta==expected_ai_delta
        level=pet.state["level"]; remainder=award
        while remainder>=masters.exp.threshold(level):
            remainder-=masters.exp.threshold(level);level+=1
        gains=level-pet.state["level"]
        assert award>0
        after=c.settle_persistent_group_battle_with_recovered25_exp(ctx,pet_level_growth_rolls_by_slot={
            0:tuple(PetLevelGrowthRolls(DRAWS,RANK_ROLL_RANGES[pet.growth.pet_rank][0]) for _ in range(gains))})
        grown=after.player_state.pets[SLOT]
        assert (grown.state["level"],grown.state["exp"],grown.state["max_exp"])==(level,remainder,masters.exp.threshold(level))
        assert (grown.template_id,grown.variant_id,grown.skills,grown.state[META])==(pet.template_id,pet.variant_id,pet.skills,pet.state[META])
        assert (grown.growth.pet_rank,grown.growth.alloc_point)==(pet.growth.pet_rank,pet.growth.alloc_point)
        assert grown.growth.variable_ai==min(10000,pet.growth.variable_ai+ai_delta+500*gains)
        assert all((getattr(grown.growth,k)>getattr(pet.growth,k) if gains else getattr(grown.growth,k)==getattr(pet.growth,k)) for k in ("internal_vital","internal_strength","internal_toughness","internal_dexterity"))
        if source_ai:
            assert after.player_state.character.fields['hp']==result.after.hp_by_participant_id['player']
            assert {k:v for k,v in after.player_state.character.fields.items() if k!='hp'}=={k:v for k,v in session.player_state.character.fields.items() if k!='hp'}
        else:
            assert after.player_state.character==session.player_state.character
        assert after.player_position==session.player_position
        assert after.world_flags==session.world_flags and set(after.player_state.pets)=={SLOT}
        c.save_game("walked-rebirth-battle",after)
        resumed=c.continue_game("walked-rebirth-battle")
        assert encode_local_runtime_session(resumed)==encode_local_runtime_session(after)
        assert c.persistence.load("reborn")==old_save
        report.update(schema="stoneage.pet.recovered25.post_rebirth_walk_settlement.r1",
            enemy_hp=enemy.hp,actual_round_damage=damage,actual_battle_exp_award=award,
            learned_attack_skill=skill,level_after=level,remaining_exp=remainder,levels_gained=gains,
            rebirth_identity_preserved=True,actual_save_reload=True,prior_save_unchanged=True,
            controlled_battle_rolls=True,controlled_enemy_wait=not source_ai,
            kill_loyalty_delta=ai_delta,expected_kill_loyalty_delta=expected_ai_delta,
            terminal_victory=True,continuous_walk_battle_settlement=True)
        if source_ai:
            report.update(schema="stoneage.pet.recovered25.post_rebirth_walk_source_ai.r1",
                tactics=spawn.variant.tactics,tactics_option=str(spawn.variant.tactics_option),
                attack_weight=options.attack_weight,total_weight=options.total_weight,
                target_scope=options.target_scope,target_selection=options.target_selection,
                ai_rounds=ai_rounds,source_configured_enemy_ai=True,
                controlled_ai_rolls=True,native_ai_verified=False,
                owner_hp_after=after.player_state.character.fields["hp"],pet_hp_after=grown.state["hp"])
        return report

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for key in ("archive","exe","client-map","client-adrn"):p.add_argument("--"+key,type=Path,required=True)
    p.add_argument("--settle-battle",action="store_true")
    p.add_argument("--source-ai",action="store_true")
    p.add_argument("--source-escape",action="store_true")
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe,a.client_map,a.client_adrn,settle_battle=a.settle_battle,source_ai=a.source_ai,source_escape=a.source_escape),sort_keys=True))
