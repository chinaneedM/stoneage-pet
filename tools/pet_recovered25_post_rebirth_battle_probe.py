"""First rebirth to actual local allied battle and settlement.

Reuse the accepted source birth, controlled threshold growth and base
rebirth projection. Use a declared controlled encounter placement near the
accepted floor100 route, not another whole-world route search.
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
from tools.pet_recovered25_starter_walk_encounter import _add_materializable_encounters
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

def encounter_position(c, session):
    raw=(ROOT/"evidence/source-screen/recovered25-source-map-continuous-follow-r1.json").read_bytes()
    assert sha256(raw).hexdigest()=="11347b5264f0bfb0792bc877886707bdfbe52e29af0bb72539ff78e18af6a56e"
    end=json.loads(raw)["steps"][-1]["owner"]
    assert end==[100,706,488]
    area,= [a for a in c.stack.encounter_runtime.encounter_areas if a.index==21]
    for radius in (2,8,16):
        for x in range(max(area.min_x,end[1]-radius),min(area.max_x,end[1]+radius)+1):
            for y in range(max(area.min_y,end[2]-radius),min(area.max_y,end[2]+radius)+1):
                target=MapPosition(100,x,y)
                if not c.topology.is_valid_position(target) or c.topology.active_warp_at(target) is not None: continue
                for dx,dy in ((1,0),(0,1),(-1,0),(0,-1)):
                    origin=MapPosition(100,x+dx,y+dy)
                    if not c.topology.is_valid_position(origin) or c.topology.active_warp_at(origin) is not None: continue
                    before=replace(session,player_position=origin)
                    walk=c.walk_one_cell_with_runtime_collision(before,destination=target)
                    if not walk.resolution.moved or walk.session.player_position!=target: continue
                    request=c.stack.request_encounter_group(walk.session,group_roll=100)
                    if request is not None and (request.area_index,request.group_id)==(21,89):
                        return walk.session,request,walk.collision_provider_kind
    raise ValueError("no source-admitted controlled training cell near accepted route")

def derive(archive,exe,client_map,client_adrn):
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
        session,request,provider=encounter_position(c,loaded)
        pet=session.player_state.pets[SLOT]
        assert pet.state[META]["count"]==1 and pet.state["level"]==1 and pet.state["exp"]==0
        assert pet.state["hp"]==pet.state["max_hp"] and pet.state["hp"]>0
        assert provider=="RECOVERED25_SERVER_COLLISION"
        runtime=stack.petskill_runtime
        skill,=(s.template_id for s in pet.skills if runtime.skills[s.template_id].function_name==NORMAL_ATTACK)
        ctx=c.start_group_battle(session,request,entry_count_roll=1,selection_rolls=(0,),
            birth_rolls=(birth,),allied_pet_slots=(0,))
        spawn,=ctx.spawned_enemies
        enemy=spawn.participant
        ally,=ctx.battle.allied_pets
        assert (spawn.variant.enemy_id,spawn.birth.level)==(120,3) and ally.source_pet_slot==0
        assert ally.hp==pet.state["hp"] and enemy.hp==enemy.max_hp
        actor,eid=ally.participant_id,enemy.participant_id
        ctx=c.begin_persistent_group_battle(ctx,slots={"player":0,actor:5,eid:10})
        profiles={"player":BattleCombatProfile(ctx.battle.player.quick,0,0,0,0,0),
                  actor:BattleCombatProfile(ally.quick,0,*(pet.state[k] for k in ("earth","water","fire","wind"))),
                  eid:BattleCombatProfile(enemy.quick,0,*(getattr(spawn.template,k) for k in ("earth","water","fire","wind")))}
        rolls=OrdinaryAttackRolls(dodge_roll_1_10000=10000,critical_roll_1_10000=10000,
            damage_roll=0,minimum_damage_roll_0_1=1)
        wait=BattleCommand(BATTLE_COM_WAIT)
        damage=[]
        for _ in range(enemy.hp):
            resolved,command=resolve_owned_basic_skill(ctx,pet_slot=SLOT,skill_id=skill,runtime=runtime,enemy_id=eid)
            assert resolved==actor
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
        assert ai_delta==20
        level=pet.state["level"]; remainder=award
        while remainder>=masters.exp.threshold(level):
            remainder-=masters.exp.threshold(level);level+=1
        gains=level-pet.state["level"]
        assert gains>0
        after=c.settle_persistent_group_battle_with_recovered25_exp(ctx,pet_level_growth_rolls_by_slot={
            0:tuple(PetLevelGrowthRolls(DRAWS,RANK_ROLL_RANGES[pet.growth.pet_rank][0]) for _ in range(gains))})
        grown=after.player_state.pets[SLOT]
        assert (grown.state["level"],grown.state["exp"],grown.state["max_exp"])==(level,remainder,masters.exp.threshold(level))
        assert (grown.template_id,grown.variant_id,grown.skills,grown.state[META])==(pet.template_id,pet.variant_id,pet.skills,pet.state[META])
        assert (grown.growth.pet_rank,grown.growth.alloc_point)==(pet.growth.pet_rank,pet.growth.alloc_point)
        assert grown.growth.variable_ai==min(10000,pet.growth.variable_ai+ai_delta+500*gains)
        assert all(getattr(grown.growth,k)>getattr(pet.growth,k) for k in ("internal_vital","internal_strength","internal_toughness","internal_dexterity"))
        assert after.player_state.character==session.player_state.character and after.player_position==session.player_position
        assert after.world_flags==session.world_flags and set(after.player_state.pets)=={SLOT}
        c.save_game("post-rebirth-battle",after)
        resumed=c.continue_game("post-rebirth-battle")
        assert encode_local_runtime_session(resumed)==encode_local_runtime_session(after)
        assert c.persistence.load("reborn")==old_save
        return {"schema":"stoneage.pet.recovered25.post_rebirth_battle_probe.r1",
            "template":pet.template_id.value,"rebirth_count":grown.state[META]["count"],
            "position":[after.player_position.floor_id,after.player_position.x,after.player_position.y],
            "area":21,"group":89,"enemy_variant":120,"enemy_level":3,
            "enemy_hp":enemy.hp,"actual_round_damage":damage,"learned_attack_skill":skill,
            "actual_battle_exp_award":award,"level_after":level,"remaining_exp":remainder,
            "levels_gained":gains,"rebirth_identity_preserved":True,"actual_save_reload":True,
            "prior_save_unchanged":True,"controlled_pre_rebirth_exp":True,
            "controlled_encounter_placement":True,"collision_provider":provider,
            "controlled_battle_rolls":True,"natural_route_replayed":False,
            "native_full_process_verified":False,"official_closures":0,"npc_locked":True}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for key in ("archive","exe","client-map","client-adrn"):p.add_argument("--"+key,type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe,a.client_map,a.client_adrn),sort_keys=True))
