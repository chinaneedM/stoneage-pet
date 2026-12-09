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
        return {"schema":"stoneage.pet.recovered25.post_rebirth_walk_encounter.r1",
            "template":pet.template_id.value,"rebirth_count":pet.state[META]["count"],
            "start":[start.floor_id,start.x,start.y],
            "end":[session.player_position.floor_id,session.player_position.x,session.player_position.y],
            "approach_steps":len(path),"encounter_steps":2,"warps":warps,"collision_providers":sorted(providers),
            "area":area.index,"group":group,"enemy_variant":spawn.variant.enemy_id,"enemy_level":spawn.birth.level,
            "reborn_pet_battle_entry":True,"pet_identity_unchanged":True,"prior_save_unchanged":True,
            "direct_encounter_placement":False,"controlled_encounter_rolls":True,"controlled_pre_rebirth_exp":True,
            "native_full_process_verified":False,"official_closures":0,"npc_locked":True}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for key in ("archive","exe","client-map","client-adrn"):p.add_argument("--"+key,type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe,a.client_map,a.client_adrn),sort_keys=True))
