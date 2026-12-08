"""Extend the accepted opt-in starter candidate to real local battle settlement.

Use source-bound encounter/EXP data, existing coordinator and persistence.
A controlled player level, map placement, battle damage and RNG isolate the
pet integration. No natural travel, native grant or riding unlock claim.
"""
from argparse import ArgumentParser
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import MappingProxyType, SimpleNamespace

from test_stoneage_local_runtime_session_coordinator import _battle_player_state
from tools.pet_recovered25_starter_new_game_candidate import (
    SourceStarterMasters, CandidateStarterPlayerFactory, evidence, digest,
)
from tools.pet_recovered25_starter_selection import Recovered25StarterSelection
from tools.pet_recovered25_starter_owned import OwnedStarterPlayerFactory, verified_grant_evidence, GRANT_META
from tools.pet_recovered25_rebirth_shared_session import META, read_owned_pet_loyalty
from tools.pet_recovered25_loyalty_model import visible_loyalty
from tools.stoneage_battle_round_model import (
    BattleCombatProfile, BattleCommand, BATTLE_COM_WAIT, BATTLE_COM_ATTACK,
    OrdinaryAttackRolls,
)
from tools.stoneage_enemy_spawn_model import EnemyBirthRolls
from tools.stoneage_pet_growth_model import PetLevelGrowthRolls, RANK_ROLL_RANGES
from tools.stoneage_singleplayer_domain import MapPosition, PlayerState, PetSlot, HistoricalStaticData
from tools.stoneage_local_runtime_core import load_runtime_bootstrap_file
from tools.stoneage_recovered25_world_profile_adapter import (
    Recovered25WorldProfileAdapter, Recovered25FreshStartFactory,
)
from tools.stoneage_recovered25_local_runtime_stack import Recovered25LocalRuntimeStack
from tools.stoneage_local_runtime_session_coordinator import LocalRuntimeSessionCoordinator
from tools.stoneage_local_filesystem_persistence import LocalFilesystemPersistenceStore
from tools.stoneage_recovered25_encounter_runtime import load_recovered25_encounter_runtime, _area
from tools.stoneage_recovered25_enemy_exp_runtime import load_recovered25_enemy_exp_runtime
from tools.stoneage_encount_chain_probe import parse_encount
from tools.stoneage_tw10_25_encounter_bridge import active_encounter_area

ROOT=Path(__file__).resolve().parents[1]
SHARED=ROOT/".shared-governance"


def run(archive,exe,*,owned=False):
    if owned:
        verified_grant_evidence()
    owner={"index":1,"key":"local-battle-owner","name":"battle-player"}
    loyalty_checks=[]
    if owned:
        status_report=evidence("recovered25-starter-status-fields")
        native_status, = (
            case["status_projection"] for case in status_report["cases"]
            if case["enemy"]==1 and case["raw_roll"]==1<<30 and case["status_projection"] is not None
        )
        assert native_status["skill_slots_exact_equal"]
        stable_status={
            key:native_status["observed"][key] for key in (
                "graphic_id","base_graphic_id","earth","water","fire","wind",
                "max_skill_slots","critical","counter","rare",
            )
        }
        raw_skill_slots=native_status["raw_skill_slots"]
        initial_skill_ids=tuple(skill for skill in raw_skill_slots if skill>0)
    prior=evidence("recovered25-starter-new-game-candidate-run")
    assert prior["existing_new_game_port"] and not prior["native_starter_grant_equivalence"]
    masters=SourceStarterMasters.load(archive,exe)
    data,setup=exe.parent/"data",exe.parent/"setup.cf"
    provenance=json.loads((SHARED/"research/recovered/STONEAGE-O21-ENCOUNTER-TWO-NAMED-PET-SOURCE-R1.json").read_bytes())
    for name in ("encount.txt","group1.txt","enemy.txt","enemybase.txt"):
        assert digest(data/name)==provenance["original_sources"][name]["sha256"]
    profile=load_runtime_bootstrap_file(SHARED/"game/RUNTIME-BOOTSTRAP-RECOVERED25-R1.json")
    world=Recovered25WorldProfileAdapter.from_repository(profile)
    stable=load_recovered25_encounter_runtime(data_dir=data,setup=setup)
    # Match the already accepted bounded materializable-but-not-stable
    # encounter projection used in the captured pet lifecycle.
    assert all(a.floor!=100 for a in stable.encounter_areas)
    _,rows,bad,_=parse_encount(data/"encount.txt")
    assert not bad
    areas=tuple(_area(row) for row in rows if row["floor"]==100)
    assert len(areas)==45
    static=HistoricalStaticData(encounter_areas=areas,encounter_groups=stable.groups,
                                enemy_variants=stable.enemies)
    runtime=SimpleNamespace(encounter_areas=areas,groups=static.encounter_groups,
                            enemies=static.enemy_variants,static_data=static)
    area,=[a for a in areas if a.index==21]
    position=next(MapPosition(100,x,y) for y in range(area.min_y,area.max_y+1)
        for x in range(area.min_x,area.max_x+1)
        if active_encounter_area(areas,floor=100,x=x,y=y)==area
        and world.topology.is_valid_position(MapPosition(100,x,y)))
    exp=masters.exp
    assert (exp.threshold(1),exp.threshold(2))==(2,6)
    def player(_):
        p=_battle_player_state()
        p.character=PlayerState(MappingProxyType({**p.character.fields,
            "level":35,"exp":0,"max_exp":exp.threshold(35),"transmigrations":0}))
        return p
    birth_rolls=(0,1,2,3,0,1,2,3,0,1)
    starter=CandidateStarterPlayerFactory(masters,Recovered25StarterSelection(),player,
        lambda _:EnemyBirthRolls(1,(0,0,0,0),birth_rolls))
    if owned:
        starter=OwnedStarterPlayerFactory(masters,Recovered25StarterSelection(),player,
            lambda _:EnemyBirthRolls(1,(0,0,0,0),birth_rolls),lambda _:dict(owner))
    def check_owner(session,stage):
        pet=session.player_state.pets[PetSlot(0)]
        assert pet.state[META]=={"count":0,"owner_key":owner["key"],
                                  "owner_name":owner["name"],"owner_index":owner["index"]}
        assert pet.state[GRANT_META]["fixed_ai_at_grant_return"]==0
        assert pet.state[GRANT_META]["owner_binding_native_verified"] is True
        assert pet.state[GRANT_META]["source_initial_status_verified"] is True
        assert pet.state[GRANT_META]["initial_skill_slot_ids"]==raw_skill_slots
        assert tuple(skill.template_id for skill in pet.skills)==initial_skill_ids
        assert all(pet.state[key]==value for key,value in stable_status.items())
        charm=session.player_state.character.fields["charm"]
        owner_level=session.player_state.character.fields["level"]
        modai=masters.templates.templates[pet.template_id.value].ai
        value=read_owned_pet_loyalty(session,slot=PetSlot(0),owner=owner,
            effective_charm=charm,enemybase_runtime=masters.templates)
        assert value==visible_loyalty(owner_level=owner_level,effective_charm=charm,
            pet_level=pet.state["level"],modai=modai,variable_ai=pet.growth.variable_ai,
            owner_valid=True,owner_transmigration=0)
        # Read the same session below the cap to expose the growth delta
        # without changing the charm used during the controlled battle.
        uncapped=read_owned_pet_loyalty(session,slot=PetSlot(0),owner=owner,
            effective_charm=2,enemybase_runtime=masters.templates)
        without_growth=visible_loyalty(owner_level=owner_level,effective_charm=2,
            pet_level=pet.state["level"],modai=modai,variable_ai=0,
            owner_valid=True,owner_transmigration=0)
        assert 0<uncapped<100
        assert uncapped-without_growth==pet.growth.variable_ai//100
        loyalty_checks.append(dict(stage=stage,level=pet.state["level"],
            variable_ai=pet.growth.variable_ai,current_loyalty=value,owner_preserved=True,
            source_status_and_skill_identity_preserved=True,
            controlled_charm_loyalty=uncapped,controlled_charm_loyalty_without_growth=without_growth))
    stack=Recovered25LocalRuntimeStack(profile=profile,world_adapter=world,
        region_provider=None,transition_resolver=None,transition_evaluator=None,
        fresh_start_factory=Recovered25FreshStartFactory(world,starter),
        encounter_runtime=runtime,enemybase_runtime=masters.templates,exp_runtime=exp,
        enemy_exp_runtime=load_recovered25_enemy_exp_runtime(exe))
    with TemporaryDirectory() as tmp:
        c=LocalRuntimeSessionCoordinator(stack,LocalFilesystemPersistenceStore(Path(tmp)))
        s=c.new_game(1)
        initial=s.player_state.pets[PetSlot(0)]
        witness=prior["independent"][0]
        assert (initial.variant_id.value,initial.template_id.value,initial.state["hp"])==(
            witness["enemy"],witness["template"],witness["hp"])
        if owned: check_owner(s,"new_game")
        c.save_game("initial",s)
        s=c.continue_game("initial")
        assert s.player_state.pets[PetSlot(0)]==initial
        if owned: check_owner(s,"initial_reload")
        # Explicit test placement, not a historical route.
        s=replace(s,player_position=position)
        reports=[]
        for _ in range(8):
            before=s.player_state.pets[PetSlot(0)]
            group=stack.request_encounter_group(s,group_roll=100)
            assert (group.area_index,group.group_id)==(21,89)
            ctx=c.start_group_battle(s,group,entry_count_roll=1,
                selection_rolls=(0,),birth_rolls=(EnemyBirthRolls(1,(0,0,0,0),birth_rolls),),
                ride_pet_slot=0)
            opponent=ctx.spawned_enemies[0]
            assert (opponent.variant.enemy_id,opponent.birth.level)==(120,3)
            reward=stack.enemy_exp_runtime.spawn_reward(opponent)
            assert reward==opponent.participant.reward_exp
            enemy=replace(ctx.battle.enemies[0],hp=1)
            ctx=replace(ctx,battle=replace(ctx.battle,enemies=(enemy,)))
            eid=enemy.participant_id
            ctx=c.begin_persistent_group_battle(ctx,slots={"player":0,eid:10})
            ctx,result=c.resolve_persistent_attack_wait_round(ctx,
                commands={"player":BattleCommand(BATTLE_COM_ATTACK,command2=10),eid:BattleCommand(BATTLE_COM_WAIT)},
                initiative_random_subtracts={"player":0,eid:0},
                profiles={key:BattleCombatProfile(fixed_dex=dex,fixed_luck=0,earth=0,water=0,fire=0,wind=0)
                    for key,dex in (("player",100),(eid,4))},defense_profile="newpower_70pct",
                attack_rolls={"player":OrdinaryAttackRolls(dodge_roll_1_10000=10000,
                    critical_roll_1_10000=10000,damage_roll=0,minimum_damage_roll_0_1=1)})
            assert result.after.result=="victory"
            award=result.after.pending_exp_by_participant_id["pet:0"]
            assert award==reward*60//100 and award>0
            level=before.state["level"]
            rem=before.state["exp"]+award
            while rem>=exp.threshold(level):
                rem-=exp.threshold(level)
                level+=1
            gains=level-before.state["level"]
            roll=RANK_ROLL_RANGES[before.growth.pet_rank][0]
            s=c.settle_persistent_group_battle_with_recovered25_exp(ctx,
                pet_level_growth_rolls_by_slot={0:tuple(PetLevelGrowthRolls(birth_rolls,roll)
                    for _ in range(gains))})
            pet=s.player_state.pets[PetSlot(0)]
            assert (pet.state["level"],pet.state["exp"],pet.state["max_exp"])==(level,rem,exp.threshold(level))
            assert (pet.variant_id,pet.template_id,pet.skills)==(initial.variant_id,initial.template_id,initial.skills)
            assert pet.growth.alloc_point==initial.growth.alloc_point
            assert pet.growth.pet_rank==initial.growth.pet_rank
            assert pet.state["recovered25_starter_candidate"] is True
            if gains:
                assert pet.growth!=before.growth
                assert pet.growth.variable_ai==min(10000,before.growth.variable_ai+500*gains)
            if owned: check_owner(s,"battle_"+str(len(reports)+1))
            reports.append(dict(enemy=120,enemy_level=3,source_reward=reward,pet_award=award,
                levels_gained=gains,level=level,exp=rem,next_exp=exp.threshold(level),
                growth_identity_preserved=True))
            if gains: break
        assert reports[-1]["levels_gained"]>0
        c.save_game("grown",s)
        resumed=c.continue_game("grown")
        assert resumed.player_state.pets[PetSlot(0)]==pet
        if owned:
            check_owner(resumed,"grown_reload")
            assert loyalty_checks[-1]["current_loyalty"]==loyalty_checks[-2]["current_loyalty"]
            assert loyalty_checks[-1]["controlled_charm_loyalty"]==loyalty_checks[-2]["controlled_charm_loyalty"]
            assert loyalty_checks[-1]["variable_ai"]>loyalty_checks[0]["variable_ai"]
            try:
                read_owned_pet_loyalty(resumed,slot=PetSlot(0),owner={**owner,"key":"other"},
                    effective_charm=resumed.player_state.character.fields["charm"],
                    enemybase_runtime=masters.templates)
            except ValueError:
                pass
            else:
                raise AssertionError("wrong owner accepted after battle")
    if owned:
        accepted=evidence("recovered25-starter-candidate-battle")
        assert reports==accepted["battle_results"]
        return dict(schema="stoneage.pet.recovered25.starter_owned_battle.r1",
            previous_battle_results_reproduced=True,battle_results=reports,
            ownership_and_growth_checks=loyalty_checks,wrong_owner_rejected_after_reload=True,
            native_numeric_birth_verified_in_prior_receipt=True,
            native_status_and_skill_identity_retained=True,controlled_query_effective_charm=2,
            owned_factory_executed=True,initial_save_reload=True,grown_save_reload=True,
            controlled_player_level=35,controlled_map_placement=True,
            controlled_ride_selection=True,controlled_hp_and_rng=True,
            original_startup_loyalty_refresh_timing_verified=False,
            stable_encounter_admission=False,full_original_process_started=False,
            historical_official_deployment_verified=False,original_assets_published=False,
            official_closures=0,npc_locked=True)
    return dict(schema="stoneage.pet.recovered25.starter_candidate_battle.r1",
        prior_candidate_sha256=sha256((ROOT/"evidence/source-screen/recovered25-starter-new-game-candidate-run.json").read_bytes()).hexdigest(),
        starter_enemy=initial.variant_id.value,starter_template=initial.template_id.value,
        new_game_executed=True,source_encounter_and_exp=True,initial_save_reload=True,
        battle_results=reports,grown_save_reload=True,controlled_player_level=35,
        controlled_map_placement=True,controlled_ride_selection=True,controlled_hp_and_rng=True,
        stable_encounter_admission=False,native_starter_grant_equivalence=False,
        starter_owner_loyalty_verified=False,full_original_process_started=False,
        historical_official_deployment_verified=False,original_assets_published=False,
        official_closures=0,npc_locked=True)


if __name__=="__main__":
    p=ArgumentParser();p.add_argument("--archive",type=Path,required=True);p.add_argument("--exe",type=Path,required=True)
    p.add_argument("--owned",action="store_true")
    a=p.parse_args();print(json.dumps(run(a.archive,a.exe,owned=a.owned),sort_keys=True))
