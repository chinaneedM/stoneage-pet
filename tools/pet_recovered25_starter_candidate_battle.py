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
from tools.pet_recovered25_owned_basic_skill import resolve_owned_basic_skill
from tools.pet_recovered25_rebirth_shared_session import META, read_owned_pet_loyalty
from tools.pet_recovered25_loyalty_model import visible_loyalty
from tools.stoneage_battle_round_model import (
    BattleCombatProfile, BattleCommand, BATTLE_COM_WAIT, BATTLE_COM_ATTACK,
    OrdinaryAttackRolls,
)
from tools.stoneage_enemy_spawn_model import EnemyBirthRolls
from tools.stoneage_enemy_ai_petskill_bridge import NORMAL_ATTACK, NORMAL_GUARD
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
from tools.stoneage_recovered25_petskill_runtime import load_recovered25_petskill_runtime
from tools.stoneage_encount_chain_probe import parse_encount
from tools.stoneage_tw10_25_encounter_bridge import active_encounter_area

ROOT=Path(__file__).resolve().parents[1]
SHARED=ROOT/".shared-governance"


def run_allied_skills(coordinator, session, skill_runtime, birth_rolls):
    """Exercise learned commands on a real allied slot in the offline model."""
    stack = coordinator.stack
    slot = PetSlot(0)
    original = session.player_state.pets[slot]
    definitions = {
        skill_runtime.skills[skill.template_id].function_name: skill.template_id
        for skill in original.skills
    }
    assert set(definitions) == {NORMAL_ATTACK, NORMAL_GUARD}
    attack = definitions[NORMAL_ATTACK]
    guard = definitions[NORMAL_GUARD]
    group = stack.request_encounter_group(session, group_roll=100)
    assert (group.area_index, group.group_id) == (21, 89)
    battle = coordinator.start_group_battle(
        session, group, entry_count_roll=1, selection_rolls=(0,),
        birth_rolls=(EnemyBirthRolls(1, (0, 0, 0, 0), birth_rolls),),
        allied_pet_slots=(slot.value,),
    )
    pet, = battle.battle.allied_pets
    opponent, = battle.spawned_enemies
    enemy = opponent.participant
    assert battle.battle.ride_pet is None and (opponent.variant.enemy_id, enemy.level) == (120, 3)
    pid, eid = pet.participant_id, enemy.participant_id
    battle = coordinator.begin_persistent_group_battle(battle, slots={"player": 0, pid: 5, eid: 10})
    elements = ("earth", "water", "fire", "wind")
    profiles = {
        "player": BattleCombatProfile(100, 0, 0, 0, 0, 0),
        pid: BattleCombatProfile(pet.quick, 0, *(original.state[key] for key in elements)),
        eid: BattleCombatProfile(enemy.quick, 0, *(getattr(opponent.template, key) for key in elements)),
    }
    rolls = OrdinaryAttackRolls(
        dodge_roll_1_10000=10000, critical_roll_1_10000=10000, damage_roll=0,
        guard_roll_1_100=1, minimum_damage_roll_0_1=0,
    )
    wait = BattleCommand(BATTLE_COM_WAIT)

    def resolve(context, pet_command, enemy_command, attacker, attack_rolls):
        return coordinator.resolve_persistent_attack_wait_round(
            context, commands={"player": wait, pid: pet_command, eid: enemy_command},
            initiative_random_subtracts={actor: 0 for actor in profiles},
            profiles=profiles, attack_rolls={attacker: attack_rolls}, defense_profile="newpower_70pct",
        )

    # Negative controls distinguish an owned learned skill from a valid
    # definition elsewhere in the source table and from an invalid target.
    unlearned = next(key for key in skill_runtime.skills if key > 0 and key not in (attack, guard))
    for invalid, target, message in (
        (unlearned, eid, "current learned roster"),
        (attack, "player", "living enemy target"),
    ):
        try:
            resolve_owned_basic_skill(battle, pet_slot=slot, skill_id=invalid, runtime=skill_runtime, enemy_id=target)
        except ValueError as error:
            assert message in str(error)
        else:
            raise AssertionError("invalid allied pet command was accepted")

    actor, guard_command = resolve_owned_basic_skill(battle, pet_slot=slot, skill_id=guard, runtime=skill_runtime)
    assert actor == pid
    enemy_attack = BattleCommand(BATTLE_COM_ATTACK, command2=5)
    _, waiting = resolve(battle, wait, enemy_attack, eid, rolls)
    current, guarding = resolve(battle, guard_command, enemy_attack, eid, rolls)
    assert waiting.after.hp_by_participant_id[pid] < pet.hp
    assert guarding.after.hp_by_participant_id[pid] == pet.hp
    assert guarding.after.last_commands[pid] == guard_command
    assert guarding.after.hp_by_participant_id["player"] == battle.battle.player.hp

    damage = []
    # A legitimate full-health opponent must be defeated by the pet alone.
    pet_rolls = replace(rolls, minimum_damage_roll_0_1=1)
    for _ in range(enemy.hp):
        actor, attack_command = resolve_owned_basic_skill(
            current, pet_slot=slot, skill_id=attack, runtime=skill_runtime, enemy_id=eid,
        )
        assert actor == pid
        current, result = resolve(current, attack_command, wait, pid, pet_rolls)
        before_hp = result.before.hp_by_participant_id[eid]
        after_hp = result.after.hp_by_participant_id[eid]
        assert before_hp > after_hp and result.after.last_commands[pid] == attack_command
        assert result.after.last_commands["player"] == wait
        damage.append(before_hp - after_hp)
        if result.after.result == "victory":
            break
    assert result.after.result == "victory" and sum(damage) == enemy.hp
    award = result.after.pending_exp_by_participant_id[pid]
    assert award > 0
    exp = stack.exp_runtime
    remaining = original.state["exp"] + award
    level = original.state["level"]
    while remaining >= exp.threshold(level):
        remaining -= exp.threshold(level)
        level += 1
    growth = (PetLevelGrowthRolls(birth_rolls, RANK_ROLL_RANGES[original.growth.pet_rank][0]),) * (
        level - original.state["level"]
    )
    settled = coordinator.settle_persistent_group_battle_with_recovered25_exp(
        current, pet_level_growth_rolls_by_slot={slot.value: growth},
    )
    pet_after = settled.player_state.pets[slot]
    assert (pet_after.state["level"], pet_after.state["exp"], pet_after.state["max_exp"]) == (
        level, remaining, exp.threshold(level),
    )
    assert pet_after.skills == original.skills and pet_after.state[META] == original.state[META]
    coordinator.save_game("allied-victory", settled)
    assert coordinator.continue_game("allied-victory").player_state.pets[slot] == pet_after

    return dict(
        schema="stoneage.pet.recovered25.owned_allied_basic_skills.r1",
        starter_enemy=original.variant_id.value, starter_template=original.template_id.value,
        allied_pet_slot=slot.value, opponent=opponent.variant.enemy_id, opponent_level=enemy.level,
        source_callback_skill_ids=definitions,
        waiting_hp=waiting.after.hp_by_participant_id[pid], guarding_hp=guarding.after.hp_by_participant_id[pid],
        enemy_starting_hp=enemy.hp, pet_attack_hp_losses=damage, pet_award=award,
        final_level=level, final_exp=remaining, owner_and_learned_skills_retained=True,
        unknown_skill_and_allied_target_rejected=True, save_reload=True,
        controlled_map_placement=True, controlled_profiles_and_rolls=True,
        full_original_process_started=False, historical_official_deployment_verified=False,
        stable_encounter_admission=False, native_owned_skill_execution_verified=False,
        original_assets_published=False, official_closures=0, npc_locked=True,
    )


def run(archive,exe,*,owned=False,allied_skills=False):
    if allied_skills and not owned:
        raise ValueError("allied skill validation requires the owned starter")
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
        if allied_skills:
            skill_source=json.loads((SHARED/"research/recovered/STONEAGE-O22-ONE-PET-SKILL-SOURCE-R1.json").read_bytes())
            assert digest(data/"petskill.txt")==skill_source["source_files"]["petskill.txt"]["sha256"]
            skill_runtime=load_recovered25_petskill_runtime(data_dir=data,setup=setup)
            return run_allied_skills(c,s,skill_runtime,birth_rolls)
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
    p.add_argument("--allied-skills",action="store_true")
    a=p.parse_args();print(json.dumps(run(a.archive,a.exe,owned=a.owned,allied_skills=a.allied_skills),sort_keys=True))
