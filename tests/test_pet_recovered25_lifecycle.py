"""Continuous bounded capture -> real battle growth -> rebirth -> save witness.

Synthetic encounter/master and EXP tables are intentional. No claim that these
are naturally reachable wild levels or actual official configurations. All
state transitions use the already accepted PET and shared runtime interfaces.
"""
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from types import MappingProxyType
import unittest

from test_stoneage_local_runtime_session_coordinator import (
    _FakeStack, _battle_player_state,
)
from tools.pet_recovered25_capture_rebirth_factory import (
    CAPTURE_LOYALTY, resolve_capture_round_with_loyalty,
)
from tools.pet_recovered25_rebirth_shared_session import (
    META, EVENT_71, read_pet_loyalty, read_owned_pet_loyalty, resolve_owner_transmigration,
)
from tools.pet_recovered25_rebirth_base_projection import apply_rebirth_with_base_projection
from tools.stoneage_enemy_spawn_model import EnemyBirthRolls
from tools.stoneage_battle_round_model import (
    BattleCombatProfile, BattleCommand, BATTLE_COM_CAPTURE, BATTLE_COM_WAIT,
    BATTLE_COM_ATTACK, OrdinaryCaptureContext, OrdinaryCaptureRolls,
    OrdinaryAttackRolls,
)
from tools.stoneage_local_runtime_core import LocalRuntimeSessionState, load_runtime_bootstrap_file
from tools.stoneage_local_runtime_session_coordinator import LocalRuntimeSessionCoordinator
from tools.stoneage_local_filesystem_persistence import LocalFilesystemPersistenceStore
from tools.stoneage_singleplayer_domain import (
    MapPosition, PetActor, PetSlot, PetGrowthState, EnemyVariantId, PetTemplateId,
    PlayerState,
)
from tools.stoneage_pet_growth_model import PetLevelGrowthRolls, pack_growth_base
from tools.stoneage_recovered25_enemybase_runtime import Recovered25EnemybaseRuntime
from tools.stoneage_recovered25_exp_runtime import Recovered25ExpRuntime

ROOT = Path(__file__).resolve().parents[1]
OWNER = {"index": 1, "key": "OwnerAccount", "name": "OwnerName"}
IDENTITY = {"count": 0, "owner_key": OWNER["key"],
            "owner_name": OWNER["name"], "owner_index": OWNER["index"]}
TARGET_BASE = (11,23,37,41)
HELPER_BASE = (43,7,19,3)
ROLLS = (0,1,2,3,0,1,2,3,0,1)


class TestBoundedLifecycle(unittest.TestCase):
    def test_owner_count_missing_and_conflicting_sources(self):
        for bad in (-1, True, "1", 2**31, None):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError,"invalid persisted"):
                resolve_owner_transmigration(PlayerState({"transmigrations":bad}))
        self.assertEqual(resolve_owner_transmigration(PlayerState({"transmigrations":0})),0)
        self.assertEqual(resolve_owner_transmigration(PlayerState({}),2),2)
        with self.assertRaisesRegex(ValueError,"explicit owner transmigration"):
            resolve_owner_transmigration(PlayerState({}))
        with self.assertRaisesRegex(ValueError,"source mismatch"):
            resolve_owner_transmigration(PlayerState({"transmigrations":1}),2)

    def test_capture_progression_rebirth_and_progression_again(self):
        profile = load_runtime_bootstrap_file(
            ROOT / ".shared-governance/game/RUNTIME-BOOTSTRAP-RECOVERED25-R1.json")
        stack = _FakeStack(profile)
        base_template = stack.enemybase_runtime.templates[88]
        # The near-boundary target avoids pretending to replay 129 levels.
        # Neither the high wild levels nor the EXP values are source data.
        values = [0] + [1000]*139
        values[129] = 50
        values[1] = 50
        stack.exp_runtime = Recovered25ExpRuntime(tuple(values), "synthetic-lifecycle")
        templates = {
            88: replace(base_template, base_vital=11, base_strength=23,
                        base_toughness=37, base_dexterity=41, init_num=20, ai=200),
            718: replace(base_template, tempno=718, base_vital=43, base_strength=7,
                         base_toughness=19, base_dexterity=3, ai=100),
        }
        stack.enemybase_runtime = Recovered25EnemybaseRuntime(templates)
        base_variant = stack.encounter_runtime.enemies[700]

        def configure(template, level):
            variant = replace(base_variant, tempno=template, level_min=level,
                              level_max=level)
            stack.encounter_runtime.enemies[700] = variant
            stack.encounter_runtime.static_data = replace(
                stack.encounter_runtime.static_data, enemy_variants={700:variant})

        def context_for(session, *, ride=None):
            group = stack.request_encounter_group(session, group_roll=0)
            return coordinator.start_group_battle(
                session, group, entry_count_roll=1, selection_rolls=(0,),
                birth_rolls=(EnemyBirthRolls(level_roll=0, birth_offsets=(0,0,0,0),
                                             spawn_allocation_rolls=ROLLS),),
                ride_pet_slot=ride)

        def combat_profiles(enemy_id):
            return {k: BattleCombatProfile(fixed_dex=dex, fixed_luck=luck,
                    earth=0,water=0,fire=0,wind=0)
                    for k,dex,luck in (("player",100,0),(enemy_id,10,0))}

        def capture(session, template, level):
            configure(template, level)
            context = context_for(session)
            enemy = replace(context.battle.enemies[0], hp=10,max_hp=100,
                            quick=10,capturable=True,capture_default=99)
            context = replace(context,battle=replace(context.battle,enemies=(enemy,)))
            eid = enemy.participant_id
            context = coordinator.begin_persistent_group_battle(
                context,slots={"player":0,eid:10})
            b = context.spawned_enemies[0].birth
            growth = PetGrowthState(b.pet_rank,b.alloc_point,b.internal_vital,
                b.internal_strength,b.internal_toughness,b.internal_dexterity)
            def factory(target,slot):
                return PetActor(PetSlot(slot),EnemyVariantId(target.source_variant_id),
                    PetTemplateId(target.source_template_id),None,
                    MappingProxyType({"level":target.level,"hp":10,"max_hp":100,
                       "mp":0,"max_mp":0,"rename_flag":0,"free_name":"",
                       "attack":target.attack,"defense":target.defense,
                       "quick":target.quick,"name":f"fixture-pet-{template}"}),(),growth)
            context,result = resolve_capture_round_with_loyalty(
                coordinator, context, owner=OWNER, effective_charm=1,
                commands={"player":BattleCommand(BATTLE_COM_CAPTURE,command2=10),
                                  eid:BattleCommand(BATTLE_COM_WAIT)},
                initiative_random_subtracts={"player":0,eid:0},
                profiles=combat_profiles(eid),attack_rolls={},
                capture_context=OrdinaryCaptureContext(attacker_charm=100,
                    occupied_pet_slots=tuple(s.value for s in session.player_state.pets)),
                capture_rolls=OrdinaryCaptureRolls(capture_roll_1_100=1),
                captured_pet_factory=factory,
                defense_profile="newpower_70pct")
            self.assertEqual(result.after.result,"victory")
            settled = coordinator.settle_persistent_group_battle_without_level_crossing(context)
            self.assertEqual(len(settled.player_state.pets),len(session.player_state.pets)+1)
            return settled

        def grow(session, slot):
            # Actual ride-pet EXP attribution and version-bound settlement.
            # Reward decays by the recipient's own level gap. Match the
            # fixture opponent level to the pet, not a level-3 opponent.
            configure(88,session.player_state.pets[PetSlot(slot)].state['level'])
            context = context_for(session,ride=slot)
            enemy = replace(context.battle.enemies[0],hp=1,max_hp=1,defense=0,quick=10)
            context = replace(context,battle=replace(context.battle,enemies=(enemy,)))
            eid = enemy.participant_id
            context = coordinator.begin_persistent_group_battle(
                context,slots={"player":0,eid:10})
            context,result = coordinator.resolve_persistent_attack_wait_round(
                context,commands={"player":BattleCommand(BATTLE_COM_ATTACK,command2=10),
                                  eid:BattleCommand(BATTLE_COM_WAIT)},
                initiative_random_subtracts={"player":0,eid:0},
                profiles=combat_profiles(eid),
                attack_rolls={"player":OrdinaryAttackRolls(
                    dodge_roll_1_10000=10000,critical_roll_1_10000=10000,
                    damage_roll=0,minimum_damage_roll_0_1=1)},
                defense_profile="newpower_70pct")
            self.assertEqual(result.after.result,"victory")
            self.assertEqual(result.after.pending_exp_by_participant_id[f"pet:{slot}"],60)
            pet = session.player_state.pets[PetSlot(slot)]
            rank = pet.growth.pet_rank
            rank_roll = (500,500,500,530,550,600)[rank]
            return coordinator.settle_persistent_group_battle_with_recovered25_exp(
                context,pet_level_growth_rolls_by_slot={slot:(
                    PetLevelGrowthRolls(ROLLS,rank_roll),)})

        with TemporaryDirectory() as tmp:
            coordinator = LocalRuntimeSessionCoordinator(
                stack=stack,persistence=LocalFilesystemPersistenceStore(Path(tmp)))
            ps = _battle_player_state()
            ps.character = PlayerState(MappingProxyType({**ps.character.fields,"level":130,"transmigrations":1}))
            original = LocalRuntimeSessionState(profile.contract_id,
                profile.runtime_world_profile,1,MapPosition(1,0,0),ps)
            loyalty = dict(slot=PetSlot(0), owner_level=130, effective_charm=1,
                           owner_transmigration=1, owner_valid=True, modai=200)
            def current(session, **changes):
                return read_owned_pet_loyalty(session, **({
                    "slot":PetSlot(0), "owner":OWNER, "effective_charm":1,
                    "enemybase_runtime":stack.enemybase_runtime,
                } | changes))

            captured = capture(original,88,129)
            captured = capture(captured,718,79)
            target = captured.player_state.pets[PetSlot(0)]
            helper = captured.player_state.pets[PetSlot(1)]
            self.assertEqual(target.growth.alloc_point,pack_growth_base(*TARGET_BASE))
            self.assertEqual(target.growth.pet_rank,0)
            self.assertEqual(helper.growth.alloc_point,pack_growth_base(*HELPER_BASE))
            self.assertEqual(target.state[META],IDENTITY)
            self.assertEqual(helper.state[META],IDENTITY)
            initial = target.state[CAPTURE_LOYALTY]
            self.assertEqual(initial["fixed_ai"],5)
            self.assertEqual(initial["modai"],200)
            self.assertEqual(initial["owner_level"],130)
            self.assertEqual(helper.state[CAPTURE_LOYALTY]["modai"],100)
            self.assertEqual(current(captured),5)
            with self.assertRaisesRegex(ValueError,"owner identity mismatch"):
                current(captured,owner={**OWNER,"key":"Other"})
            with self.assertRaisesRegex(ValueError,"missing exact recovered25 target template"):
                current(captured,enemybase_runtime=Recovered25EnemybaseRuntime({718:templates[718]}))
            coordinator.save_game("captured",captured)
            captured = coordinator.continue_game("captured")
            self.assertEqual(read_pet_loyalty(captured, **loyalty), 5)
            self.assertEqual(current(captured),5)
            grown = grow(captured,0)
            pet = grown.player_state.pets[PetSlot(0)]
            self.assertEqual((pet.state["level"],pet.state["exp"],pet.state["max_exp"]),(130,10,1000))
            self.assertEqual(pet.state[META],IDENTITY)
            self.assertEqual(pet.growth.alloc_point,target.growth.alloc_point)
            self.assertGreater(pet.growth.internal_vital,target.growth.internal_vital)
            self.assertEqual(grown.player_state.pets[PetSlot(1)],helper)
            coordinator.save_game("grown",grown)
            grown = coordinator.continue_game("grown")
            self.assertEqual(read_pet_loyalty(grown, **loyalty), 10)
            self.assertEqual(current(grown),10)
            self.assertEqual(grown.player_state.pets[PetSlot(0)].state[CAPTURE_LOYALTY],initial)
            # 110 * 100 / 200 = 55 base; battle VARIABLEAI +5, owner adjustment +5.
            self.assertEqual(current(grown,effective_charm=100),65)
            with self.assertRaisesRegex(ValueError,"owner transmigration source mismatch"):
                current(grown,owner_transmigration=0)
            untransmigrated_player = replace(grown.player_state, character=PlayerState(
                MappingProxyType({**grown.player_state.character.fields,"transmigrations":0})))
            self.assertEqual(current(replace(grown,player_state=untransmigrated_player)),5)
            self.assertEqual(resolve_owner_transmigration(grown.player_state.character),1)
            altered_player = replace(grown.player_state, character=PlayerState(
                MappingProxyType({**grown.player_state.character.fields,"level":120})))
            altered = replace(grown,player_state=altered_player)
            self.assertEqual(current(altered), read_pet_loyalty(
                altered, **(loyalty | {"owner_level":120})))
            self.assertNotEqual(current(altered), current(grown))
            self.assertEqual(current(grown),10)
            reborn,result,trace = apply_rebirth_with_base_projection(grown,
                owner=OWNER,enemybase_runtime=stack.enemybase_runtime,
                exp_runtime=stack.exp_runtime,offsets=(-2,2,-1,1),
                destinations=ROLLS,pre_equipment_only=True)
            self.assertEqual(result,1)
            self.assertEqual(sorted(s.value for s in reborn.player_state.pets),[0])
            pet = reborn.player_state.pets[PetSlot(0)]
            self.assertEqual((pet.state["level"],pet.state["exp"],pet.state["max_exp"]),(1,0,50))
            self.assertEqual(pet.state[META]["count"],1)
            self.assertEqual(pet.state[META]["owner_key"],OWNER["key"])
            self.assertEqual(pet.growth.alloc_point,0x11172325)
            self.assertIn(EVENT_71,reborn.world_flags)
            coordinator.save_game("reborn",reborn)
            reborn = coordinator.continue_game("reborn")
            self.assertEqual(read_pet_loyalty(reborn, **loyalty), 81)
            self.assertEqual(current(reborn),81)
            self.assertEqual(read_pet_loyalty(
                reborn, **(loyalty | {"owner_transmigration": 0}),
            ), 76)
            grown_again = grow(reborn,0)
            final = grown_again.player_state.pets[PetSlot(0)]
            self.assertEqual((final.state["level"],final.state["exp"],final.state["max_exp"]),(2,10,1000))
            self.assertEqual(final.state[META],pet.state[META])
            self.assertEqual(final.growth.alloc_point,pet.growth.alloc_point)
            self.assertGreater(final.growth.internal_vital,pet.growth.internal_vital)
            self.assertIn(EVENT_71,grown_again.world_flags)
            coordinator.save_game("final",grown_again)
            restored = coordinator.continue_game("final")
            self.assertEqual(restored.player_state.pets[PetSlot(0)],final)
            self.assertEqual(read_pet_loyalty(restored, **loyalty), 50)
            self.assertEqual(current(restored),50)
            self.assertEqual(read_pet_loyalty(
                restored, **(loyalty | {"owner_transmigration": 0}),
            ), 45)
            self.assertEqual(original.player_state.pets,{})


if __name__ == "__main__":
    unittest.main()
