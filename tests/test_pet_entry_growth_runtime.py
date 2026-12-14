"""Actual coordinated pet-earned EXP and growth, using controlled test data.

No synthetic terminal profit, no guessed historical threshold or RNG tables.
The shared runtime's admitted progression seam takes explicit fixture rolls.
"""
from dataclasses import replace
from types import MappingProxyType, SimpleNamespace
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from test_pet_default_entry_runtime import actor
from test_stoneage_local_runtime_session_coordinator import _FakeStack, _battle_player_state, ROOT
from tools.pet_default_entry_runtime import (
    PetEntryObservation, EntryRecordObservation, start_coordinated_default_entry,
)
from tools.stoneage_local_runtime_core import LocalRuntimeSessionState, load_runtime_bootstrap_file
from tools.stoneage_local_runtime_session_coordinator import (
    LocalRuntimeSessionCoordinator, InMemoryLocalPersistenceStore,
)
from tools.stoneage_singleplayer_domain import MapPosition, PetSlot, PetGrowthState, EncounterRolls
from tools.stoneage_map_collision_model import CollisionDecision
from tools.pet_application_facade import PetApplicationFacade, PetEncounterEntryInputs
from tools.stoneage_singleplayer_persistence import encode_persistent_state
from tools.stoneage_local_filesystem_persistence import LocalFilesystemPersistenceStore
from tools.stoneage_encounter_frequency_model import EncounterFrequencyState
from tools.stoneage_enemy_spawn_model import EnemyBirthRolls
from tools.stoneage_battle_round_model import (
    BATTLE_COM_ATTACK, BATTLE_COM_WAIT, BattleCommand, BattleCombatProfile, OrdinaryAttackRolls,
)
from tools.stoneage_pet_growth_model import PetLevelGrowthRolls
from tools.stoneage_player_growth_model import LEGACY_CUMULATIVE_EXP


class PetEntryGrowthRuntimeTests(unittest.TestCase):
    def test_pet_earns_exp_levels_and_reenters_after_save(self):
        self._exercise(via_application=False)

    def test_application_walk_battle_growth_save_and_walk_reentry(self):
        self._exercise(via_application=True)

    def test_application_growth_disk_reopen(self):
        self._exercise(via_application=True, disk=True)

    def _exercise(self, *, via_application, disk=False):
        profile = load_runtime_bootstrap_file(ROOT/"game"/"RUNTIME-BOOTSTRAP-RECOVERED25-R1.json")
        stack = _FakeStack(profile)
        if disk:
            directory=TemporaryDirectory(prefix="pet-growth-")
            self.addCleanup(directory.cleanup)
            root=Path(directory.name)
            store=LocalFilesystemPersistenceStore(root)
        else:
            store=InMemoryLocalPersistenceStore()
        coordinator = LocalRuntimeSessionCoordinator(stack=stack, persistence=store)
        app = PetApplicationFacade(coordinator)
        if via_application:
            stack.collision_router = SimpleNamespace(
                routed_step_verdict=lambda **kw: SimpleNamespace(
                    decision=CollisionDecision(True, "fixture"),
                    route=SimpleNamespace(provider_kind="TEST_STATIC", evidence_class="TEST",
                        semantic_profile="TEST_STATIC_R1", exact_recovered25_binary_proof=False)))
        player = _battle_player_state()
        slot = PetSlot(2)
        original = actor(2)
        # A controlled combat power and near-threshold EXP fixture. Not a
        # species template or a claim about original level-four balance.
        pet = replace(original,
            state=MappingProxyType(dict(original.state)|{"exp":400,"attack":200}),
            growth=PetGrowthState(4,0x12131516,1800,1900,2100,2200,0))
        player.pets[slot]=pet
        player.default_pet_slot=slot
        session=LocalRuntimeSessionState(
            contract_id=profile.contract_id,world_profile=profile.runtime_world_profile,
            hometown_ordinal=1,player_position=MapPosition(1,0,0),
            player_state=player,world_flags=frozenset({"growth-test"}))
        before=encode_persistent_state(player)
        spawn=dict(entry_count_roll=1,selection_rolls=(0,),birth_rolls=(EnemyBirthRolls(
            level_roll=1,birth_offsets=(0,0,0,0),
            spawn_allocation_rolls=(0,1,2,3,0,1,2,3,0,1)),),
            player_position=0,enemy_positions=(10,),local_pet_position=5,
            record=EntryRecordObservation(0,1,0))
        if via_application:
            step = app.move_with_pet_encounter(
                session, destination=MapPosition(1,0,1), frequency_roll=0,
                encounter_rolls=EncounterRolls(0,0,1),
                entry=PetEncounterEntryInputs(observation=PetEntryObservation(pet,1,False,2), **spawn))
            self.assertTrue(step.movement.frequency.encounter_triggered)
            self.assertEqual(step.session.player_position,MapPosition(1,0,1))
            start=step.battle
        else:
            start=start_coordinated_default_entry(
                coordinator,session,stack.request_encounter_group(session,group_roll=0),
                observation=PetEntryObservation(pet,1,False,2),**spawn)
        ctx=start.context
        self.assertEqual(ctx.origin_position,MapPosition(1,0,1) if via_application else session.player_position)
        eid=ctx.battle.enemies[0].participant_id
        self.assertEqual(ctx.battle.enemies[0].level,4)
        self.assertEqual(ctx.battle.enemies[0].reward_exp,100)
        pid="pet:2"
        ids=("player",pid,eid)
        profiles={i:BattleCombatProfile(fixed_dex=100,fixed_luck=0,
                   earth=0,water=0,fire=0,wind=0) for i in ids}
        rolls=OrdinaryAttackRolls(dodge_roll_1_10000=10000,
            critical_roll_1_10000=10000,damage_roll=0,minimum_damage_roll_0_1=1)
        for _ in range(40):
            if ctx.persistent_battle_state.phase=="finished":
                break
            ctx,_=coordinator.resolve_persistent_attack_wait_round(
                ctx,commands={"player":BattleCommand(BATTLE_COM_WAIT),
                              pid:BattleCommand(BATTLE_COM_ATTACK,10),
                              eid:BattleCommand(BATTLE_COM_WAIT)},
                initiative_random_subtracts={i:0 for i in ids},
                profiles=profiles,attack_rolls={pid:rolls},
                defense_profile="newpower_70pct",tie_break_order=ids)
        terminal=ctx.persistent_battle_state
        self.assertEqual(terminal.result,"victory")
        self.assertGreater(terminal.turn,0)
        self.assertEqual(dict(terminal.pending_exp_by_participant_id),{"player":0,pid:100})
        self.assertEqual(dict(terminal.pending_pet_variable_ai_by_participant_id),{pid:1})
        self.assertEqual(encode_persistent_state(player),before)
        with self.assertRaises(ValueError):
            coordinator.settle_persistent_group_battle_without_level_crossing(ctx)
        self.assertEqual(encode_persistent_state(player),before)
        progression=dict(player_exp_profile=LEGACY_CUMULATIVE_EXP,
            next_player_max_exp_by_level={},pet_exp_profile=LEGACY_CUMULATIVE_EXP,
            next_pet_max_exp_by_slot={2:{5:900}})
        with self.assertRaises(ValueError):
            coordinator.settle_persistent_group_battle_with_progression(
                ctx,**progression,pet_level_growth_rolls_by_slot={2:()})
        self.assertEqual(encode_persistent_state(player),before)
        settled=coordinator.settle_persistent_group_battle_with_progression(
            ctx,**progression,pet_level_growth_rolls_by_slot={2:(
                PetLevelGrowthRolls((0,0,0,1,1,2,2,2,3,3),530),)})
        grown=settled.player_state.pets[slot]
        self.assertEqual((grown.state["level"],grown.state["exp"],grown.state["max_exp"]),(5,500,900))
        self.assertEqual((grown.state["hp"],grown.state["max_hp"]),(60,142))
        self.assertEqual((grown.state["attack"],grown.state["defense"],grown.state["quick"]),(25,27,23))
        self.assertEqual((grown.growth.internal_vital,grown.growth.internal_strength,
                         grown.growth.internal_toughness,grown.growth.internal_dexterity),
                         (1911,2011,2227,2327))
        self.assertEqual(grown.growth.variable_ai,501)
        self.assertEqual((grown.growth.pet_rank,grown.growth.alloc_point),(4,0x12131516))
        self.assertEqual(settled.player_state.default_pet_slot,slot)
        self.assertEqual(settled.player_state.character.fields["exp"],0)
        self.assertEqual(encode_persistent_state(player),before)
        self.assertEqual(settled.player_position,ctx.origin_position)
        command = app if via_application else coordinator
        command.save_game("pet-growth",settled)
        if disk:
            files=list(root.iterdir())
            self.assertEqual(len(files),1)
            self.assertTrue(files[0].name.endswith(".save.json"))
            raw=files[0].read_bytes()
            coordinator=LocalRuntimeSessionCoordinator(
                stack=stack,persistence=LocalFilesystemPersistenceStore(root))
            app=PetApplicationFacade(coordinator)
            command=app
        restored=command.continue_game("pet-growth")
        if disk:
            self.assertEqual(coordinator.encounter_frequency,EncounterFrequencyState())
            self.assertEqual(files[0].read_bytes(),raw)
            self.assertEqual(list(root.iterdir()),files)
        self.assertEqual(restored.player_position,settled.player_position)
        self.assertEqual(encode_persistent_state(restored.player_state),
                         encode_persistent_state(settled.player_state))
        if via_application:
            second = app.move_with_pet_encounter(
                restored,destination=MapPosition(1,0,2),frequency_roll=0,
                encounter_rolls=EncounterRolls(0,0,1),
                entry=PetEncounterEntryInputs(
                    observation=PetEntryObservation(restored.player_state.pets[slot],1,False,2),**spawn))
            self.assertTrue(second.movement.frequency.encounter_triggered)
            self.assertEqual(second.session.player_position,MapPosition(1,0,2))
            reentered=second.battle
            self.assertEqual(reentered.context.origin_position,second.session.player_position)
        else:
            reentered=start_coordinated_default_entry(coordinator,restored,
                stack.request_encounter_group(restored,group_roll=0),
                observation=PetEntryObservation(restored.player_state.pets[slot],1,False,2),**spawn)
        ally=reentered.context.battle.allied_pets[0]
        self.assertEqual((ally.level,ally.hp,ally.max_hp,ally.attack,ally.defense,ally.quick),
                         (5,60,142,25,27,23))
        self.assertEqual(ally.source_pet_slot,2)


if __name__=="__main__":
    unittest.main()
