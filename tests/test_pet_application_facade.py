"""Application command integration; fixture stack, not native client execution."""
from dataclasses import replace
from types import SimpleNamespace
import unittest

from test_pet_default_entry_runtime import actor
from test_stoneage_local_runtime_session_coordinator import _FakeStack, _battle_player_state, ROOT
from tools.pet_application_facade import PetApplicationFacade, PetEncounterEntryInputs
from tools.pet_default_entry_runtime import PetEntryObservation, EntryRecordObservation
from tools.stoneage_local_runtime_core import LocalRuntimeSessionState, load_runtime_bootstrap_file
from tools.stoneage_local_runtime_session_coordinator import (
    LocalRuntimeSessionCoordinator, InMemoryLocalPersistenceStore,
)
from tools.stoneage_singleplayer_domain import EncounterRolls, MapPosition, PetSlot
from tools.stoneage_map_collision_model import CollisionDecision
from tools.stoneage_enemy_spawn_model import EnemyBirthRolls
from tools.stoneage_singleplayer_persistence import encode_persistent_state


class PetApplicationTests(unittest.TestCase):
    def setUp(self):
        profile = load_runtime_bootstrap_file(ROOT/"game"/"RUNTIME-BOOTSTRAP-RECOVERED25-R1.json")
        self.stack = _FakeStack(profile)
        self.coordinator = LocalRuntimeSessionCoordinator(
            stack=self.stack, persistence=InMemoryLocalPersistenceStore())
        self.app = PetApplicationFacade(self.coordinator)
        self.allowed = True
        self.stack.collision_router = SimpleNamespace(
            routed_step_verdict=lambda **kw: SimpleNamespace(
                decision=CollisionDecision(self.allowed, "fixture"),
                route=SimpleNamespace(provider_kind="TEST_STATIC", evidence_class="TEST",
                    semantic_profile="TEST_STATIC_R1", exact_recovered25_binary_proof=False)))
        player = _battle_player_state()
        pet = actor(2)
        player.pets[PetSlot(2)] = pet
        player.default_pet_slot = PetSlot(2)
        self.session = LocalRuntimeSessionState(
            contract_id=profile.contract_id, world_profile=profile.runtime_world_profile,
            hometown_ordinal=1, player_position=MapPosition(1,0,0),
            player_state=player, world_flags=frozenset())
        self.entry = PetEncounterEntryInputs(
            1, (0,), (EnemyBirthRolls(level_roll=1, birth_offsets=(0,0,0,0),
            spawn_allocation_rolls=(0,1,2,3,0,1,2,3,0,1)),),
            0, (10,), 5, observation=PetEntryObservation(pet,1,False,2),
            record=EntryRecordObservation(0,1,0))
        self.rolls = EncounterRolls(0,0,1)

    def step(self, session=None, destination=MapPosition(1,0,1), roll=0, entry=None):
        return self.app.move_with_pet_encounter(
            self.session if session is None else session, destination=destination,
            frequency_roll=roll, encounter_rolls=self.rolls, entry=entry)

    def test_miss_then_hit_uses_moved_session_and_selected_pet(self):
        before = encode_persistent_state(self.session.player_state)
        miss = self.step(roll=119)
        self.assertIsNone(miss.battle)
        self.assertEqual(miss.session.player_position,MapPosition(1,0,1))
        self.assertEqual(self.coordinator.encounter_frequency.current,11)
        hit = self.step(miss.session, MapPosition(1,0,2), 10, self.entry)
        self.assertEqual(hit.session.player_position, MapPosition(1,0,2))
        self.assertEqual(hit.battle.decision.reason,"admitted")
        ctx = hit.battle.context
        self.assertEqual(ctx.origin_position, hit.session.player_position)
        self.assertEqual(ctx.battle.allied_pets[0].source_pet_slot,2)
        self.assertEqual(ctx.battle.enemies[0].level,4)
        self.assertEqual(encode_persistent_state(self.session.player_state),before)
        self.assertEqual(self.coordinator.encounter_frequency.current,10)

    def test_blocked_and_warp_suppressed_do_not_enter(self):
        previous = self.coordinator.encounter_frequency
        self.allowed = False
        blocked = self.step(entry=self.entry)
        self.assertIsNone(blocked.battle)
        self.assertFalse(blocked.movement.walk.resolution.moved)
        self.assertEqual(self.coordinator.encounter_frequency,previous)
        self.allowed = True
        warp = self.step(destination=MapPosition(1,1,0),entry=self.entry)
        self.assertIsNone(warp.battle)
        self.assertTrue(warp.movement.walk.resolution.encounter_suppressed)
        self.assertEqual(warp.session.player_position,MapPosition(2,2,2))

    def test_failed_entry_rolls_back_frequency_and_allows_retry(self):
        before = encode_persistent_state(self.session.player_state)
        frequency = self.coordinator.encounter_frequency
        with self.assertRaises(ValueError):
            self.step()
        self.assertEqual(self.coordinator.encounter_frequency,frequency)
        with self.assertRaises(ValueError):
            self.step(entry=replace(self.entry,local_pet_position=0))
        self.assertEqual(self.coordinator.encounter_frequency,frequency)
        self.assertEqual(encode_persistent_state(self.session.player_state),before)
        self.assertEqual(self.session.player_position,MapPosition(1,0,0))
        self.assertIsNotNone(self.step(entry=self.entry).battle)

    def test_rejected_entry_retains_roster_selection(self):
        rejected = self.step(entry=replace(self.entry,local_pet_position=None,
            record=EntryRecordObservation(0,0,0)))
        self.assertEqual(rejected.battle.decision.reason,"state_rejected")
        self.assertEqual(rejected.battle.context.battle.allied_pets,())
        self.assertEqual(rejected.battle.context.battle.retained_inactive_default_pet_slot,2)
        self.assertEqual(self.session.player_state.default_pet_slot,PetSlot(2))


if __name__=="__main__":
    unittest.main()
