"""Exercise the actual shared coordinator success-only capture port.

Use the existing governance fixture stack, not an independent battle model.
Owner and encounter values are controlled local fixtures.
"""
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import MappingProxyType, SimpleNamespace
import unittest

from test_stoneage_local_runtime_session_coordinator import (
    _FakeStack, _battle_player_state,
)
from tools.pet_recovered25_capture_rebirth_factory import wrap_ordinary_capture_factory
from tools.pet_recovered25_rebirth_shared_session import META
from tools.stoneage_enemy_spawn_model import EnemyBirthRolls
from tools.stoneage_battle_round_model import (
    BattleCombatProfile, BattleCommand, BATTLE_COM_CAPTURE, BATTLE_COM_WAIT,
    OrdinaryCaptureContext, OrdinaryCaptureRolls,
)
from tools.stoneage_local_runtime_core import LocalRuntimeSessionState, load_runtime_bootstrap_file
from tools.stoneage_local_runtime_session_coordinator import LocalRuntimeSessionCoordinator
from tools.stoneage_local_filesystem_persistence import LocalFilesystemPersistenceStore
from tools.stoneage_singleplayer_domain import (
    MapPosition, PetActor, PetSlot, PetGrowthState, EnemyVariantId, PetTemplateId,
)

ROOT = Path(__file__).resolve().parents[1]
OWNER = {"index": 1, "key": "OwnerAccount", "name": "OwnerName"}
RECEIPT = ROOT / "evidence/source-screen/recovered25-capture-rebirth-identity.json"


class TestCaptureRebirthFactory(unittest.TestCase):
    def test_exact_native_receipt(self):
        raw = RECEIPT.read_bytes()
        self.assertEqual(sha256(raw).hexdigest(),
            "717bf9e9eb8da58bee8b8660c78e1e8bc3bf4b81104f60a719567016370d6299")
        d = json.loads(raw)
        self.assertEqual(d["fallback_field_79"], 0)
        self.assertEqual(d["wild_field_79_sentinel"], 1079)
        self.assertEqual(d["prior_case_traces_unchanged"], 6)
        self.assertEqual(len(d["cases"]), 6)
        self.assertEqual(sum(c["success"] for c in d["cases"]), 3)
        for c in d["cases"]:
            self.assertEqual(c["owner"], OWNER if c["success"] else None)
            self.assertEqual(c["rebirth_count"], 0 if c["success"] else None)
        self.assertFalse(d["historical_official_deployment_verified"])
        self.assertFalse(d["reward_or_transfer_verified"])

    def test_actual_capture_settlement_and_filesystem_restore(self):
        profile = load_runtime_bootstrap_file(
            ROOT / ".shared-governance/game/RUNTIME-BOOTSTRAP-RECOVERED25-R1.json")
        stack = _FakeStack(profile)
        with TemporaryDirectory() as tmp:
            store = LocalFilesystemPersistenceStore(Path(tmp))
            coordinator = LocalRuntimeSessionCoordinator(stack=stack, persistence=store)
            session = LocalRuntimeSessionState(profile.contract_id,
                profile.runtime_world_profile, 1, MapPosition(1,0,0),
                _battle_player_state(), frozenset({"capture-route"}))
            group = stack.request_encounter_group(session, group_roll=0)
            context = coordinator.start_group_battle(session, group,
                entry_count_roll=1, selection_rolls=(0,), birth_rolls=(
                    EnemyBirthRolls(level_roll=1, birth_offsets=(0,0,0,0),
                        spawn_allocation_rolls=(0,1,2,3,0,1,2,3,0,1)),))
            enemy = replace(context.battle.enemies[0], hp=10, max_hp=100,
                            quick=20, capturable=True, capture_default=99)
            context = replace(context, battle=replace(context.battle, enemies=(enemy,)))
            enemy_id = enemy.participant_id
            context = coordinator.begin_persistent_group_battle(
                context, slots={"player":0, enemy_id:10})
            birth = context.spawned_enemies[0].birth
            growth = PetGrowthState(birth.pet_rank, birth.alloc_point,
                birth.internal_vital, birth.internal_strength,
                birth.internal_toughness, birth.internal_dexterity)
            originals = []

            def factory(target, slot):
                pet = PetActor(PetSlot(slot), EnemyVariantId(target.source_variant_id),
                    PetTemplateId(target.source_template_id), None,
                    MappingProxyType({"level":target.level,"hp":10,"max_hp":100,
                        "exp":0,"max_exp":500,"mp":17,"max_mp":31,
                        "rename_flag":0,"free_name":"Fixture supplied",
                        "attack":target.attack,"defense":target.defense,
                        "quick":target.quick,"name":target.name}),
                    (), growth)
                originals.append(pet)
                return pet

            wrapped = wrap_ordinary_capture_factory(factory,
                world_profile=session.world_profile, owner=OWNER)
            profiles = {key: BattleCombatProfile(fixed_dex=dex, fixed_luck=luck,
                earth=0,water=0,fire=0,wind=0)
                for key,dex,luck in (("player",100,7),(enemy_id,20,0))}
            def resolve(roll, charm):
                return coordinator.resolve_persistent_capture_round(context,
                    commands={"player":BattleCommand(BATTLE_COM_CAPTURE,command2=10),
                              enemy_id:BattleCommand(BATTLE_COM_WAIT)},
                    initiative_random_subtracts={"player":0,enemy_id:0},
                    profiles=profiles, attack_rolls={},
                    capture_context=OrdinaryCaptureContext(
                        attacker_charm=charm, occupied_pet_slots=()),
                    capture_rolls=OrdinaryCaptureRolls(capture_roll_1_100=roll),
                    captured_pet_factory=wrapped, defense_profile="newpower_70pct")

            # The low-charm, high-roll path must not create a local identity.
            failed_context, failure = resolve(100, 0)
            self.assertEqual(originals, [])
            captured_context, result = resolve(1,100)
            self.assertEqual(result.after.result,"victory")
            self.assertEqual(len(originals),1)
            self.assertNotIn(META, originals[0].state)
            self.assertEqual(session.player_state.pets,{})
            settled = coordinator.settle_persistent_group_battle_without_level_crossing(
                captured_context)
            pet = settled.player_state.pets[PetSlot(0)]
            self.assertEqual(pet.growth,growth)
            self.assertEqual(pet.state[META],{"count":0,"owner_key":"OwnerAccount",
                "owner_name":"OwnerName","owner_index":1})
            self.assertEqual(pet.state["hp"],10)
            coordinator.save_game("capture",settled)
            restored = coordinator.continue_game("capture")
            self.assertEqual(restored.player_state.pets[PetSlot(0)],pet)
            self.assertEqual(restored.world_flags,settled.world_flags)

    def test_refuse_wrong_profile_and_reused_identity(self):
        def unused(*args):
            raise AssertionError("must not call")
        with self.assertRaisesRegex(ValueError,"ordinary capture"):
            wrap_ordinary_capture_factory(unused,world_profile="tw10",owner=OWNER)
        with self.assertRaisesRegex(ValueError,"explicit local capture owner"):
            wrap_ordinary_capture_factory(unused,world_profile="recovered25",owner={})
        target = SimpleNamespace(source_variant_id=1,source_template_id=2)
        existing = PetActor(PetSlot(0),EnemyVariantId(1),PetTemplateId(2),None,
            {META:{"count":1}},(),PetGrowthState(1,1,1,1,1,1))
        f = wrap_ordinary_capture_factory(lambda *_:existing,
            world_profile="recovered25",owner=OWNER)
        with self.assertRaisesRegex(ValueError,"existing rebirth identity"):
            f(target,0)


if __name__ == "__main__":
    unittest.main()
