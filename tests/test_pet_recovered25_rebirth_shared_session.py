"""Run native receipt comparisons through existing r4 and local save stack."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import MappingProxyType
import unittest

from tools.pet_recovered25_rebirth_npc_caller_replay import (
    fixtures, pack, TARGET_COMPONENTS, HELPER_COMPONENTS, ITEM_IDS,
)
from tools.pet_recovered25_rebirth_shared_session import META, EVENT_71, apply_rebirth
from tools.stoneage_local_runtime_core import LocalRuntimeSessionState
from tools.stoneage_local_runtime_save import (
    LocalRuntimeSaveSnapshot, LocalRuntimeOccupancyDelta,
    encode_local_runtime_save, decode_local_runtime_save,
)
from tools.stoneage_local_filesystem_persistence import LocalFilesystemPersistenceStore
from tools.stoneage_runtime_occupancy_registry import LIVE_OCCUPANCY_STATE_PROFILE
from tools.stoneage_singleplayer_domain import (
    PersistentPlayerState, PetSlot, PetActor, PetGrowthState, PetTemplateId,
    EnemyVariantId, PetSkill, InventorySlot, InventoryItem, ItemTemplateId,
    MapPosition, PlayerState,
)

ROOT = Path(__file__).resolve().parents[1]
RECEIPT = ROOT / "evidence/source-screen/recovered25-rebirth-native-chain-replay.json"
OWNER = {"index": 7, "key": "owner-key", "name": "owner-name"}
# Controlled external results; NOT original setter evidence.
PROJECTION = {"max_hp": 321, "attack": 42, "defense": 43, "quick": 44,
              "exp": 0, "max_exp": 100}


def pet(slot, template, level, rank, parts, count, key, name):
    return PetActor(PetSlot(slot), EnemyVariantId(1000+slot), PetTemplateId(template),
                    None, MappingProxyType({"level": level, "hp": 900,
                    "max_hp": 900, "max_skill_slots": 5, "exp": 99, "max_exp": 200,
                    "name": "unchanged", META: {"count": count,
                    "owner_key": key, "owner_name": name}}),
                    (PetSkill(8, MappingProxyType({"name": "fixture-skill"})),),
                    PetGrowthState(rank, pack(parts), 100, 200, 300, 400, 3))


def setup(f):
    pets = {}
    if f["target_present"]:
        pets[PetSlot(0)] = pet(0, 100, 130, 0, TARGET_COMPONENTS, f["prior"],
                              OWNER["key"], OWNER["name"])
    for i,h in f["helpers"].items():
        pets[PetSlot(i)] = pet(i, h["id"], h["level"], 1, HELPER_COMPONENTS, 0,
                              OWNER["key"] if h["key"] else "other-key",
                              OWNER["name"] if h["name"] else "other-name")
    inventory = {InventorySlot(i): InventoryItem(InventorySlot(i), ItemTemplateId(v),
                                                  MappingProxyType({"name": str(v)}))
                 for i,v in enumerate(ITEM_IDS)}
    default = next((k for k in sorted(pets) if k.value != 0), None)
    ps = PersistentPlayerState(character=PlayerState(MappingProxyType({"gold": 42})),
                               pets=pets, inventory=inventory, default_pet_slot=default)
    return LocalRuntimeSessionState("fixture-contract", "recovered25", 1,
                                    MapPosition(1000, 10, 20), ps, frozenset({"prior-flag"}))


def apply(session, f, **overrides):
    args = dict(owner=OWNER, template_pet_id=100 if f["template_present"] else 101,
                initnum=20, projection=PROJECTION, offsets=(-2, 2, -1, 1),
                destinations=(0, 1, 2, 3, 0, 1, 2, 3, 0, 1),
                reject_delete_slot=f["delete_failure"],
                reject_creation_index=f["creation_failure"])
    return apply_rebirth(session, **(args | overrides))


def snapshot(session):
    return LocalRuntimeSaveSnapshot(session, LocalRuntimeOccupancyDelta(
        "fixture-occupancy", LIVE_OCCUPANCY_STATE_PROFILE, (), ()))


class TestSharedRebirthSession(unittest.TestCase):
    def test_native_cases_through_existing_save(self):
        reports = json.loads(RECEIPT.read_text())["reports"]
        cases = fixtures()
        self.assertEqual(len(reports), 15)
        for f, r in zip(cases, reports):
            with self.subTest(fixture=f["name"]), TemporaryDirectory() as tmp:
                self.assertEqual(f["name"], r["fixture"])
                before = setup(f)
                original_payload = encode_local_runtime_save(snapshot(before))
                after, result, trace = apply(before, f)
                self.assertEqual(encode_local_runtime_save(snapshot(before)), original_payload)
                self.assertEqual(result, r["result"])
                self.assertEqual(trace, r["side_effect_calls"])
                self.assertEqual(after.player_position, before.player_position)
                self.assertEqual(after.player_state.character, before.player_state.character)
                self.assertEqual(sorted(k.value for k in after.player_state.pets if k.value),
                                 r["remaining_helper_slots"])
                self.assertEqual([i.template_id.value for _,i in sorted(after.player_state.inventory.items())],
                                 r["remaining_item_ids"])
                expected_flags = before.world_flags | ({EVENT_71} if result else set())
                self.assertEqual(after.world_flags, expected_flags)
                previous = before.player_state.default_pet_slot
                self.assertEqual(after.player_state.default_pet_slot,
                    previous if previous in after.player_state.pets else None)
                if PetSlot(0) in after.player_state.pets:
                    target = after.player_state.pets[PetSlot(0)]
                    old = before.player_state.pets[PetSlot(0)]
                    self.assertEqual(target.template_id, old.template_id)
                    self.assertEqual(target.variant_id, old.variant_id)
                    self.assertEqual(target.skills, old.skills)
                    self.assertEqual(target.state[META]["count"], r["prior_count_after"])
                    if result:
                        w = r["target_field_writes"]
                        g = target.growth
                        self.assertEqual((g.pet_rank, g.alloc_point, g.internal_vital,
                            g.internal_strength, g.internal_toughness, g.internal_dexterity),
                            tuple(w[str(k)] for k in (65, 61, 13, 14, 15, 16)))
                        self.assertEqual(target.state["level"], w["8"])
                        self.assertEqual(target.state["hp"], w["10"])
                        self.assertEqual(target.state["max_skill_slots"], w["23"])
                        self.assertEqual(target.state[META]["field_54"], w["54"])
                        self.assertEqual(target.state[META]["field_90"], w["90"])
                        self.assertEqual(target.state[META]["owner_key"], OWNER["key"])
                        self.assertEqual(target.state[META]["owner_name"], OWNER["name"])
                        self.assertEqual(target.state[META]["owner_index"], OWNER["index"])
                    else:
                        self.assertEqual(target, old)
                # Existing filesystem store and current full save schema,
                # not a new standalone serialization implementation.
                encoded = encode_local_runtime_save(snapshot(after))
                LocalFilesystemPersistenceStore(Path(tmp)).save("fixture", encoded)
                loaded = LocalFilesystemPersistenceStore(Path(tmp)).load("fixture")
                restored = decode_local_runtime_save(loaded,
                    expected_contract_id="fixture-contract", expected_world_profile="recovered25")
                self.assertEqual(encode_local_runtime_save(restored), encoded)

    def test_source113_rank5_native_cases_through_save(self):
        from dataclasses import replace
        from hashlib import sha256
        path = ROOT / "evidence/source-screen/recovered25-source113-rebirth.json"
        raw = path.read_bytes()
        receipt = json.loads(path.with_name("recovered25-source113-rebirth-receipt.json").read_bytes())
        self.assertEqual(sha256(raw).hexdigest(),receipt["raw_sha256"])
        d = json.loads(raw)
        self.assertEqual((d["target_template"],d["source_birth_rank"],
            d["source_birth_allocpoint"],d["source_initnum"]),(113,5,202641947,15))
        self.assertEqual(len(d["native"]["reports"]),15)
        self.assertEqual(sum(r["result"] for r in d["native"]["reports"]),5)
        for f,r in zip(fixtures(),d["native"]["reports"]):
            with self.subTest(case=f["name"]), TemporaryDirectory() as tmp:
                before = setup(f)
                slot = PetSlot(0)
                if slot in before.player_state.pets:
                    p = before.player_state.pets[slot]
                    before.player_state.pets[slot] = replace(p,
                        template_id=PetTemplateId(113),variant_id=EnemyVariantId(119),
                        growth=replace(p.growth,pet_rank=5,alloc_point=202641947,variable_ai=-3500))
                original = encode_local_runtime_save(snapshot(before))
                after,result,trace = apply(before,f,template_pet_id=113 if f["template_present"] else 114,
                    initnum=15)
                self.assertEqual(encode_local_runtime_save(snapshot(before)),original)
                self.assertEqual(result,r["result"])
                self.assertEqual(trace,r["side_effect_calls"])
                self.assertEqual(sorted(k.value for k in after.player_state.pets if k.value),
                    r["remaining_helper_slots"])
                self.assertEqual([i.template_id.value for _,i in sorted(after.player_state.inventory.items())],
                    r["remaining_item_ids"])
                self.assertEqual(after.world_flags,before.world_flags | ({EVENT_71} if result else set()))
                if slot in after.player_state.pets:
                    old = before.player_state.pets[slot]
                    target = after.player_state.pets[slot]
                    if result:
                        w = r["target_field_writes"]
                        self.assertEqual((target.template_id,target.variant_id,target.skills),
                            (old.template_id,old.variant_id,old.skills))
                        g=target.growth
                        self.assertEqual((g.pet_rank,g.alloc_point,g.internal_vital,g.internal_strength,
                            g.internal_toughness,g.internal_dexterity),
                            tuple(w[str(k)] for k in (65,61,13,14,15,16)))
                        self.assertEqual(g.variable_ai,-3500)
                        self.assertEqual(target.state["level"],1)
                        self.assertEqual(target.state["hp"],w["10"])
                        self.assertEqual(target.state[META]["count"],w["79"])
                    else:
                        self.assertEqual(target,old)
                encoded=encode_local_runtime_save(snapshot(after))
                store=LocalFilesystemPersistenceStore(Path(tmp))
                store.save("rank5",encoded)
                restored=decode_local_runtime_save(store.load("rank5"),
                    expected_contract_id="fixture-contract",expected_world_profile="recovered25")
                self.assertEqual(encode_local_runtime_save(restored),encoded)

    def test_common_rank_parameter_guards(self):
        from dataclasses import replace
        f=fixtures()[0]
        before=setup(f)
        slot=PetSlot(0)
        target=before.player_state.pets[slot]
        # Shared domain rejects out-of-range rank before the adapter.
        with self.assertRaisesRegex(ValueError,"pet_rank must be in 0..5"):
            replace(target.growth,pet_rank=6)
        # Reject rank/packed mismatches, not untested template names.
        for rank,packed in ((5,pack((25,25,25,25))),(1,202641947)):
            before.player_state.pets[slot]=replace(target,template_id=PetTemplateId(114),
                growth=replace(target.growth,pet_rank=rank,alloc_point=packed))
            with self.assertRaisesRegex(ValueError,"fixture domain|allocation/rank mismatch"):
                apply(before,f,template_pet_id=114,initnum=16)
        before.player_state.pets[slot]=replace(target,template_id=PetTemplateId(114),
            growth=replace(target.growth,pet_rank=5,alloc_point=202641948))
        after,result,_=apply(before,f,template_pet_id=114,initnum=16)
        self.assertEqual(result,1)
        self.assertEqual(after.player_state.pets[slot].template_id.value,114)
        helper=before.player_state.pets[PetSlot(1)]
        before.player_state.pets[PetSlot(1)]=replace(helper,growth=replace(helper.growth,alloc_point=0))
        with self.assertRaisesRegex(ValueError,"empty helper growth allocation"):
            apply(before,f,template_pet_id=114,initnum=16)

    def test_legacy_and_other_profile_refuse(self):
        from dataclasses import replace
        f = fixtures()[0]
        s = setup(f)
        with self.assertRaisesRegex(ValueError, "recovered25 session"):
            apply(replace(s, world_profile="tw10"), f)
        target = s.player_state.pets[PetSlot(0)]
        s.player_state.pets[PetSlot(0)] = replace(target, state={"level": 130})
        with self.assertRaisesRegex(ValueError, "persisted rebirth identity"):
            apply(s, f)

    def test_missing_external_projection_refuses(self):
        f = fixtures()[0]
        with self.assertRaisesRegex(ValueError, "external combat/EXP"):
            apply(setup(f), f, projection={"max_hp": 321})


if __name__ == "__main__":
    unittest.main()
