"""Actual shared coordinator, registry, movement collision and filesystem replay.

Topology and collision router are controlled fixtures, not original maps.
"""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from test_pet_recovered25_follow_session import setup, OWNER, POS, OTHER_POS, ITEM_SLOT
from tools.pet_recovered25_follow_session import Placement
from tools.pet_recovered25_follow_coordinator import FollowCoordinator, PREFIX
from tools.stoneage_singleplayer_domain import MapPosition, PetSlot, RuntimeObjectId
from tools.stoneage_singleplayer_world import HistoricalMapDefinition, HistoricalWorldTopology
from tools.stoneage_local_runtime_session_coordinator import LocalRuntimeSessionCoordinator
from tools.stoneage_local_filesystem_persistence import LocalFilesystemPersistenceStore
from tools.stoneage_map_collision_model import CollisionDecision
from tools.stoneage_local_runtime_core import encode_local_runtime_session


def coordinator(root):
    topology = HistoricalWorldTopology(maps={20:HistoricalMapDefinition(20,130,130)})
    profile = SimpleNamespace(contract_id="fixture-contract",runtime_world_profile="recovered25")
    router = SimpleNamespace(routed_step_verdict=lambda **kw:SimpleNamespace(
        decision=CollisionDecision(True,"static_allowed"),
        route=SimpleNamespace(provider_kind="CONTROLLED_FIXTURE",evidence_class="CONTROLLED_FIXTURE",
            semantic_profile="CONTROLLED_FIXTURE",exact_recovered25_binary_proof=None)))
    stack = SimpleNamespace(profile=profile,world_adapter=SimpleNamespace(topology=topology),
                            collision_router=router)
    c=LocalRuntimeSessionCoordinator(stack=stack,persistence=LocalFilesystemPersistenceStore(Path(root)))
    c.occupancy_registry.register_character(object_id="fixture:other",position=POS,
                                            overable=True,provenance="controlled-test")
    return c


def use(adapter, oid=2, pos=POS, overable=False, slot=4):
    return adapter.use_item(item_slot=ITEM_SLOT,target_slot=PetSlot(slot),battle=False,
        loyalty=0,placement=None if oid is None else Placement(RuntimeObjectId(oid),pos),
        overable=overable)


class FollowCoordinatorTest(unittest.TestCase):
    def test_actual_registry_collision_and_save_after_pickup(self):
        with TemporaryDirectory() as tmp:
            c=coordinator(tmp)
            initial=setup().session
            a=FollowCoordinator(c,initial,OWNER)
            original=initial.player_state.pets[PetSlot(4)]
            unrelated=c.occupancy_registry.objects["fixture:other"]
            a.save("slot")
            old=c.persistence.load("slot")
            self.assertEqual(use(a)["reason"],"drop_request_succeeded")
            self.assertEqual(set(c.occupancy_registry.query(POS).object_ids),{"fixture:other",PREFIX+"2"})
            self.assertEqual(len(a.state.session.player_state.pets),0)
            self.assertEqual(a.state.follower.actor,original)
            blocked=a.walk(destination=POS)
            self.assertFalse(blocked.resolution.moved)
            self.assertEqual(blocked.collision.reason,"non_overable_character")
            self.assertIn(PREFIX+"2",blocked.live_occupancy_object_ids)
            with self.assertRaisesRegex(ValueError,"movement not source-qualified"):
                a.walk(destination=OTHER_POS)
            with self.assertRaisesRegex(ValueError,"persistence"):
                a.save("slot")
            self.assertEqual(c.persistence.load("slot"),old)
            self.assertTrue(a.pickup())
            self.assertEqual(c.occupancy_registry.query(POS).object_ids,("fixture:other",))
            self.assertEqual(c.occupancy_registry.objects["fixture:other"],unrelated)
            self.assertTrue(a.walk(destination=POS).resolution.moved)
            self.assertEqual(a.state.session.player_position,POS)
            a.save("slot")
            c2=coordinator(tmp)
            b=FollowCoordinator.continue_game(c2,"slot",OWNER)
            self.assertEqual(encode_local_runtime_session(b.state.session),
                             encode_local_runtime_session(a.state.session))
            self.assertEqual(b.state.session.player_state.pets[PetSlot(0)].growth,original.growth)
            self.assertEqual(b.state.session.player_state.pets[PetSlot(0)].skills,original.skills)
            self.assertEqual(c2.occupancy_registry.objects,c.occupancy_registry.objects)
            self.assertIsNone(b.state.follower)

    def test_refusal_and_registry_drift_are_nonmutating(self):
        with TemporaryDirectory() as tmp:
            c=coordinator(tmp);a=FollowCoordinator(c,setup().session,OWNER)
            prior=a.state;objects=dict(c.occupancy_registry.objects)
            self.assertEqual(use(a,oid=None)["reason"],"drop_request_failed")
            self.assertIs(a.state,prior)
            self.assertEqual(dict(c.occupancy_registry.objects),objects)
            with self.assertRaisesRegex(ValueError,"outside topology"):
                use(a,pos=MapPosition(20,200,200))
            self.assertIs(a.state,prior)
            self.assertEqual(dict(c.occupancy_registry.objects),objects)
            self.assertEqual(use(a)["reason"],"drop_request_succeeded")
            placed=a.state
            c.occupancy_registry.remove(PREFIX+"2")
            with self.assertRaisesRegex(ValueError,"occupancy mismatch"):
                a.pickup()
            self.assertIs(a.state,placed)
            self.assertIsNotNone(a.state.follower)
            self.assertEqual(len(a.state.session.player_state.pets),0)

    def test_orphan_registry_rejected_and_overability_explicit(self):
        with TemporaryDirectory() as tmp:
            c=coordinator(tmp)
            c.occupancy_registry.register_character(object_id=PREFIX+"9",position=POS,
                overable=True,provenance="orphan-test")
            with self.assertRaisesRegex(ValueError,"occupancy mismatch"):
                FollowCoordinator(c,setup().session,OWNER)
            c.occupancy_registry.remove(PREFIX+"9")
            a=FollowCoordinator(c,setup().session,OWNER)
            with self.assertRaisesRegex(TypeError,"boolean"):
                use(a,overable=1)
            self.assertEqual(use(a,overable=True)["reason"],"drop_request_succeeded")
            self.assertTrue(c.occupancy_registry.objects[PREFIX+"2"].overable)
            with self.assertRaisesRegex(ValueError,"movement not source-qualified"):
                a.walk(destination=POS)
            self.assertTrue(a.pickup())
            self.assertTrue(a.walk(destination=POS).resolution.moved)


class NativeField23ArchiveTest(unittest.TestCase):
    def test_exact_archive_and_all_sixty_numeric_transitions(self):
        import hashlib
        import json
        from itertools import product
        from collections import Counter
        raw = (Path(__file__).resolve().parents[1] /
               "evidence/source-screen/recovered25-native-follow-field23-matrix.json").read_bytes()
        self.assertEqual(len(raw), 129616)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "2edc08b8527818d27c6e6c00f8cb6b235a06327df5a78da693bfbae496ce8f1a")
        report = json.loads(raw)
        self.assertEqual(report["source_integer_index"], 23)
        self.assertEqual(report["source_byte_offset"], 96)
        self.assertIs(report["source_field_name_verified"], False)
        self.assertEqual(report["official_closures"], 0)
        cases = list(report["cases"].values())
        self.assertEqual(len(cases), 60)
        self.assertEqual({(c["mode"], c["slot"], c["seed"]) for c in cases},
                         set(product(("empty", "empty_failure"), range(5), range(-1, 5))))
        counts = Counter()
        for c in cases:
            with self.subTest(mode=c["mode"], slot=c["slot"], seed=c["seed"]):
                slot, seed = c["slot"], c["seed"]
                ok = c["mode"] == "empty"
                hit = ok and slot == seed
                self.assertEqual(c["native_return"], int(ok))
                self.assertEqual(c["active_roster_slot"], slot)
                self.assertEqual(c["owner_field23_after"], -1 if hit else seed)
                self.assertEqual([w for w in c["writes"] if w[:2] == [1, 96]],
                                 [[1, 96, seed, -1]] if hit else [])
                self.assertEqual(len(c["controlled_tail_fd_calls"]), int(hit))
                self.assertEqual(len(c["controlled_tail_ks_calls"]), int(hit))
                self.assertEqual(c["owner_roster"],
                                 [-1] * 5 if ok else [2 if i == slot else -1 for i in range(5)])
                self.assertEqual(c["owner_follow_work"], 2 if ok else -1)
                self.assertEqual(c["pet_object_work"], 2 if ok else -1)
                self.assertEqual(c["tile_object_ids"], [2] if ok else [])
                if not ok:
                    self.assertFalse(c["character_pool_changed"])
                counts["hit" if hit else "other" if ok else "failure"] += 1
        self.assertEqual(counts, {"hit": 5, "other": 25, "failure": 30})
