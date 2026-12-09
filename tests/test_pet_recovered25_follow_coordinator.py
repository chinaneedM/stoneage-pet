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
            stepped=a.walk(destination=OTHER_POS)
            self.assertTrue(stepped.resolution.moved)
            self.assertEqual(stepped.session,a.state.session)
            self.assertEqual(a.state.follower.placement.position,POS)
            self.assertEqual(a.state.follower.walk_count,0)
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
            stepped=a.walk(destination=POS)
            self.assertTrue(stepped.resolution.moved)
            self.assertEqual(stepped.session,a.state.session)
            self.assertEqual(a.state.follower.walk_count,0)
            self.assertTrue(a.pickup())
            self.assertTrue(a.walk(destination=OTHER_POS).resolution.moved)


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


class AllSlotFollowRuntimeTest(unittest.TestCase):
    """Cross-check local coordinator with exact native selection semantics.

    Field23 functional meaning is established by native selector R2; original
    constant spelling and live protocol delivery remain unqualified.
    """
    def test_all_five_slots_against_native_placement_and_retry(self):
        import hashlib
        import json
        from dataclasses import replace
        raw = (Path(__file__).resolve().parents[1] /
               "evidence/source-screen/recovered25-native-follow-field23-matrix.json").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "2edc08b8527818d27c6e6c00f8cb6b235a06327df5a78da693bfbae496ce8f1a")
        cases = json.loads(raw)["cases"]
        for slot in range(5):
            with self.subTest(slot=slot), TemporaryDirectory() as tmp:
                original = setup().session
                p = original.player_state
                actor = replace(p.pets[PetSlot(4)], slot=PetSlot(slot))
                session = replace(original, player_state=replace(p, pets={actor.slot: actor}))
                c = coordinator(tmp)
                a = FollowCoordinator(c, session, OWNER)
                before = a.state
                objects = dict(c.occupancy_registry.objects)
                fail = cases[f"empty_failure:slot{slot}:field-1"]
                result = use(a, oid=None, slot=slot)
                self.assertEqual(result["reason"], "drop_request_failed")
                self.assertEqual(fail["native_return"], 0)
                self.assertEqual(fail["owner_roster"], [2 if i==slot else -1 for i in range(5)])
                self.assertIs(a.state, before)
                self.assertEqual(dict(c.occupancy_registry.objects), objects)
                ok = cases[f"empty:slot{slot}:field-1"]
                result = use(a, slot=slot)
                self.assertEqual(result["reason"], "drop_request_succeeded")
                self.assertEqual(ok["native_return"], 1)
                self.assertEqual(ok["owner_roster"], [-1]*5)
                self.assertFalse(a.state.session.player_state.pets)
                self.assertEqual(a.state.follower.actor, actor)
                self.assertIn(PREFIX+"2", c.occupancy_registry.query(POS).object_ids)
                self.assertEqual(ok["tile_object_ids"], [2])
                self.assertTrue(a.pickup())
                self.assertEqual(dict(c.occupancy_registry.objects), objects)
                self.assertEqual(a.state.session.player_state.pets[PetSlot(0)],
                                 replace(actor, slot=PetSlot(0)))
                self.assertTrue(a.walk(destination=POS).resolution.moved)
                a.save("slot")
                b = FollowCoordinator.continue_game(coordinator(tmp), "slot", OWNER)
                self.assertEqual(encode_local_runtime_session(a.state.session),
                                 encode_local_runtime_session(b.state.session))

    def test_local_selection_clear_or_preserve_on_all_slot_pairs(self):
        from dataclasses import replace
        from test_pet_recovered25_follow_session import actor as make_actor
        for target in range(5):
            for default in range(5):
                with self.subTest(target=target, default=default), TemporaryDirectory() as tmp:
                    original = setup().session
                    p = original.player_state
                    follower = replace(p.pets[PetSlot(4)], slot=PetSlot(target))
                    pets = {follower.slot: follower}
                    if default != target:
                        pets[PetSlot(default)] = make_actor(default, index=10+default)
                    session = replace(original, player_state=replace(p, pets=pets,
                                      default_pet_slot=PetSlot(default)))
                    c = coordinator(tmp)
                    a = FollowCoordinator(c, session, OWNER)
                    before = a.state
                    objects = dict(c.occupancy_registry.objects)
                    self.assertEqual(use(a, oid=None, slot=target)["reason"],
                                     "drop_request_failed")
                    self.assertIs(a.state, before)
                    self.assertEqual(dict(c.occupancy_registry.objects), objects)
                    if default == target:
                        with self.assertRaisesRegex(ValueError, "outside topology"):
                            use(a, slot=target, pos=MapPosition(20,200,200))
                        self.assertIs(a.state, before)
                        self.assertEqual(dict(c.occupancy_registry.objects), objects)
                        self.assertEqual(use(a, slot=target)["reason"], "drop_request_succeeded")
                        self.assertIsNone(a.state.session.player_state.default_pet_slot)
                        self.assertFalse(a.state.session.player_state.pets)
                        self.assertTrue(a.pickup())
                        self.assertIsNone(a.state.session.player_state.default_pet_slot)
                        self.assertEqual(a.state.session.player_state.pets[PetSlot(0)], replace(follower, slot=PetSlot(0)))
                        self.assertEqual(dict(c.occupancy_registry.objects), objects)
                        a.save("selected")
                        b=FollowCoordinator.continue_game(coordinator(tmp),"selected",OWNER)
                        self.assertIsNone(b.state.session.player_state.default_pet_slot)
                        self.assertEqual(encode_local_runtime_session(a.state.session),encode_local_runtime_session(b.state.session))
                        continue
                    self.assertEqual(use(a, slot=target)["reason"], "drop_request_succeeded")
                    self.assertEqual(a.state.session.player_state.default_pet_slot,
                                     PetSlot(default))
                    self.assertEqual(a.state.session.player_state.pets,
                                     {PetSlot(default): pets[PetSlot(default)]})
                    self.assertTrue(a.pickup())
                    free = next(PetSlot(i) for i in range(5) if i != default)
                    self.assertEqual(a.state.session.player_state.pets[free],
                                     replace(follower, slot=free))
                    self.assertEqual(a.state.session.player_state.pets[PetSlot(default)],
                                     pets[PetSlot(default)])
                    self.assertEqual(a.state.session.player_state.default_pet_slot,
                                     PetSlot(default))
                    self.assertEqual(dict(c.occupancy_registry.objects), objects)


class NativeSelectorArchiveTest(unittest.TestCase):
    def test_functional_field23_mapping(self):
        import hashlib
        import json
        from collections import Counter
        base=Path(__file__).resolve().parents[1]/"evidence/source-screen"
        r1=(base/"recovered25-native-battle-pet-selector-r1.json").read_bytes()
        r2=(base/"recovered25-native-battle-pet-selector-r2.json").read_bytes()
        self.assertEqual(hashlib.sha256(r1).hexdigest(),"4da41e0d45089f6ba614bb772e3816f51ec4100a052ad32fd5889b96f71db67f")
        self.assertEqual(hashlib.sha256(r2).hexdigest(),"346facc18662f5b616873cbccd9b711e589ac51730716f08e0bc81d825ab3a58")
        old,j=json.loads(r1),json.loads(r2)
        self.assertEqual(old["case_counts"],{"total":26,"returned":2,"field23_accessor":2})
        self.assertEqual(j["case_counts"],{"total":32,"returned":29,"field23_accessor":18})
        self.assertIs(j["source_field_name_verified"],False)
        self.assertIs(j["live_protocol_delivery"],False)
        self.assertEqual(j["selector"]["positive_ebp_refs"],[8,12])
        self.assertTrue(any(c["site"]==4281250 and c["target"]==4625408
                            for c in j["receiver"]["calls"]))
        counts=Counter()
        for key,c in j["cases"].items():
            with self.subTest(case=key):
                group=key.split(":")[0]
                counts[group]+=1
                slot,seed=c["slot"],c["seed"]
                if group in ("owned","clear"):
                    want=slot if group=="owned" else -1
                    self.assertTrue(c["returned"])
                    self.assertEqual(c["owner_field23_after"],want)
                    self.assertEqual(c["writes"],[[1,96,seed,want]])
                    self.assertEqual(len(c["field23_accessor_calls"]),1)
                    self.assertEqual(c["field23_accessor_calls"][0]["stack_args"][2:],[1,23,want])
                else:
                    self.assertEqual(c["owner_field23_after"],seed)
                    self.assertFalse(c["writes"])
                    self.assertFalse(c["field23_accessor_calls"])
                    self.assertEqual(c["returned"],group!="invalid")
                    if group=="invalid":
                        self.assertEqual(c["boundary"][0]["names"],["getreent"])
        self.assertEqual(counts,{"owned":15,"clear":3,"missing":5,"battle":6,"invalid":3})

    def test_matching_selected_follow_success_and_failure_against_exact_matrix(self):
        import json
        from dataclasses import replace
        base=Path(__file__).resolve().parents[1]/"evidence/source-screen"
        matrix=json.loads((base/"recovered25-native-follow-field23-matrix.json").read_bytes())["cases"]
        for slot in range(5):
            with self.subTest(slot=slot), TemporaryDirectory() as tmp:
                initial=setup().session
                p=initial.player_state
                actor=replace(p.pets[PetSlot(4)],slot=PetSlot(slot))
                p=replace(p,pets={actor.slot:actor},default_pet_slot=actor.slot)
                a=FollowCoordinator(coordinator(tmp),replace(initial,player_state=p),OWNER)
                before=a.state
                self.assertEqual(use(a,oid=None,slot=slot)["reason"],"drop_request_failed")
                self.assertIs(a.state,before)
                self.assertEqual(a.state.session.player_state.default_pet_slot.value,
                                 matrix[f"empty_failure:slot{slot}:field{slot}"]["owner_field23_after"])
                self.assertEqual(use(a,slot=slot)["reason"],"drop_request_succeeded")
                self.assertEqual(matrix[f"empty:slot{slot}:field{slot}"]["owner_field23_after"],-1)
                self.assertIsNone(a.state.session.player_state.default_pet_slot)
                self.assertTrue(a.pickup())
                self.assertIsNone(a.state.session.player_state.default_pet_slot)


class LocalLogoutPreparationTest(unittest.TestCase):
    """Local composition, not original server execution."""
    def test_normal_logout_matches_native_pickup_and_reloads(self):
        import hashlib
        import json
        from dataclasses import replace
        raw=(Path(__file__).resolve().parents[1] /
             "evidence/source-screen/recovered25-native-logout-pickup-r1.json").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "08b71fbcb15849207d371b6d1c1d3bfd835be1abadf34a92c50a6a67c33820f8")
        report=json.loads(raw)
        for case in report["cases"]:
            if case["identity_mismatch"]:
                continue
            with self.subTest(map_mode=case["map_mode"]), TemporaryDirectory() as tmp:
                c=coordinator(tmp)
                occupied=case["map_mode"]=="occupied"
                if not occupied:
                    c.occupancy_registry.remove("fixture:other")
                initial=setup().session
                original=initial.player_state.pets[PetSlot(4)]
                a=FollowCoordinator(c,initial,OWNER)
                a.save("slot")
                self.assertEqual(use(a)["reason"],"drop_request_succeeded")
                self.assertEqual(a.prepare_logout("slot",save=True),{"collected":True,"saved":True})
                self.assertEqual([2 if PetSlot(i) in a.state.session.player_state.pets else -1
                                  for i in range(5)],case["after"]["roster"])
                self.assertIsNone(a.state.follower)
                self.assertEqual(a.state.session.player_state.pets[PetSlot(0)],replace(original,slot=PetSlot(0)))
                self.assertEqual(set(c.occupancy_registry.objects),{"fixture:other"} if occupied else set())
                fresh=coordinator(tmp)
                b=FollowCoordinator.continue_game(fresh,"slot",OWNER)
                self.assertEqual(encode_local_runtime_session(b.state.session),
                                 encode_local_runtime_session(a.state.session))
                self.assertEqual(fresh.occupancy_registry.objects,c.occupancy_registry.objects)

    def test_no_save_collects_without_touching_existing_file(self):
        with TemporaryDirectory() as tmp:
            c=coordinator(tmp);a=FollowCoordinator(c,setup().session,OWNER)
            a.save("slot");old=c.persistence.load("slot")
            self.assertEqual(use(a)["reason"],"drop_request_succeeded")
            self.assertEqual(a.prepare_logout("slot",save=False),{"collected":True,"saved":False})
            self.assertIsNone(a.state.follower)
            self.assertEqual(c.persistence.load("slot"),old)
            self.assertEqual(a.prepare_logout("slot",save=True),{"collected":False,"saved":True})
            self.assertNotEqual(c.persistence.load("slot"),old)

    def test_full_roster_and_invalid_request_preserve_state_and_file(self):
        from dataclasses import replace
        from test_pet_recovered25_follow_session import actor
        with TemporaryDirectory() as tmp:
            c=coordinator(tmp);a=FollowCoordinator(c,setup().session,OWNER)
            a.save("slot");old=c.persistence.load("slot")
            self.assertEqual(use(a)["reason"],"drop_request_succeeded")
            # Controlled exception fixture: five other owned pets while a follower exists.
            ps=replace(a.state.session.player_state,pets={PetSlot(i):actor(i,index=10+i) for i in range(5)})
            a._state=replace(a.state,session=replace(a.state.session,player_state=ps))
            prior=a.state;objects=dict(c.occupancy_registry.objects)
            for flag in (False,True):
                with self.assertRaisesRegex(ValueError,"pickup failed"):
                    a.prepare_logout("slot",save=flag)
            with self.assertRaises(TypeError):
                a.prepare_logout("slot",save=1)
            with self.assertRaises(ValueError):
                a.prepare_logout("",save=True)
            self.assertIs(a.state,prior)
            self.assertEqual(dict(c.occupancy_registry.objects),objects)
            self.assertEqual(c.persistence.load("slot"),old)

    def test_atomic_write_failure_keeps_old_file_and_collected_pet_for_retry(self):
        from unittest.mock import patch
        with TemporaryDirectory() as tmp:
            c=coordinator(tmp);a=FollowCoordinator(c,setup().session,OWNER)
            a.save("slot");old=c.persistence.load("slot")
            self.assertEqual(use(a)["reason"],"drop_request_succeeded")
            with patch("tools.stoneage_local_filesystem_persistence.os.replace",
                       side_effect=OSError("controlled atomic replace failure")):
                with self.assertRaisesRegex(OSError,"controlled"):
                    a.prepare_logout("slot",save=True)
            self.assertEqual(c.persistence.load("slot"),old)
            self.assertEqual(len(list(Path(tmp).glob("*.tmp"))),0)
            self.assertIsNone(a.state.follower)
            self.assertIn(PetSlot(0),a.state.session.player_state.pets)
            self.assertEqual(a.prepare_logout("slot",save=True),{"collected":False,"saved":True})
            b=FollowCoordinator.continue_game(coordinator(tmp),"slot",OWNER)
            self.assertEqual(encode_local_runtime_session(b.state.session),
                             encode_local_runtime_session(a.state.session))


class NativeDispatcherPlacementDifferentialTest(unittest.TestCase):
    """Joined original item evidence versus actual local coordinator outcomes."""

    @classmethod
    def setUpClass(cls):
        import hashlib
        import json
        raw=(Path(__file__).resolve().parents[1] /
             "evidence/source-screen/recovered25-native-follow-dispatch-placement-r1.json").read_bytes()
        if hashlib.sha256(raw).hexdigest()!="d3379121ad5c399a13bffc006210d4617bce2ac4afdb53dcae788ce4e68d7488":
            raise AssertionError("immutable joined original evidence mismatch")
        cls.native=json.loads(raw)
        if set(cls.native["cases"])!={"battle","empty","empty_slot","not_owned","object_full","occupied","over_level"}:
            raise AssertionError("joined original case coverage changed")

    def test_seven_joined_cases_against_actual_local_registry_and_inventory(self):
        from dataclasses import replace
        reasons={"battle":"drop_request_failed","empty":"drop_request_succeeded",
                 "occupied":"drop_request_succeeded","object_full":"drop_request_failed",
                 "not_owned":"invalid_target","over_level":"level_too_high","empty_slot":"invalid_item"}
        for name,c in self.native["cases"].items():
            with self.subTest(name=name), TemporaryDirectory() as tmp:
                fixture=c["fixture"]
                self.assertTrue(c["returned"])
                self.assertEqual(c["inventory_slot_before"],c["inventory_slot_after"])
                self.assertEqual(c["item_pool_count_before"],c["item_pool_count_after"])
                self.assertFalse(c["item_pool_changed"])
                self.assertFalse(c["delete_requests"])
                local=coordinator(tmp)
                if name!="occupied":
                    local.occupancy_registry.remove("fixture:other")
                initial=setup(level=fixture["level"]).session
                ps=initial.player_state
                if not fixture["owned"]:
                    ps=replace(ps,pets={})
                if not fixture["has_item"]:
                    ps=replace(ps,inventory={})
                a=FollowCoordinator(local,replace(initial,player_state=ps),OWNER)
                prior=a.state
                objects=dict(local.occupancy_registry.objects)
                a.save("slot")
                old=local.persistence.load("slot")
                decision=a.use_item(item_slot=ITEM_SLOT,target_slot=PetSlot(4),
                    battle=False,battle_work0=fixture["battle_work0"],loyalty=0,
                    placement=None if name=="object_full" else Placement(RuntimeObjectId(2),POS),
                    overable=False)
                self.assertEqual(decision["reason"],reasons[name])
                self.assertEqual(bool(decision["follow_requested_at_slots"]),bool(c["native_placement_requests"]))
                self.assertEqual(decision["placement_blocked_by_battle_work"],name=="battle")
                self.assertEqual([2 if PetSlot(i) in a.state.session.player_state.pets else -1
                                  for i in range(5)],c["owner_roster"])
                self.assertEqual(a.state.follower is not None,c["owner_follow"]==2)
                ids=local.occupancy_registry.query(POS).object_ids
                self.assertEqual(set(ids),{PREFIX+"2" if i==2 else "fixture:other" for i in c["tile_chain"]})
                self.assertEqual(a.state.session.player_state.inventory,ps.inventory)
                self.assertEqual(local.persistence.load("slot"),old)
                if c["owner_follow"]!=2:
                    self.assertIs(a.state,prior)
                    self.assertEqual(dict(local.occupancy_registry.objects),objects)
                    continue
                original=ps.pets[PetSlot(4)]
                self.assertEqual(a.state.follower.actor,original)
                self.assertEqual(a.prepare_logout("slot",save=True),{"collected":True,"saved":True})
                fresh=coordinator(tmp)
                b=FollowCoordinator.continue_game(fresh,"slot",OWNER)
                self.assertEqual(b.state.session.player_state.pets[PetSlot(0)],replace(original,slot=PetSlot(0)))
                self.assertEqual(b.state.session.player_state.inventory,ps.inventory)
                self.assertEqual(fresh.occupancy_registry.objects,objects)
                self.assertEqual(encode_local_runtime_session(b.state.session),
                                 encode_local_runtime_session(a.state.session))

    def test_repeated_item_use_pickup_and_save_preserves_item_and_pet(self):
        from dataclasses import replace
        with TemporaryDirectory() as tmp:
            local=coordinator(tmp);initial=setup().session
            a=FollowCoordinator(local,initial,OWNER)
            item=initial.player_state.inventory[ITEM_SLOT]
            pet=initial.player_state.pets[PetSlot(4)]
            for i in range(3):
                slot=4 if i==0 else 0
                self.assertEqual(use(a,slot=slot)["reason"],"drop_request_succeeded")
                self.assertEqual(a.state.session.player_state.inventory[ITEM_SLOT],item)
                active=a.state
                self.assertEqual(use(a,slot=slot)["reason"],"existing_follow")
                self.assertIs(a.state,active)
                self.assertTrue(a.pickup())
                self.assertEqual(a.state.session.player_state.pets[PetSlot(0)],replace(pet,slot=PetSlot(0)))
                a.save("slot")
                a=FollowCoordinator.continue_game(coordinator(tmp),"slot",OWNER)
                self.assertEqual(a.state.session.player_state.inventory[ITEM_SLOT],item)
            self.assertEqual(len(list(Path(tmp).glob("*.save.json"))),1)

    def test_outer_battle_check_and_placement_gate_are_independent(self):
        with TemporaryDirectory() as tmp:
            a=FollowCoordinator(coordinator(tmp),setup().session,OWNER)
            prior=a.state
            for outer,work,reason,request in (
                    (True,0,"battle",False),(True,1,"battle",False),
                    (False,1,"drop_request_failed",True)):
                d=a.use_item(item_slot=ITEM_SLOT,target_slot=PetSlot(4),
                             battle=outer,battle_work0=work,loyalty=0,
                             placement=Placement(RuntimeObjectId(2),POS),overable=False)
                self.assertEqual(d["reason"],reason)
                self.assertEqual(bool(d["follow_requested_at_slots"]),request)
                self.assertEqual(d["placement_blocked_by_battle_work"],request and work!=0)
                self.assertIs(a.state,prior)
            for invalid in (True,1.0,1<<31,-(1<<31)-1):
                with self.assertRaises(ValueError):
                    a.use_item(item_slot=ITEM_SLOT,target_slot=PetSlot(4),
                               battle=False,battle_work0=invalid,loyalty=0,
                               placement=Placement(RuntimeObjectId(2),POS),overable=False)
                self.assertIs(a.state,prior)
            self.assertEqual(use(a)["reason"],"drop_request_succeeded")

    
class FollowMovementCandidateTest(unittest.TestCase):
    def test_native_target_matrix_and_count_boundary(self):
        import json,hashlib
        from dataclasses import replace
        from tools.pet_recovered25_follow_session import follow_step_target
        root=Path(__file__).resolve().parents[1]/"evidence/source-screen"
        raw=(root/"recovered25-native-follow-caller-target-r1.json").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),"9997bf9641f6f5fd4f7d7f391a58d4c70e68494dcb9216912a7370dcc4f90bea")
        rows=json.loads(raw)["cases"]; self.assertEqual(len(rows),98)
        dirs=((0,-1),(1,-1),(1,0),(1,1),(0,1),(-1,1),(-1,0),(-1,-1))
        for row in rows:
            start=MapPosition(20,*row["start"])
            target=follow_step_target(start,MapPosition(20,*row["initial_target"]))
            if row["return"]==-1:self.assertIsNone(target)
            else:
                dx,dy=dirs[row["return"]]
                self.assertEqual(target,MapPosition(20,start.x+dx,start.y+dy))
        with TemporaryDirectory() as tmp:
            c=coordinator(tmp); a=FollowCoordinator(c,setup().session,OWNER)
            original=a.state.session.player_state.pets[PetSlot(4)]
            use(a)
            a._state=replace(a.state,follower=replace(a.state.follower,walk_count=999))
            # A distinct gold object is retained through movement and recall.
            target=MapPosition(20,120,122)
            gold=c.occupancy_registry.register_gold(object_id="fixture:gold",position=target,provenance="controlled-test")
            step=a.walk_with_follower(destination=MapPosition(20,119,121))
            self.assertEqual((step.follower_status,step.counter_after),("moved",1000))
            self.assertEqual(a.state.follower.placement.position,target)
            self.assertEqual(set(c.occupancy_registry.query(target).object_ids),{"fixture:gold",PREFIX+"2"})
            step=a.walk_with_follower(destination=MapPosition(20,118,121))
            self.assertEqual((step.follower_status,step.counter_after,step.recalled),("recalled",0,True))
            self.assertIsNone(a.state.follower)
            self.assertEqual(a.state.session.player_state.pets[PetSlot(0)],replace(original,slot=PetSlot(0)))
            self.assertEqual(c.occupancy_registry.objects["fixture:gold"],gold)
            self.assertNotIn(PREFIX+"2",c.occupancy_registry.objects)
            a.save("threshold")
            fresh=coordinator(tmp); restored=FollowCoordinator.continue_game(fresh,"threshold",OWNER)
            self.assertEqual(encode_local_runtime_session(restored.state.session),encode_local_runtime_session(a.state.session))

    def test_adjacency_owner_block_and_follower_block(self):
        with TemporaryDirectory() as tmp:
            c=coordinator(tmp); a=FollowCoordinator(c,setup().session,OWNER);use(a)
            initial=a.state
            blocked=a.walk_with_follower(destination=POS)
            self.assertEqual(blocked.follower_status,"owner_blocked")
            self.assertIs(a.state,initial)
            near=a.walk_with_follower(destination=MapPosition(20,121,121))
            self.assertEqual((near.follower_status,near.counter_after),("adjacent",0))
            self.assertEqual(a.state.follower.placement.position,POS)
            a.walk_with_follower(destination=MapPosition(20,120,121))
            c.occupancy_registry.register_character(object_id="fixture:block-pet",position=MapPosition(20,120,122),overable=False,provenance="controlled-test")
            failed=a.walk_with_follower(destination=MapPosition(20,119,121))
            self.assertEqual((failed.follower_status,failed.counter_after),("follower_blocked",0))
            self.assertEqual(a.state.follower.placement.position,POS)
            c.occupancy_registry.remove("fixture:block-pet")
            failed=a.walk_with_follower(destination=MapPosition(20,118,121),follower_map_objmove_ok=False)
            self.assertEqual((failed.follower_status,failed.counter_after),("follower_blocked",0))
            self.assertEqual(c.occupancy_registry.objects[PREFIX+"2"].position,POS)
            with self.assertRaisesRegex(ValueError,"persistence"):
                a.save("active")

    def test_all_eight_relocated_native_pickups_and_full_roster_refusal(self):
        import json,hashlib
        from dataclasses import replace
        from test_pet_recovered25_follow_session import actor
        root=Path(__file__).resolve().parents[1]/"evidence/source-screen"
        raw=(root/"recovered25-native-follow-threshold-pickup-r1.json").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),"663376d091eb4f2491e4a7452e1ba0eb4f52e812e8e90158cb5fb24b1f5485ef")
        cases=json.loads(raw)["cases"]
        self.assertEqual(len(cases),8)
        for row in cases:
            with self.subTest(name=row["walk_case"]), TemporaryDirectory() as tmp:
                c=coordinator(tmp)
                dest=MapPosition(*row["moved_position"])
                dx,dy=dest.x-POS.x,dest.y-POS.y
                owner_destination=MapPosition(20,dest.x+dx,dest.y+dy)
                a=FollowCoordinator(c,replace(setup().session,player_position=dest),OWNER)
                original=a.state.session.player_state.pets[PetSlot(4)]
                use(a)
                if row["walk_case"].startswith("gold"):
                    c.occupancy_registry.register_gold(object_id="fixture:gold",position=dest,provenance="controlled-test")
                a._state=replace(a.state,follower=replace(a.state.follower,walk_count=1000))
                observed=a.walk_with_follower(destination=owner_destination)
                self.assertEqual(observed.follower_target,dest)
                self.assertEqual(observed.counter_after,row["counter_after"])
                self.assertEqual(observed.recalled,row["pickup"]["returned"])
                self.assertEqual([2 if PetSlot(i) in a.state.session.player_state.pets else -1 for i in range(5)],row["pickup"]["roster_after"])
                self.assertEqual(a.state.session.player_state.pets[PetSlot(0)],replace(original,slot=PetSlot(0)))
                self.assertIsNone(a.state.follower)
                self.assertNotIn(PREFIX+"2",c.occupancy_registry.objects)
                self.assertEqual(c.occupancy_registry.query(dest).object_ids,("fixture:gold",) if row["pickup"]["tile_chain"] else ())
        with TemporaryDirectory() as tmp:
            c=coordinator(tmp);a=FollowCoordinator(c,setup().session,OWNER);use(a)
            f=a.state.follower
            full={PetSlot(i):actor(i,index=i+10) for i in range(5)}
            ps=replace(a.state.session.player_state,pets=full)
            a._state=replace(a.state,session=replace(a.state.session,player_state=ps),follower=replace(f,walk_count=1000))
            result=a.walk_with_follower(destination=MapPosition(20,119,121))
            self.assertEqual((result.follower_status,result.counter_after,result.recalled),("recall_refused",0,False))
            self.assertEqual(a.state.session.player_state.pets,full)
            self.assertEqual(a.state.follower.actor,f.actor)
            self.assertEqual(c.occupancy_registry.objects[PREFIX+"2"].position,MapPosition(20,120,122))
            self.assertFalse(a.pickup())
            with self.assertRaisesRegex(ValueError,"persistence"):a.save("full")

    def test_owner_and_follower_warp_guards_are_atomic(self):
        from tools.stoneage_singleplayer_world import LegacyWarpEdge
        for source,destination in ((MapPosition(20,119,121),MapPosition(20,119,121)),
                                   (MapPosition(20,120,122),MapPosition(20,119,121))):
            with self.subTest(source=source),TemporaryDirectory() as tmp:
                c=coordinator(tmp)
                c.stack.world_adapter.topology=HistoricalWorldTopology(maps={20:HistoricalMapDefinition(20,130,130),21:HistoricalMapDefinition(21,130,130)},
                    legacy_warps=(LegacyWarpEdge(source,MapPosition(21,12,12)),))
                a=FollowCoordinator(c,setup().session,OWNER);use(a)
                state=a.state; objects=dict(c.occupancy_registry.objects)
                with self.assertRaisesRegex(ValueError,"warp"):a.walk_with_follower(destination=destination,allow_warp=False)
                self.assertIs(a.state,state)
                self.assertEqual(dict(c.occupancy_registry.objects),objects)

    def test_public_walk_uses_active_follow_and_returns_committed_roster(self):
        from dataclasses import replace
        with TemporaryDirectory() as tmp:
            c=coordinator(tmp);a=FollowCoordinator(c,setup().session,OWNER)
            original=a.state.session.player_state.pets[PetSlot(4)]
            use(a)
            a._state=replace(a.state,follower=replace(a.state.follower,walk_count=999))
            first=a.walk(destination=MapPosition(20,119,121))
            self.assertTrue(first.resolution.moved)
            self.assertEqual(first.session,a.state.session)
            self.assertEqual(a.state.follower.placement.position,MapPosition(20,120,122))
            self.assertEqual(a.state.follower.walk_count,1000)
            second=a.walk(destination=MapPosition(20,118,121))
            self.assertTrue(second.resolution.moved)
            self.assertEqual(second.session,a.state.session)
            self.assertIsNone(a.state.follower)
            self.assertEqual(second.session.player_state.pets[PetSlot(0)],replace(original,slot=PetSlot(0)))
            self.assertNotIn(PREFIX+"2",c.occupancy_registry.objects)
            a.save("public")
            fresh=FollowCoordinator.continue_game(coordinator(tmp),"public",OWNER)
            self.assertEqual(encode_local_runtime_session(fresh.state.session),encode_local_runtime_session(second.session))

    def test_public_walk_enables_warp_and_keeps_blocked_owner_unchanged(self):
        from tools.stoneage_singleplayer_world import LegacyWarpEdge
        with TemporaryDirectory() as tmp:
            c=coordinator(tmp);c.stack.world_adapter.topology=HistoricalWorldTopology(
                maps={20:HistoricalMapDefinition(20,130,130),21:HistoricalMapDefinition(21,130,130)},
                legacy_warps=(LegacyWarpEdge(MapPosition(20,119,121),MapPosition(21,12,12)),))
            a=FollowCoordinator(c,setup().session,OWNER);use(a)
            old=a.state;objects=dict(c.occupancy_registry.objects)
            self.assertFalse(a.walk(destination=POS).resolution.moved)
            self.assertIs(a.state,old)
            moved=a.walk(destination=MapPosition(20,119,121))
            target=MapPosition(21,12,12)
            self.assertTrue(moved.resolution.warp_triggered)
            self.assertEqual(moved.session,a.state.session)
            self.assertEqual(a.state.session.player_position,target)
            self.assertEqual(a.state.follower.placement.position,target)
            self.assertEqual(a.state.follower.walk_count,0)
            self.assertEqual(c.occupancy_registry.objects[PREFIX+"2"].position,target)
            self.assertEqual(c.occupancy_registry.objects["fixture:other"],objects["fixture:other"])

    def test_original_count_reset_evidence_and_unseeded_1001_step_public_loop(self):
        import hashlib,json
        from dataclasses import replace
        raw=(Path(__file__).resolve().parents[1]/"evidence/source-screen/recovered25-native-follow-count-lifecycle-r1.json").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),"e050a320bb5fdfac25b61510292f0864386ec8c2e0da253e67dd7f913674f2e2")
        evidence=json.loads(raw); self.assertEqual((evidence["work_field"],evidence["actor_offset"]),(86,8396))
        self.assertEqual(len(evidence["cases"]),24)
        for row in evidence["cases"]:
            if row["mode"].endswith("_failure"):
                self.assertEqual(row["placement_count_after"],row["seed"])
                self.assertEqual(row["placement_count_writes"],[])
                self.assertIsNone(row["manual_pickup"])
            else:
                self.assertEqual(row["placement_count_writes"],[[2,8396,row["seed"],0]])
                self.assertEqual(row["manual_pickup"]["counter_after"],0)
                self.assertEqual(row["manual_pickup"]["writes"],[{"actor":2,"offset":8396,"before":row["seed"],"after":0}])
        with TemporaryDirectory() as tmp:
            c=coordinator(tmp)
            c.stack.world_adapter.topology=HistoricalWorldTopology(maps={20:HistoricalMapDefinition(20,1200,130)})
            a=FollowCoordinator(c,replace(setup(default=PetSlot(4)).session,player_position=MapPosition(20,122,122)),OWNER)
            original=a.state.session.player_state.pets[PetSlot(4)]
            item=a.state.session.player_state.inventory[ITEM_SLOT]
            unrelated=c.occupancy_registry.objects["fixture:other"]
            a.save("before")
            old_file=c.persistence.load("before")
            self.assertEqual(use(a)["reason"],"drop_request_succeeded")
            self.assertEqual(a.state.follower.walk_count,0)
            self.assertIsNone(a.state.session.player_state.default_pet_slot)
            self.assertEqual(len(a.state.tile_objects),1)
            for n in range(1,1002):
                step=a.walk(destination=MapPosition(20,122+n,122))
                self.assertTrue(step.resolution.moved)
                self.assertEqual(step.session,a.state.session)
                self.assertEqual(step.session.player_state.inventory[ITEM_SLOT],item)
                if n<=1000:
                    self.assertEqual(a.state.follower.walk_count,n)
                    self.assertEqual(a.state.follower.placement.position,MapPosition(20,121+n,122))
                    self.assertEqual(a.state.tile_objects,{MapPosition(20,121+n,122):(RuntimeObjectId(2),)})
                    self.assertEqual(c.occupancy_registry.objects[PREFIX+"2"].position,MapPosition(20,121+n,122))
                    self.assertEqual(len(a.state.session.player_state.pets),0)
                else:
                    self.assertIsNone(a.state.follower)
                    self.assertEqual(a.state.tile_objects,{})
                    self.assertNotIn(PREFIX+"2",c.occupancy_registry.objects)
                    self.assertEqual(step.session.player_state.pets[PetSlot(0)],replace(original,slot=PetSlot(0)))
            self.assertEqual(c.persistence.load("before"),old_file)
            self.assertEqual(c.occupancy_registry.objects,{"fixture:other":unrelated})
            a.save("completed")
            # Reopen with the identical topology, not the default 130x130 fixture.
            fresh_coordinator=coordinator(tmp)
            fresh_coordinator.stack.world_adapter.topology=c.topology
            fresh=FollowCoordinator.continue_game(fresh_coordinator,"completed",OWNER)
            self.assertEqual(encode_local_runtime_session(fresh.state.session),encode_local_runtime_session(a.state.session))

    def test_manual_recall_replacement_count_reset_without_seeding(self):
        from dataclasses import replace
        with TemporaryDirectory() as tmp:
            c=coordinator(tmp)
            a=FollowCoordinator(c,replace(setup().session,player_position=MapPosition(20,122,122)),OWNER)
            original=a.state.session.player_state.pets[PetSlot(4)]
            self.assertEqual(use(a)["reason"],"drop_request_succeeded")
            for x in (123,124,125):
                step=a.walk(destination=MapPosition(20,x,122))
                self.assertTrue(step.resolution.moved)
            self.assertEqual(a.state.follower.walk_count,3)
            before=a.state
            self.assertEqual(use(a,slot=4)["reason"],"existing_follow")
            self.assertIs(a.state,before)
            self.assertTrue(a.pickup())
            self.assertEqual(a.state.tile_objects,{})
            self.assertEqual(a.state.session.player_state.pets[PetSlot(0)],replace(original,slot=PetSlot(0)))
            self.assertEqual(use(a,oid=None,slot=0)["reason"],"drop_request_failed")
            self.assertIsNone(a.state.follower)
            self.assertEqual(use(a,slot=0,pos=MapPosition(20,124,122))["reason"],"drop_request_succeeded")
            self.assertEqual(a.state.follower.walk_count,0)
            self.assertTrue(a.walk(destination=MapPosition(20,126,122)).resolution.moved)
            self.assertEqual(a.state.follower.walk_count,1)
            self.assertEqual(a.prepare_logout("replaced",save=True),{"collected":True,"saved":True})
            self.assertEqual(a.state.tile_objects,{})
            resumed=FollowCoordinator.continue_game(coordinator(tmp),"replaced",OWNER)
            self.assertEqual(resumed.state.session.player_state.pets[PetSlot(0)],replace(original,slot=PetSlot(0)))

    def test_detailed_recall_result_returns_committed_roster(self):
        from dataclasses import replace
        with TemporaryDirectory() as tmp:
            c=coordinator(tmp);a=FollowCoordinator(c,setup().session,OWNER);use(a)
            a._state=replace(a.state,follower=replace(a.state.follower,walk_count=1000))
            result=a.walk_with_follower(destination=MapPosition(20,119,121))
            self.assertTrue(result.recalled)
            self.assertEqual(result.owner_walk.session,a.state.session)
            self.assertIn(PetSlot(0),result.owner_walk.session.player_state.pets)
            self.assertEqual(a.state.tile_objects,{})


    def test_allow_warp_matches_original_relocation_report(self):
        import hashlib,json
        from dataclasses import replace
        from tools.stoneage_singleplayer_world import LegacyWarpEdge
        raw=(Path(__file__).resolve().parents[1]/"evidence/source-screen/recovered25-native-follow-warp-complete-r1.json").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),"020fcee1ceb690e6a39131dbc75fd209e6426cf7507e9d275f9dc112c20594f1")
        report=json.loads(raw)
        self.assertEqual(len(report["cases"]),8)
        for row in report["cases"]:
            self.assertEqual(row["full_native_return"],1)
            self.assertEqual(row["native_encounter_work_fields"],{"83":7,"84":13} if row["occupied_target"] else {})
            with self.subTest(args=row["entry_args"],source=row["occupied_source"],target=row["occupied_target"]),TemporaryDirectory() as tmp:
                c=coordinator(tmp)
                target=MapPosition(*row["actor_position"])
                entered=MapPosition(20,119,121)
                c.stack.world_adapter.topology=HistoricalWorldTopology(
                    maps={20:HistoricalMapDefinition(20,130,130),21:HistoricalMapDefinition(21,130,130)},
                    legacy_warps=(LegacyWarpEdge(entered,target),))
                if not row["occupied_source"]:c.occupancy_registry.remove("fixture:other")
                if row["occupied_target"]:
                    c.occupancy_registry.register_gold(object_id="fixture:gold",position=target,provenance="controlled-test")
                unrelated=dict(c.occupancy_registry.objects)
                a=FollowCoordinator(c,setup().session,OWNER)
                original=a.state.session.player_state.pets[PetSlot(4)]
                a.save("before");old_file=c.persistence.load("before")
                self.assertEqual(use(a)["reason"],"drop_request_succeeded")
                a._state=replace(a.state,follower=replace(a.state.follower,walk_count=999))
                old=a.state
                with self.assertRaisesRegex(ValueError,"warp"):a.walk_with_follower(destination=entered,allow_warp=False)
                self.assertIs(a.state,old)
                result=a.walk_with_follower(destination=entered)
                self.assertTrue(result.owner_walk.resolution.warp_triggered)
                self.assertTrue(result.owner_walk.resolution.encounter_suppressed)
                self.assertEqual(result.owner_walk.session,a.state.session)
                self.assertEqual(result.follower_status,"warped")
                self.assertEqual(a.state.session.player_position,target)
                self.assertEqual(result.follower_target,target)
                self.assertEqual(a.state.follower.placement.position,target)
                self.assertEqual(result.counter_after,row["counter_after"])
                self.assertEqual(a.state.follower.actor,original)
                self.assertEqual(a.state.tile_objects,{target:(RuntimeObjectId(2),)})
                self.assertEqual(c.occupancy_registry.objects[PREFIX+"2"].position,target)
                self.assertEqual({k:v for k,v in c.occupancy_registry.objects.items() if k!=PREFIX+"2"},unrelated)
                self.assertEqual(c.persistence.load("before"),old_file)
                with self.assertRaisesRegex(ValueError,"persistence"):a.save("active")
                self.assertTrue(a.pickup())
                self.assertEqual(dict(c.occupancy_registry.objects),unrelated)
                self.assertEqual(a.state.session.player_state.pets[PetSlot(0)],replace(original,slot=PetSlot(0)))
                a.save("after")
                fresh_c=coordinator(tmp);fresh_c.stack.world_adapter.topology=c.topology
                fresh=FollowCoordinator.continue_game(fresh_c,"after",OWNER)
                self.assertEqual(encode_local_runtime_session(fresh.state.session),encode_local_runtime_session(a.state.session))

    def test_allow_warp_failure_is_atomic_and_owner_entry_collision_retained(self):
        from tools.stoneage_singleplayer_world import LegacyWarpEdge
        with TemporaryDirectory() as tmp:
            c=coordinator(tmp);entered=MapPosition(20,119,121);target=MapPosition(21,12,13)
            c.stack.world_adapter.topology=HistoricalWorldTopology(
                maps={20:HistoricalMapDefinition(20,130,130),21:HistoricalMapDefinition(21,130,130)},
                legacy_warps=(LegacyWarpEdge(entered,target),))
            a=FollowCoordinator(c,setup().session,OWNER);use(a)
            old=a.state;objects=dict(c.occupancy_registry.objects)
            for owner_ok,pet_ok in ((False,True),(True,False),(False,False)):
                with self.assertRaisesRegex(ValueError,"warp"):
                    a.walk_with_follower(destination=entered,allow_warp=True,map_objmove_ok=owner_ok,
                                         follower_map_objmove_ok=pet_ok)
                self.assertIs(a.state,old);self.assertEqual(dict(c.occupancy_registry.objects),objects)
            c.occupancy_registry.register_character(object_id="fixture:block",position=entered,
                                                     overable=False,provenance="controlled-test")
            blocked=a.walk_with_follower(destination=entered,allow_warp=True)
            self.assertEqual(blocked.follower_status,"owner_blocked")
            self.assertIs(a.state,old)
            c.occupancy_registry.remove("fixture:block")
            # Warp landing is not an ordinary walk entry; retain the
            # destination character even when its overlap flag is false.
            c.occupancy_registry.register_character(object_id="fixture:landing",position=target,
                                                     overable=False,provenance="controlled-test")
            result=a.walk_with_follower(destination=entered,allow_warp=True)
            self.assertEqual(result.follower_status,"warped")
            self.assertEqual(set(c.occupancy_registry.query(target).object_ids),{"fixture:landing",PREFIX+"2"})
            self.assertEqual(a.state.follower.walk_count,0)
            # The owner can walk away from the co-located follower; the
            # original adjacency rule applies again, not an extra warp step.
            step=a.walk(destination=MapPosition(21,13,13))
            self.assertTrue(step.resolution.moved)
            self.assertEqual(a.state.follower.placement.position,target)
            self.assertEqual(a.state.follower.walk_count,0)

    def test_public_warp_same_floor_back_and_cross_floor_repeat_then_save(self):
        from tools.stoneage_singleplayer_world import LegacyWarpEdge
        from dataclasses import replace
        with TemporaryDirectory() as tmp:
            c=coordinator(tmp)
            enter1=MapPosition(20,119,121);land1=MapPosition(20,30,30)
            enter2=MapPosition(20,31,30);land2=MapPosition(21,12,13)
            enter3=MapPosition(21,13,13);land3=MapPosition(20,120,121)
            c.stack.world_adapter.topology=HistoricalWorldTopology(
                maps={20:HistoricalMapDefinition(20,130,130),21:HistoricalMapDefinition(21,130,130)},
                legacy_warps=(LegacyWarpEdge(enter1,land1),LegacyWarpEdge(enter2,land2),LegacyWarpEdge(enter3,land3)))
            a=FollowCoordinator(c,setup(default=PetSlot(4)).session,OWNER)
            original=a.state.session.player_state.pets[PetSlot(4)]
            unrelated=c.occupancy_registry.objects["fixture:other"]
            self.assertEqual(use(a)["reason"],"drop_request_succeeded")
            a._state=replace(a.state,follower=replace(a.state.follower,walk_count=999))
            for entered,landing in ((enter1,land1),(enter2,land2),(enter3,land3)):
                step=a.walk(destination=entered)
                self.assertTrue(step.resolution.warp_triggered)
                self.assertTrue(step.resolution.encounter_suppressed)
                self.assertEqual(step.session,a.state.session)
                self.assertEqual(a.state.session.player_position,landing)
                self.assertEqual(a.state.follower.placement.position,landing)
                self.assertEqual(a.state.follower.walk_count,999)
                self.assertEqual(a.state.tile_objects,{landing:(RuntimeObjectId(2),)})
                self.assertEqual(c.occupancy_registry.objects[PREFIX+"2"].position,landing)
                self.assertEqual(c.occupancy_registry.objects["fixture:other"],unrelated)
            self.assertIsNone(a.state.session.player_state.default_pet_slot)
            self.assertEqual(a.prepare_logout("warp-public",save=True),{"collected":True,"saved":True})
            self.assertEqual(a.state.tile_objects,{})
            fresh_c=coordinator(tmp);fresh_c.stack.world_adapter.topology=c.topology
            fresh=FollowCoordinator.continue_game(fresh_c,"warp-public",OWNER)
            self.assertEqual(fresh.state.session.player_position,land3)
            self.assertEqual(fresh.state.session.player_state.pets[PetSlot(0)],replace(original,slot=PetSlot(0)))
            self.assertEqual(encode_local_runtime_session(fresh.state.session),encode_local_runtime_session(a.state.session))

    def test_public_pet_only_warp_refusal_retains_state_and_recovers_save(self):
        """Unknown pet-only warp must not commit owner movement or an incomplete save."""
        from tools.stoneage_singleplayer_world import LegacyWarpEdge
        from dataclasses import replace
        for landing in (MapPosition(20,30,30), MapPosition(21,12,13)):
            with self.subTest(landing=landing), TemporaryDirectory() as tmp:
                c=coordinator(tmp)
                owner_step=MapPosition(20,119,121)
                pet_step=MapPosition(20,120,122)
                c.stack.world_adapter.topology=HistoricalWorldTopology(
                    maps={20:HistoricalMapDefinition(20,130,130),21:HistoricalMapDefinition(21,130,130)},
                    legacy_warps=(LegacyWarpEdge(pet_step,landing),))
                a=FollowCoordinator(c,setup(default=PetSlot(4)).session,OWNER)
                original=a.state.session.player_state.pets[PetSlot(4)]
                item=a.state.session.player_state.inventory[ITEM_SLOT]
                unrelated=dict(c.occupancy_registry.objects)
                a.save("previous")
                old=c.persistence.load("previous")
                self.assertEqual(use(a)["reason"],"drop_request_succeeded")
                before=a.state
                objects=dict(c.occupancy_registry.objects)
                with self.assertRaisesRegex(ValueError,"follower warp-cell behavior not source-qualified"):
                    a.walk(destination=owner_step)
                self.assertIs(a.state,before)
                self.assertEqual(dict(c.occupancy_registry.objects),objects)
                self.assertEqual(a.state.follower.walk_count,0)
                self.assertEqual(a.state.follower.actor,original)
                with self.assertRaisesRegex(ValueError,"active follower persistence"):
                    a.save("previous")
                self.assertEqual(c.persistence.load("previous"),old)
                # Ordinary qualified collection is still available after the refusal.
                self.assertEqual(a.prepare_logout("recovered",save=True),{"collected":True,"saved":True})
                self.assertEqual(dict(c.occupancy_registry.objects),unrelated)
                self.assertEqual(c.persistence.load("previous"),old)
                fresh_c=coordinator(tmp)
                fresh_c.stack.world_adapter.topology=c.topology
                resumed=FollowCoordinator.continue_game(fresh_c,"recovered",OWNER)
                self.assertEqual(resumed.state.session.player_position,before.session.player_position)
                self.assertEqual(resumed.state.session.player_state.pets[PetSlot(0)],replace(original,slot=PetSlot(0)))
                self.assertEqual(resumed.state.session.player_state.inventory[ITEM_SLOT],item)
                self.assertIsNone(resumed.state.session.player_state.default_pet_slot)
                self.assertIsNone(resumed.state.follower)
                self.assertEqual(encode_local_runtime_session(resumed.state.session),
                                 encode_local_runtime_session(a.state.session))

    def test_single_blocked_cell_can_explain_three_follow_directions_and_recover(self):
        """Controlled geometric hypothesis, NOT a finding about recovered floor 1000."""
        import json, hashlib
        from collections import Counter
        from dataclasses import replace
        from types import SimpleNamespace
        from tools.stoneage_map_collision_model import (
            ImageCollisionMeta, MapCellImages, StaticCollisionMap,
            CollisionProfile, ordinary_step_allowed,
        )
        raw=(Path(__file__).resolve().parents[1]/
             "evidence/source-screen/recovered25-source-map-continuous-follow-r1.json").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "11347b5264f0bfb0792bc877886707bdfbe52e29af0bb72539ff78e18af6a56e")
        rows=json.loads(raw)["steps"]
        observed=[r for r in rows if r["status"]=="follower_blocked"]
        self.assertEqual(len(observed),103)
        with TemporaryDirectory() as tmp:
            c=coordinator(tmp)
            c.occupancy_registry.remove("fixture:other")
            origin=MapPosition(20,97,46)
            owner_start=MapPosition(20,96,47)
            # All synthetic cells open except the single south cell.
            cells={(x,y):MapCellImages(1,2 if (x,y)==(97,47) else 1)
                   for x in range(130) for y in range(130)}
            cmap=StaticCollisionMap(20,130,130,cells)
            profile=CollisionProfile({1:ImageCollisionMeta(1,1),2:ImageCollisionMeta(2,0)})
            route=SimpleNamespace(provider_kind="CONTROLLED_FIXTURE",evidence_class="CONTROLLED_FIXTURE",
                semantic_profile="CONTROLLED_FIXTURE",exact_recovered25_binary_proof=None)
            c.stack.collision_router=SimpleNamespace(routed_step_verdict=lambda **kw:SimpleNamespace(
                route=route,decision=ordinary_step_allowed(cmap,profile,**kw)))
            a=FollowCoordinator(c,replace(setup().session,player_position=owner_start),OWNER)
            original=a.state.session.player_state.pets[PetSlot(4)]
            a.save("before")
            old=c.persistence.load("before")
            self.assertEqual(use(a,pos=origin)["reason"],"drop_request_succeeded")
            counts=Counter();targets=Counter()
            f=a.state.follower
            objects=dict(c.occupancy_registry.objects)
            for row in observed:
                target=MapPosition(20,*row["owner"][1:])
                step=a.walk_with_follower(destination=target)
                self.assertTrue(step.owner_walk.resolution.moved)
                self.assertEqual(step.follower_status,"follower_blocked")
                self.assertEqual(a.state.follower,f)
                self.assertEqual(dict(c.occupancy_registry.objects),objects)
                counts[step.collision.reason]+=1
                targets[(step.follower_target.x,step.follower_target.y)]+=1
            self.assertEqual(counts,{"object_walkable_mode_0":20,"diagonal_y_side":83})
            self.assertEqual(targets,{(97,47):20,(96,47):35,(98,47):48})
            # Retrace actual owner commands; no teleport, no forced pet movement.
            for row in reversed(observed[:-1]):
                step=a.walk_with_follower(destination=MapPosition(20,*row["owner"][1:]))
                self.assertTrue(step.owner_walk.resolution.moved)
            for target in (owner_start,MapPosition(20,96,46),MapPosition(20,95,46)):
                step=a.walk_with_follower(destination=target)
                self.assertTrue(step.owner_walk.resolution.moved)
            self.assertEqual(step.follower_status,"moved")
            self.assertEqual(a.state.follower.placement.position,MapPosition(20,96,46))
            self.assertEqual(a.state.follower.walk_count,1)
            self.assertEqual(a.state.follower.actor,original)
            self.assertEqual(a.prepare_logout("after",save=True),{"collected":True,"saved":True})
            self.assertEqual(c.persistence.load("before"),old)
            fresh=coordinator(tmp)
            fresh.occupancy_registry.remove("fixture:other")
            resumed=FollowCoordinator.continue_game(fresh,"after",OWNER)
            self.assertEqual(encode_local_runtime_session(resumed.state.session),
                             encode_local_runtime_session(a.state.session))
            self.assertEqual(resumed.state.session.player_state.pets[PetSlot(0)],replace(original,slot=PetSlot(0)))
