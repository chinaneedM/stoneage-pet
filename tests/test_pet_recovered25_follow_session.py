"""Differential of the bounded offline transition against durable native states."""
import hashlib
import json
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from types import MappingProxyType
import unittest

from tools.pet_recovered25_follow_item_model import ITEM_ID
from tools.pet_recovered25_follow_session import (
    Owner, Placement, FollowSession, pickup_follower, use_follow_item,
)
from tools.stoneage_singleplayer_domain import (
    EnemyVariantId, InventoryItem, InventorySlot, ItemTemplateId,
    MapPosition, PersistentPlayerState, PetActor, PetGrowthState, PetSkill,
    PetSlot, PetTemplateId, PlayerState, RuntimeObjectId,
)
from tools.stoneage_local_runtime_core import (
    LocalRuntimeSessionState, decode_local_runtime_session, encode_local_runtime_session,
)
from tools.stoneage_local_filesystem_persistence import LocalFilesystemPersistenceStore

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "evidence/source-screen/recovered25-native-follow-pickup-roundtrip.json"
OWNER = Owner(1, "account-alpha", "name-beta")
POS = MapPosition(20,121,122)
OTHER_POS = MapPosition(20,120,122)
ITEM_SLOT = InventorySlot(0)


def actor(slot, level=80, index=2):
    return PetActor(PetSlot(slot), EnemyVariantId(1000+index), PetTemplateId(100),
                    None, MappingProxyType({"level":level,"hp":77,"serial":"123456789i240",
                    "recovered25_rebirth":{"count":0,"owner_index":1,
                    "owner_key":OWNER.key,"owner_name":OWNER.name}}),
                    (PetSkill(8, MappingProxyType({"name":"fixture-skill"})),),
                    PetGrowthState(1,0x01020304,100,200,300,400,3))


def setup(occupied=False, level=80, default=None, item_id=ITEM_ID):
    pet = actor(4,level)
    ps = PersistentPlayerState(character=PlayerState(MappingProxyType({"name":OWNER.name,"gold":42})),
        pets={pet.slot:pet}, inventory={ITEM_SLOT:InventoryItem(ITEM_SLOT,ItemTemplateId(item_id),
        MappingProxyType({"name":"fixture-item"}))}, default_pet_slot=default)
    s = LocalRuntimeSessionState("fixture-contract","recovered25",1,MapPosition(20,120,121),ps,
                                frozenset({"prior-flag"}))
    return FollowSession(s,OWNER,{POS:(RuntimeObjectId(1),) if occupied else (),
                                  OTHER_POS:(RuntimeObjectId(9),)})


def drop(s, slot=4, oid=2, **kw):
    return use_follow_item(s,item_slot=ITEM_SLOT,target_slot=PetSlot(slot),
                           battle=kw.get("battle",False),loyalty=kw.get("loyalty",0),
                           placement=Placement(RuntimeObjectId(oid),POS) if oid is not None else None)


def roster(s):
    return [2 if PetSlot(i) in s.session.player_state.pets else -1 for i in range(5)]


def chain(s):
    return [i.value for i in s.tile_objects[POS]]


class FollowSessionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raw=RAW.read_bytes()
        if hashlib.sha256(raw).hexdigest()!="e6cf59954b1cfe73bcdc8aedc5d5a63183b3930b581180e0f72cbde68a3c4546":
            raise AssertionError("immutable native evidence mismatch")
        cls.native=json.loads(raw)

    def test_eight_native_roundtrip_projections(self):
        self.assertTrue(all(self.native["gates"].values()))
        count=0
        for key,cycles in self.native["cases"].items():
            state=setup(key.startswith("occupied"))
            original=state.session.player_state.pets[PetSlot(4)]
            before=encode_local_runtime_session(state.session_for_save())
            for c in cycles:
                count+=1
                slot=c["placement"]["active_roster_slot"]
                self.assertEqual(roster(state),c["before"]["roster"])
                self.assertEqual(chain(state),c["before"]["tile"])
                placed,d=drop(state,slot,c["placed"]["pet_object"])
                self.assertEqual(d["reason"],"drop_request_succeeded")
                self.assertFalse(d["source_observation"])
                self.assertEqual(roster(placed),c["placed"]["roster"])
                self.assertEqual(chain(placed),c["placed"]["tile"])
                self.assertEqual(placed.follower.actor,replace(original,slot=PetSlot(slot)))
                self.assertEqual(placed.follower.actor.state["serial"].encode().hex(),c["placed"]["serial"])
                self.assertEqual(placed.tile_objects[OTHER_POS],state.tile_objects[OTHER_POS])
                self.assertEqual(placed.session.player_state.inventory,state.session.player_state.inventory)
                with self.assertRaisesRegex(ValueError,"persistence"):
                    placed.session_for_save()
                already,trace=drop(placed,slot,3)
                self.assertIs(already,placed)
                self.assertEqual(trace["reason"],"existing_follow")
                restored,ok=pickup_follower(placed)
                self.assertEqual(ok,c["pickup"]["eax"]==1)
                self.assertEqual(roster(restored),c["restored"]["roster"])
                self.assertEqual(chain(restored),c["restored"]["tile"])
                self.assertIsNone(restored.follower)
                self.assertEqual(restored.session.player_state.pets[PetSlot(0)],replace(original,slot=PetSlot(0)))
                self.assertEqual(restored.session.player_state.character,state.session.player_state.character)
                self.assertEqual(restored.session.world_flags,state.session.world_flags)
                state=restored
            # Existing JSON/filesystem persistence after collection, not active-follow save.
            with TemporaryDirectory() as tmp:
                store=LocalFilesystemPersistenceStore(Path(tmp))
                payload=encode_local_runtime_session(state.session_for_save())
                store.save("pet-follow",payload)
                loaded=decode_local_runtime_session(store.load("pet-follow"),expected_world_profile="recovered25")
                self.assertEqual(encode_local_runtime_session(loaded),payload)
                self.assertEqual(loaded.player_state.pets[PetSlot(0)],replace(original,slot=PetSlot(0)))
            self.assertEqual(encode_local_runtime_session(setup(key.startswith("occupied")).session_for_save()),before)
        self.assertEqual(count,8)

    def test_two_failed_allocations_and_retry(self):
        self.assertEqual(set(self.native["allocation_retry_cases"]),{"empty","occupied"})
        for key,c in self.native["allocation_retry_cases"].items():
            s=setup(key=="occupied")
            fail,d=drop(s,oid=None)
            self.assertIs(fail,s)
            self.assertEqual(d["reason"],"drop_request_failed")
            self.assertEqual(c["failure"]["native_return"],0)
            self.assertEqual(roster(fail),c["after_failure"]["roster"])
            self.assertEqual(chain(fail),c["after_failure"]["tile"])
            placed,d=drop(fail,oid=c["placed"]["pet_object"])
            restored,ok=pickup_follower(placed)
            self.assertTrue(ok)
            self.assertEqual(roster(restored),c["restored"]["roster"])
            self.assertEqual(chain(restored),c["restored"]["tile"])

    def test_item_decision_negative_and_unsupported_boundaries(self):
        for s,kw,reason in ((setup(level=81),{},"level_too_high"),
                            (setup(),{"battle":True},"battle"),
                            (setup(),{"slot":3},"invalid_target")):
            after,d=drop(s,**kw)
            self.assertIs(after,s)
            self.assertEqual(d["reason"],reason)
        s=setup()
        no_item=replace(s,session=replace(s.session,player_state=replace(s.session.player_state,inventory={})))
        after,d=drop(no_item)
        self.assertIs(after,no_item)
        self.assertEqual(d["reason"],"invalid_item")
        with self.assertRaisesRegex(ValueError,"source-qualified"):
            drop(setup(item_id=99))
        selected=setup(default=PetSlot(4))
        unchanged,decision=drop(selected,oid=None)
        self.assertIs(unchanged,selected)
        self.assertEqual(decision["reason"],"drop_request_failed")
        placed,decision=drop(selected)
        self.assertEqual(decision["reason"],"drop_request_succeeded")
        self.assertIsNone(placed.session.player_state.default_pet_slot)
        restored,ok=pickup_follower(placed)
        self.assertTrue(ok)
        self.assertIsNone(restored.session.player_state.default_pet_slot)
        with self.assertRaisesRegex(ValueError,"already linked"):
            drop(setup(True),oid=1)
        with self.assertRaisesRegex(ValueError,"owner binding"):
            ps=s.session.player_state
            bad=replace(ps.pets[PetSlot(4)],state=MappingProxyType({"level":80}))
            drop(replace(s,session=replace(s.session,player_state=replace(ps,pets={bad.slot:bad}))))
        unchanged,ok=pickup_follower(s)
        self.assertIs(unchanged,s)
        self.assertFalse(ok)

    def test_full_roster_refusal_and_other_default_preserved(self):
        s=setup(True)
        placed,_=drop(s)
        # Explicit synthetic external full-roster condition, not a grant mechanism.
        pets={PetSlot(i):actor(i,index=10+i) for i in range(5)}
        ps=replace(placed.session.player_state,pets=pets,default_pet_slot=PetSlot(1))
        full=replace(placed,session=replace(placed.session,player_state=ps))
        after,ok=pickup_follower(full)
        self.assertFalse(ok)
        self.assertIs(after,full)
        # Independent empty middle slot with another default pet.
        del pets[PetSlot(2)]
        middle=replace(placed,session=replace(placed.session,player_state=replace(ps,pets=dict(pets))))
        restored,ok=pickup_follower(middle)
        self.assertTrue(ok)
        self.assertEqual(restored.session.player_state.default_pet_slot,PetSlot(1))
        self.assertEqual(restored.session.player_state.pets[PetSlot(2)],replace(placed.follower.actor,slot=PetSlot(2)))
        self.assertEqual(chain(restored),[1])
