"""Data-only negative controls; real source rounds run in separate workflows."""
from dataclasses import FrozenInstanceError
from types import SimpleNamespace as NS
import unittest
from tools.pet_battle_visual_handoff import _project


def event(pid, slot, command=1, result="normal", **kw):
    fields=dict(participant_id=pid,slot=slot,command1=command,result=result,
                is_counter=False,is_combo=False,resolved_target_slot=10,
                damage=1,target_hp_before=1,target_hp_after=0)
    return NS(**dict(fields,**kw))


class OwnedAttackTests(unittest.TestCase):
    def setUp(self):
        self.pet=NS(participant_id="pet:0",source_pet_slot=0,kind="pet",
                    source_template_id=113,source_variant_id=119)
        self.state=NS(turn=0,slots={"player":0,"pet:0":5,"enemy":10},
                      session=NS(allied_pets=(self.pet,),ride_pet=None))
        self.roster={0:dict(template_id=113,variant_id=119,graphic_id=100297)}
        self.attack=event("pet:0",5)

    def project(self,*events):
        return _project(self.state,events,self.roster,1)

    def test_independent_pet_not_owner_or_battle_slot(self):
        row,=self.project(event("player",0),event("enemy",10,11,"wait"),self.attack)
        self.assertEqual((row.sequence,row.owner_slot,row.battle_slot,row.template_id,
                          row.variant_id,row.graphic_id),(2,0,5,113,119,100297))
        self.assertIsNone(row.native_action_code)
        self.assertIsNone(row.native_direction)
        self.assertFalse(row.native_action_mapping_verified)
        with self.assertRaises(FrozenInstanceError):
            row.owner_slot=5

    def test_mounted_owner_attack_and_wait_do_not_emit(self):
        self.state.session.allied_pets=()
        self.state.session.ride_pet=self.pet
        self.state.slots={"player":0,"enemy":10}
        self.assertEqual(self.project(event("player",0)),())
        with self.assertRaisesRegex(ValueError,"actor/position"):
            self.project(self.attack)

    def test_wait_miss_counter_and_combo_are_not_ordinary_normal_hit(self):
        for e in (event("pet:0",5,11,"wait"),event("pet:0",5,1,"miss"),
                  event("pet:0",5,is_counter=True),event("pet:0",5,is_combo=True)):
            self.assertEqual(self.project(e),())

    def test_slot_forgery_owner_variant_and_ride_overlap(self):
        with self.assertRaisesRegex(ValueError,"actor/position"):
            self.project(event("pet:0",0))
        self.roster[0]["variant_id"]=120
        with self.assertRaisesRegex(ValueError,"identity differs"):
            self.project(self.attack)
        self.roster[0]["variant_id"]=119
        self.state.session.ride_pet=self.pet
        with self.assertRaisesRegex(ValueError,"overlaps"):
            self.project(self.attack)
        self.state.session.ride_pet=None
        self.state.slots["enemy"]=5
        with self.assertRaisesRegex(ValueError,"formation"):
            self.project(self.attack)

    def test_equal_graphic_does_not_collapse_distinct_owned_slots(self):
        pet2=NS(participant_id="pet:3",source_pet_slot=3,kind="pet",
                source_template_id=113,source_variant_id=119)
        self.state.session.allied_pets=(self.pet,pet2)
        self.state.slots["pet:3"]=6
        self.roster[3]=dict(self.roster[0])
        rows=self.project(self.attack,event("pet:3",6))
        self.assertEqual([(r.owner_slot,r.battle_slot,r.sequence) for r in rows],
                         [(0,5,0),(3,6,1)])

    def test_no_invalid_graphic_target_or_hp(self):
        for e in (event("pet:0",5,resolved_target_slot=0),
                  event("pet:0",5,damage=True),event("pet:0",5,target_hp_after=2)):
            with self.assertRaisesRegex(ValueError,"target/HP"):
                self.project(e)
        self.roster[0]["graphic_id"]=None
        with self.assertRaisesRegex(ValueError,"graphic"):
            self.project(self.attack)


if __name__=="__main__":
    unittest.main()
