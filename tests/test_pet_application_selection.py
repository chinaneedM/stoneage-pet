"""Bounded selection command, with existing native R2 receipt controls."""
import json
from dataclasses import replace
from pathlib import Path
import unittest
from test_pet_application_facade import PetApplicationTests
from test_pet_default_entry_runtime import actor
from tools.stoneage_singleplayer_domain import PetSlot
from tools.stoneage_singleplayer_persistence import encode_persistent_state


class SelectionTests(unittest.TestCase):
    def setUp(self):
        fixture=PetApplicationTests()
        fixture.setUp()
        self.app,self.session=fixture.app,fixture.session
        self.pet=self.session.player_state.pets[PetSlot(2)]

    def test_source_receipt_and_owned_slots(self):
        path=Path(__file__).resolve().parents[1]/"evidence/source-screen/recovered25-native-battle-pet-selector-r2.json"
        r=json.loads(path.read_text())
        self.assertEqual(r["case_counts"],{"field23_accessor":18,"returned":29,"total":32})
        for i in range(5):
            slot=PetSlot(i)
            self.session.player_state.pets[slot]=actor(i)
        before=encode_persistent_state(self.session.player_state)
        for i in range(5):
            slot=PetSlot(i)
            case=r["cases"][f"owned:{i}:-1"]
            self.assertEqual((case["returned"],case["eax"],case["owner_field23_after"]),(True,1,i))
            result=self.app.select_default_pet(self.session,slot=slot,battle_work0=0,
                actor=self.session.player_state.pets[slot],flag8=False)
            self.assertTrue(result.accepted)
            self.assertEqual(result.session.player_state.default_pet_slot,slot)
            self.assertEqual(encode_persistent_state(self.session.player_state),before)
        flg=next(c for c in r["selector"]["calls"] if c["names"]==["CHAR_getFlg"])
        self.assertEqual(flg["following"][-1]["mnemonic"],"jne")
        self.assertEqual(flg["following"][-1]["operands"][0]["immediate"],4625504)

    def test_clear_and_save_restore(self):
        result=self.app.select_default_pet(self.session,slot=None,battle_work0=0)
        self.assertTrue(result.accepted)
        self.assertIsNone(result.session.player_state.default_pet_slot)
        self.assertEqual(self.session.player_state.default_pet_slot,PetSlot(2))
        self.app.save_game("clear",result.session)
        self.assertIsNone(self.app.continue_game("clear").player_state.default_pet_slot)
        selected=self.app.select_default_pet(result.session,slot=PetSlot(2),battle_work0=0,
            actor=result.session.player_state.pets[PetSlot(2)],flag8=False)
        self.app.save_game("selected",selected.session)
        self.assertEqual(self.app.continue_game("selected").player_state.default_pet_slot,PetSlot(2))

    def test_rejection_preserves_state_and_explicit_observation(self):
        before=encode_persistent_state(self.session.player_state)
        for kwargs,reason in (
            (dict(slot=None,battle_work0=1),"battle_active"),
            (dict(slot=PetSlot(2),battle_work0=1),"battle_active"),
            (dict(slot=PetSlot(0),battle_work0=0),"missing"),
            (dict(slot=PetSlot(2),battle_work0=0,actor=self.pet,flag8=True),"flag8")):
            result=self.app.select_default_pet(self.session,**kwargs)
            self.assertFalse(result.accepted)
            self.assertEqual(result.reason,reason)
            self.assertIs(result.session,self.session)
        with self.assertRaises(ValueError):
            self.app.select_default_pet(self.session,slot=PetSlot(2),battle_work0=0)
        with self.assertRaises(ValueError):
            self.app.select_default_pet(self.session,slot=PetSlot(2),battle_work0=0,
                actor=replace(self.pet),flag8=False)
        with self.assertRaises(ValueError):
            self.app.select_default_pet(self.session,slot=None,battle_work0=True)
        self.assertEqual(encode_persistent_state(self.session.player_state),before)


if __name__=="__main__":
    unittest.main()
