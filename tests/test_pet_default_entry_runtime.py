"""Execute the PET bridge against exact accepted native witnesses and shared runtime."""
import hashlib
import json
import os
from dataclasses import replace
from pathlib import Path
import unittest
from types import MappingProxyType

from tools.pet_default_entry_runtime import (
    PetEntryObservation, EntryRecordObservation, decide_default_entry,
    start_default_entry_battle, start_coordinated_default_entry,
    WITNESS_SHA256, DIRECT_TAIL_SHA256,
)
from tools.stoneage_singleplayer_domain import (
    EncounterRequest, EnemyVariantId, MapPosition, PetActor, PetSlot,
    PetTemplateId, PlayerState, SinglePlayerHistoricalDomain,
)
from tools.stoneage_singleplayer_battle import BattleParticipant, BattleOutcome, apply_battle_outcome


def actor(slot):
    return PetActor(PetSlot(slot), EnemyVariantId(701), PetTemplateId(89), None,
        MappingProxyType(dict(hp=60,max_hp=60,level=4,attack=50,defense=45,quick=40,
                              name="Ally",exp=0,max_exp=500)), ())


def fixture(slot=2, owned=True, ride=None):
    d=SinglePlayerHistoricalDomain()
    d.persistent.character=PlayerState(MappingProxyType(dict(
        hp=100,max_hp=100,level=5,attack=100,defense=80,quick=60,name="Hero",exp=0,max_exp=1000)))
    d.move_player(floor_id=2000,x=10,y=11)
    if slot>=0:
        d.persistent.default_pet_slot=PetSlot(slot)
        if owned:
            d.persistent.pets[PetSlot(slot)]=actor(slot)
    if ride is not None:
        d.persistent.pets[PetSlot(ride)]=actor(ride)
    request=EncounterRequest(area_index=21,position=MapPosition(2000,10,11),group_id=100,
        enemy_variant_id=EnemyVariantId(700),pet_template_id=PetTemplateId(88),level=4,max_enemy_count=2)
    enemy=BattleParticipant("enemy:700:0","enemy","enemy",4,100,100,40,40,30,"Wolf",
        source_variant_id=700,source_template_id=88)
    return d,request,enemy


def checked_json(path, digest):
    raw=Path(path).read_bytes()
    if hashlib.sha256(raw).hexdigest()!=digest:
        raise AssertionError("witness digest mismatch")
    return json.loads(raw)


class DefaultEntryRuntimeTests(unittest.TestCase):
    def test_57_original_composition_cases_through_shared_battle(self):
        j=checked_json(os.environ["PET_DEFAULT_ENTRY_WITNESS"],WITNESS_SHA256)
        counts=[0,0,0]
        for key,c in j["cases"].items():
            with self.subTest(case=key):
                d,req,enemy=fixture(c["slot"],c["owned"],c["other_slot"])
                selected=d.persistent.default_pet_slot
                pet=d.persistent.pets.get(selected)
                obs=None if pet is None else PetEntryObservation(pet,c["field10"],c["compose_flag8"],c["pet54"])
                side=c["args"][2]
                states,occupied,active,work83=c["record_fixture"]
                used=sorted(i for s,i in occupied if s==side)
                self.assertEqual(used,list(range(len(used))))
                record=EntryRecordObservation(side,states[side],len(used))
                code=c["downstream_returns"][0]["eax"] if c["downstream_returns"] else None
                admitted=code==0
                start=start_default_entry_battle(d,req,enemies=(enemy,),
                    base_slots={"player":0,"enemy:700:0":10},local_pet_position=5 if admitted else None,
                    ride_pet_slot=c["other_slot"],observation=obs,record=record)
                dec,state=start.decision,start.state
                self.assertEqual(dec.delegated_code,code)
                self.assertEqual(-1 if d.persistent.default_pet_slot is None else d.persistent.default_pet_slot.value,
                                 c["owner_field23_after"])
                self.assertEqual(dec.selected_before,selected)
                self.assertEqual(state.default_pet_slot,c["slot"] if admitted else None)
                self.assertEqual(len(state.session.allied_pets),int(admitted))
                if admitted:
                    counts[0]+=1
                    self.assertEqual(dec.native_index,c["slots_after"][side].index(2))
                    self.assertEqual(state.slots[f"pet:{c['slot']}"],5)
                    self.assertEqual(state.session.allied_pets[0].source_pet_slot,c["slot"])
                    apply_battle_outcome(d,state.session,BattleOutcome("test",{}, {c["slot"]:{"hp":59}}))
                    self.assertEqual(d.persistent.pets[PetSlot(c["slot"])].state["hp"],59)
                elif code is not None:
                    counts[1]+=1
                    self.assertEqual(d.persistent.default_pet_slot,selected)
                    self.assertEqual(state.session.retained_inactive_default_pet_slot,selected.value)
                else:
                    counts[2]+=1
                    self.assertIsNone(dec.native_index)
                if c["other_slot"] is not None:
                    self.assertEqual(state.session.ride_pet.source_pet_slot,c["other_slot"])
        self.assertEqual(counts,[11,20,26])

    def test_direct_first_vacant_prefix_evidence(self):
        j=checked_json(os.environ["PET_DIRECT_ENTRY_WITNESS"],DIRECT_TAIL_SHA256)
        for side in (0,1):
            for count in (1,5,9):
                with self.subTest(side=side,count=count):
                    c=j["cases"][f"occupied:2:{side}:{count}"]
                    self.assertEqual(c["eax"],0)
                    d,_,_=fixture()
                    dec=decide_default_entry(d,observation=PetEntryObservation(d.persistent.pets[PetSlot(2)],1,False,2),
                          record=EntryRecordObservation(side,1,count))
                    self.assertEqual(dec.native_index,c["slots_after"][side].index(2))

    def test_failure_and_stale_evidence_are_atomic(self):
        d,req,enemy=fixture()
        selected=d.persistent.default_pet_slot
        pet=d.persistent.pets[selected]
        obs=PetEntryObservation(pet,1,False,2)
        rec=EntryRecordObservation(0,1,0)
        with self.assertRaises(ValueError):
            start_default_entry_battle(d,req,enemies=(enemy,),base_slots={"player":0,"enemy:700:0":10},
                local_pet_position=0,observation=obs,record=rec)
        self.assertEqual(d.persistent.default_pet_slot,selected)
        bad=PetEntryObservation(pet,0,False,2)
        with self.assertRaises(ValueError):
            start_default_entry_battle(d,req,enemies=(),base_slots={"player":0},
                observation=bad,record=rec)
        self.assertEqual(d.persistent.default_pet_slot,selected)
        d.persistent.pets[selected]=replace(pet)
        with self.assertRaises(ValueError):
            decide_default_entry(d,observation=obs,record=rec)
        self.assertEqual(d.persistent.default_pet_slot,selected)

    def test_fail_closed_on_unverified_record_and_raw_identity(self):
        for args in ((False,1,0),(0,True,0),(0,1,2),(0,0,1),(2,1,0)):
            with self.subTest(args=args),self.assertRaises(ValueError):
                EntryRecordObservation(*args)
        d,_,_=fixture()
        p=d.persistent.pets[PetSlot(2)]
        for a in ((True,False,2),(1,0,2),(1,False,True)):
            with self.subTest(args=a),self.assertRaises(ValueError):
                PetEntryObservation(p,*a)
        with self.assertRaises(ValueError):
            decide_default_entry(d,observation=PetEntryObservation(p,1,False,3),
                                 record=EntryRecordObservation(0,1,0))

    def test_admitted_pet_executes_real_rounds_and_terminal_settlement(self):
        from tools.stoneage_battle_round_model import (
            BATTLE_COM_ATTACK,BATTLE_COM_WAIT,BattleCommand,BattleCombatProfile,OrdinaryAttackRolls,
        )
        from tools.stoneage_battle_state_model import resolve_persistent_ordinary_round,FINISHED,PLAYER_WIN
        from tools.stoneage_singleplayer_domain import PetGrowthState
        from tools.stoneage_singleplayer_runtime import SinglePlayerHistoricalRuntime
        from tools.stoneage_singleplayer_world import HistoricalWorldTopology,HistoricalMapDefinition

        d,req,enemy=fixture()
        slot=PetSlot(2)
        pet=replace(d.persistent.pets[slot],
            growth=PetGrowthState(4,0x12131516,1800,1900,2100,2200,0))
        d.persistent.pets[slot]=pet
        enemy=replace(enemy,hp=300,max_hp=300,attack=55,reward_exp=100)
        start=start_default_entry_battle(d,req,enemies=(enemy,),
            base_slots={"player":0,enemy.participant_id:10},local_pet_position=5,
            observation=PetEntryObservation(pet,1,False,2),record=EntryRecordObservation(0,1,0))
        state=start.state
        pid="pet:2"
        eid=enemy.participant_id
        ids=("player",pid,eid)
        profiles={i:BattleCombatProfile(fixed_dex=100,fixed_luck=0,earth=0,water=0,fire=0,wind=0) for i in ids}
        rolls=OrdinaryAttackRolls(dodge_roll_1_10000=10000,critical_roll_1_10000=10000,damage_roll=0)
        first=resolve_persistent_ordinary_round(state,
            commands={"player":BattleCommand(BATTLE_COM_WAIT),
                      pid:BattleCommand(BATTLE_COM_ATTACK,10),
                      eid:BattleCommand(BATTLE_COM_ATTACK,5)},
            initiative_random_subtracts={i:0 for i in ids},profiles=profiles,
            attack_rolls={pid:rolls,eid:rolls},defense_profile="newpower_70pct",
            tie_break_order=ids).after
        self.assertEqual(first.turn,1)
        self.assertGreater(first.hp_by_participant_id[eid],0)
        self.assertLess(first.hp_by_participant_id[eid],300)
        self.assertGreater(first.hp_by_participant_id[pid],0)
        self.assertLess(first.hp_by_participant_id[pid],60)
        self.assertEqual(d.persistent.pets[slot].state["hp"],60)
        pet_hp=first.hp_by_participant_id[pid]
        state=first
        for _ in range(12):
            if state.phase==FINISHED:
                break
            state=resolve_persistent_ordinary_round(state,
                commands={"player":BattleCommand(BATTLE_COM_ATTACK,10),
                          pid:BattleCommand(BATTLE_COM_WAIT),eid:BattleCommand(BATTLE_COM_WAIT)},
                initiative_random_subtracts={i:0 for i in ids},profiles=profiles,
                attack_rolls={"player":rolls},defense_profile="newpower_70pct",
                tie_break_order=ids).after
        self.assertEqual(state.phase,FINISHED)
        self.assertEqual(state.result,PLAYER_WIN)
        self.assertGreater(state.turn,1)
        self.assertEqual(state.hp_by_participant_id[pid],pet_hp)
        runtime=SinglePlayerHistoricalRuntime(d,HistoricalWorldTopology(
            maps={2000:HistoricalMapDefinition(2000,30,30)}))
        result=runtime.finish_persistent_battle_without_level_crossing(state)
        self.assertEqual(result.result,PLAYER_WIN)
        self.assertEqual(d.persistent.pets[slot].state["hp"],pet_hp)
        self.assertEqual(d.persistent.default_pet_slot,slot)
        self.assertEqual(d.persistent.character.fields["exp"],state.pending_exp_by_participant_id["player"])
        self.assertGreater(d.persistent.character.fields["exp"],0)
        with self.assertRaisesRegex(ValueError,"already settled"):
            runtime.finish_persistent_battle_without_level_crossing(state)

    def test_coordinator_entry_round_settlement_and_save_restore(self):
        from test_stoneage_local_runtime_session_coordinator import (
            _FakeStack, _battle_player_state, ROOT,
        )
        from tools.stoneage_local_runtime_core import (
            LocalRuntimeSessionState, load_runtime_bootstrap_file,
        )
        from tools.stoneage_local_runtime_session_coordinator import (
            LocalRuntimeSessionCoordinator, InMemoryLocalPersistenceStore,
        )
        from tools.stoneage_singleplayer_persistence import (
            decode_persistent_state, encode_persistent_state,
        )
        from tools.stoneage_enemy_spawn_model import EnemyBirthRolls
        from tools.stoneage_battle_round_model import (
            BATTLE_COM_ATTACK,BATTLE_COM_WAIT,BattleCommand,BattleCombatProfile,OrdinaryAttackRolls,
        )
        profile=load_runtime_bootstrap_file(ROOT/"game"/"RUNTIME-BOOTSTRAP-RECOVERED25-R1.json")
        for label,side_state,prefix,field10,expected,owned in (
            ("admitted",1,0,1,2,True),
            ("rejected_state",0,0,1,2,True),
            ("rejected_full",1,10,1,2,True),
            ("filtered",1,0,0,None,True),
            ("unselected",1,0,1,None,False),
        ):
            with self.subTest(label=label):
                stack=_FakeStack(profile)
                coordinator=LocalRuntimeSessionCoordinator(stack=stack,persistence=InMemoryLocalPersistenceStore())
                player=_battle_player_state()
                slot=PetSlot(2)
                if owned:
                    player.pets[slot]=actor(2)
                player.default_pet_slot=slot if owned else None
                session=LocalRuntimeSessionState(
                    contract_id=profile.contract_id,world_profile=profile.runtime_world_profile,
                    hometown_ordinal=1,player_position=MapPosition(1,0,0),
                    player_state=player,world_flags=frozenset({"entry-test"}))
                before=encode_persistent_state(player)
                group=stack.request_encounter_group(session,group_roll=0)
                obs=PetEntryObservation(player.pets[slot],field10,False,2) if owned else None
                args=dict(entry_count_roll=1,selection_rolls=(0,),birth_rolls=(EnemyBirthRolls(
                    level_roll=1,birth_offsets=(0,0,0,0),
                    spawn_allocation_rolls=(0,1,2,3,0,1,2,3,0,1)),),
                    player_position=0,enemy_positions=(10,),
                    local_pet_position=5 if label=="admitted" else None,
                    observation=obs,record=EntryRecordObservation(0,side_state,prefix))
                # A failed placement must not mutate the authoritative snapshot.
                with self.assertRaises(ValueError):
                    start_coordinated_default_entry(coordinator,session,group,**(args|{"enemy_positions":()}))
                self.assertEqual(encode_persistent_state(player),before)
                start=start_coordinated_default_entry(coordinator,session,group,**args)
                context=start.context
                state=context.persistent_battle_state
                self.assertEqual(len(state.session.allied_pets),int(label=="admitted"))
                self.assertEqual(state.default_pet_slot,2 if label=="admitted" else None)
                self.assertEqual(state.session.retained_inactive_default_pet_slot,
                                 2 if label.startswith("rejected") else None)
                working=decode_persistent_state(context.working_persistent_state_payload)
                self.assertEqual(working.default_pet_slot,None if expected is None else PetSlot(expected))
                self.assertEqual(context.persistent_state_payload,before)
                eid=context.battle.enemies[0].participant_id
                ids=tuple(state.slots)
                profiles={i:BattleCombatProfile(fixed_dex=100,fixed_luck=0,earth=0,water=0,fire=0,wind=0) for i in ids}
                rolls=OrdinaryAttackRolls(dodge_roll_1_10000=10000,critical_roll_1_10000=10000,
                                          damage_roll=0,minimum_damage_roll_0_1=1)
                for _ in range(40):
                    if context.persistent_battle_state.phase=="finished":
                        break
                    commands={i:BattleCommand(BATTLE_COM_WAIT) for i in ids}
                    commands["player"]=BattleCommand(BATTLE_COM_ATTACK,10)
                    context,_result=coordinator.resolve_persistent_attack_wait_round(
                        context,commands=commands,initiative_random_subtracts={i:0 for i in ids},
                        profiles=profiles,attack_rolls={"player":rolls},
                        defense_profile="newpower_70pct",tie_break_order=ids)
                self.assertEqual(context.persistent_battle_state.result,"victory")
                settled=coordinator.settle_persistent_group_battle_without_level_crossing(context)
                self.assertEqual(settled.player_state.default_pet_slot,None if expected is None else PetSlot(expected))
                self.assertEqual(settled.player_state.character.fields["exp"],100)
                self.assertEqual(encode_persistent_state(player),before)
                coordinator.save_game(label,settled)
                restored=coordinator.continue_game(label)
                self.assertEqual(encode_persistent_state(restored.player_state),
                                 encode_persistent_state(settled.player_state))
                self.assertEqual(restored.world_flags,session.world_flags)
                self.assertEqual(restored.player_position,session.player_position)
                # Retry with a fresh admissible record after save/restore.
                # Rejections retain selection; filtered and unselected do not.
                next_group=stack.request_encounter_group(restored,group_roll=0)
                next_selected=restored.player_state.default_pet_slot
                next_obs=(None if next_selected is None else PetEntryObservation(
                    restored.player_state.pets[next_selected],1,False,2))
                next_start=start_coordinated_default_entry(
                    coordinator,restored,next_group,**(args|{
                        "observation":next_obs,"record":EntryRecordObservation(0,1,0),
                        "local_pet_position":5 if next_selected is not None else None}))
                self.assertEqual(len(next_start.context.battle.allied_pets),
                                 int(expected is not None))
                self.assertEqual(next_start.context.persistent_battle_state.default_pet_slot,expected)

    def test_invalid_missing_selection_is_rejected_by_persistence_and_coordinator(self):
        from test_stoneage_local_runtime_session_coordinator import _FakeStack,_battle_player_state,ROOT
        from tools.stoneage_local_runtime_core import LocalRuntimeSessionState,load_runtime_bootstrap_file
        from tools.stoneage_local_runtime_session_coordinator import LocalRuntimeSessionCoordinator,InMemoryLocalPersistenceStore
        from tools.stoneage_singleplayer_persistence import encode_persistent_state
        from tools.stoneage_enemy_spawn_model import EnemyBirthRolls
        profile=load_runtime_bootstrap_file(ROOT/"game"/"RUNTIME-BOOTSTRAP-RECOVERED25-R1.json")
        stack=_FakeStack(profile)
        coordinator=LocalRuntimeSessionCoordinator(stack=stack,persistence=InMemoryLocalPersistenceStore())
        player=_battle_player_state()
        slot=PetSlot(2)
        player.pets.pop(slot,None)
        player.default_pet_slot=slot
        session=LocalRuntimeSessionState(
            contract_id=profile.contract_id,world_profile=profile.runtime_world_profile,
            hometown_ordinal=1,player_position=MapPosition(1,0,0),
            player_state=player,world_flags=frozenset())
        with self.assertRaisesRegex(ValueError,"default pet slot must reference an owned pet"):
            encode_persistent_state(player)
        decision=decide_default_entry(SinglePlayerHistoricalDomain(persistent=player))
        self.assertEqual(decision.reason,"missing")
        self.assertIsNone(decision.selected_after)
        group=stack.request_encounter_group(session,group_roll=0)
        with self.assertRaisesRegex(ValueError,"default pet slot must reference an owned pet"):
            start_coordinated_default_entry(coordinator,session,group,
                entry_count_roll=1,selection_rolls=(0,),birth_rolls=(EnemyBirthRolls(
                    level_roll=1,birth_offsets=(0,0,0,0),
                    spawn_allocation_rolls=(0,1,2,3,0,1,2,3,0,1)),),
                player_position=0,enemy_positions=(10,),record=EntryRecordObservation(0,1,0))
        self.assertEqual(player.default_pet_slot,slot)
        self.assertNotIn(slot,player.pets)

if __name__=="__main__":
    unittest.main()
