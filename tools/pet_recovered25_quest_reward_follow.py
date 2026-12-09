"""Connect the source-gated reward projection directly to the follow adapter.

Controlled quest flags, allocator outcome, placement and overability remain
explicit. No new item insertion outside the existing completion projection,
no original event/NPC execution or active-state persistence claim.
"""
from hashlib import sha256
import json
from pathlib import Path

from tools.pet_recovered25_quest_grant_candidate import apply_completion_candidate, read_ordered_fixture_flags
from tools.pet_recovered25_follow_coordinator import FollowCoordinator, PREFIX
from tools.pet_recovered25_follow_session import Owner, Placement
from tools.pet_recovered25_rebirth_shared_session import read_owned_pet_loyalty
from tools.stoneage_singleplayer_domain import MapPosition, PetSlot, RuntimeObjectId
from tools.stoneage_local_runtime_session_coordinator import LocalRuntimeSessionCoordinator
from tools.stoneage_local_runtime_core import encode_local_runtime_session

ROOT=Path(__file__).resolve().parents[1]


def exercise(coordinator, ready, masters, owner, roll, witness, starter, calls):
    raw=(ROOT/"evidence/source-screen/recovered25-native-follow-dispatch-placement-r1.json").read_bytes()
    source=json.loads(raw)
    assert source["source_item_native_factory_used"] and source["actual_placement_executed"]
    assert source["item_id"]==19624 and type(source["instance_use_argument"]) is int and source["instance_use_argument"]==80
    assert source["instance_use_callback_symbol"]=="ITEM_petFollow"
    assert witness["numeric_commands"]=={"GetPet":1479,"GetItem":19624,"EndSetFlg":70}
    owner_ref=Owner(owner["index"],owner["key"],owner["name"])
    pos=ready.player_position
    candidates=[MapPosition(pos.floor_id,pos.x+dx,pos.y+dy) for dx,dy in ((1,0),(-1,0),(0,1),(0,-1))]
    placement=next(p for p in candidates if coordinator.topology.is_valid_position(p)
                   and coordinator.topology.active_warp_at(p) is None and not coordinator.occupancy_registry.query(p).objects)
    rows=[]
    for mode in (0,1):
        for outcome in (False,True):
            n=len(calls)
            after,pet,created,trace=apply_completion_candidate(ready,masters=masters,owner=owner,roll_factory=roll,
                         item_outcome=outcome,source_witness=witness,accept_mode=mode)
            assert calls[n:]==[1] and pet.template_id.value==718 and pet.slot==PetSlot(1)
            assert created is outcome and trace==(("set_end",70),)
            assert read_ordered_fixture_flags(after)==({4,69,70},{70})
            assert after.player_state.pets[PetSlot(0)]==starter
            items=[(k,v) for k,v in after.player_state.inventory.items() if v.template_id.value==19624]
            assert len(items)==int(outcome)
            local=LocalRuntimeSessionCoordinator(coordinator.stack,coordinator.persistence)
            follow=FollowCoordinator(local,after,owner_ref)
            registry=local.occupancy_registry; prior=dict(registry.objects)
            loyalty=read_owned_pet_loyalty(after,slot=pet.slot,owner=owner,effective_charm=50,enemybase_runtime=masters.templates)
            assert pet.state["level"]<=source["instance_use_argument"]
            key=f"reward-follow-{mode}-{int(outcome)}"
            local.save_game(key,after)
            old_save=local.persistence.load(key)
            if outcome:
                item_slot,item=items[0]
                assert item_slot.value in range(5,20)
                failed=follow.use_item(item_slot=item_slot,target_slot=pet.slot,battle=False,loyalty=loyalty,
                                       placement=None,overable=False)
                assert failed["reason"]=="drop_request_failed" and follow.state.session==after and dict(registry.objects)==prior
                result=follow.use_item(item_slot=item_slot,target_slot=pet.slot,battle=False,loyalty=loyalty,
                                      placement=Placement(RuntimeObjectId(2),placement),overable=False)
                assert result["reason"]=="drop_request_succeeded"
                assert follow.state.follower.actor==pet and follow.state.session.player_state.pets=={PetSlot(0):starter}
                assert registry.objects[PREFIX+"2"].position==placement
                assert follow.state.session.player_state.inventory[item_slot]==item
                try:
                    follow.save(key)
                except ValueError as exc:
                    assert "active follower persistence not yet qualified" in str(exc)
                else:raise AssertionError("active follower saved incomplete roster")
                assert local.persistence.load(key)==old_save
                assert follow.prepare_logout(key+"-collected",save=True)=={"collected":True,"saved":True}
                resumed=FollowCoordinator.continue_game(LocalRuntimeSessionCoordinator(local.stack,local.persistence),
                                                       key+"-collected",owner_ref).state.session
                assert encode_local_runtime_session(resumed)==encode_local_runtime_session(follow.state.session)
                assert resumed.player_state.pets[pet.slot]==pet and resumed.player_state.inventory[item_slot]==item
            else:
                from tools.stoneage_singleplayer_domain import InventorySlot
                empty=InventorySlot(5)
                assert empty not in after.player_state.inventory
                result=follow.use_item(item_slot=empty,target_slot=pet.slot,battle=False,loyalty=loyalty,
                                      placement=Placement(RuntimeObjectId(2),placement),overable=False)
                assert result["reason"]=="invalid_item" and follow.state.session==after and follow.state.follower is None
                resumed=local.continue_game(key)
                assert resumed==after
            assert dict(registry.objects)==prior and local.persistence.load(key)==old_save
            assert resumed.player_state.pets[PetSlot(0)]==starter
            assert read_owned_pet_loyalty(resumed,slot=pet.slot,owner=owner,effective_charm=50,enemybase_runtime=masters.templates)==loyalty
            assert read_ordered_fixture_flags(resumed)==({4,69,70},{70})
            n=len(calls)
            try:
                apply_completion_candidate(resumed,masters=masters,owner=owner,roll_factory=roll,item_outcome=True,
                                           source_witness=witness,accept_mode=mode)
            except ValueError as exc:
                assert str(exc)=="ordered source reward block not selected" and len(calls)==n
            else:raise AssertionError("reward repeated")
            rows.append({"mode":mode,"controlled_item_allocation":outcome,"reward_template":718,
                         "use_result":result["reason"],"placement_failure_atomic":outcome,
                         "active_save_refused":outcome,"collected_and_reloaded":outcome,
                         "starter_reward_loyalty_unchanged":True,"old_save_unchanged":True,
                         "repeat_reward_refused":True})
    return {"schema":"stoneage.pet.recovered25.quest_reward_follow.r1",
            "source_item_report_sha256":sha256(raw).hexdigest(),"source_quest_witness":witness,
            "cases":rows,"separate_item_grant_inserted":False,"controlled_flags_allocator_placement":True,
            "actual_native_quest_execution":False,"actual_native_item_allocation_in_local_replay":False,
            "active_follower_persistence_supported":False,"official_closures":0,"npc_locked":True}
