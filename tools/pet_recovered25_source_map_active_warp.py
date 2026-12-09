"""Test bounded public follower warp on recovered route and actual collision.

Controlled follow-item grant, placement and failure outcome only. No native
owner call, natural item acquisition, active save or original failure claim.
"""
from dataclasses import replace
from hashlib import sha256
from types import MappingProxyType
import json

from tools.pet_recovered25_source_map_follow_loop import ROOT, PROVIDER, DIRECTIONS
from tools.pet_recovered25_follow_coordinator import FollowCoordinator, PREFIX
from tools.pet_recovered25_follow_session import Owner, Placement
from tools.pet_recovered25_rebirth_shared_session import read_owned_pet_loyalty
from tools.stoneage_singleplayer_domain import InventoryItem, InventorySlot, ItemTemplateId, MapPosition, PetSlot, RuntimeObjectId
from tools.stoneage_local_runtime_session_coordinator import LocalRuntimeSessionCoordinator
from tools.stoneage_local_runtime_core import encode_local_runtime_session
from tools.stoneage_runtime_dynamic_occupancy import resolve_runtime_collision_with_occupancy


def exercise(coordinator, session, owner, templates, path):
    source=(ROOT/"evidence/source-screen/recovered25-native-follow-dispatch-placement-r1.json").read_bytes()
    item_source=json.loads(source)
    assert item_source["source_item_native_factory_used"] and item_source["item_id"]==19624
    assert item_source["instance_use_argument"]==80 and item_source["instance_use_callback_symbol"]=="ITEM_petFollow"
    topology=coordinator.topology
    registry=coordinator.occupancy_registry
    router=coordinator.stack.collision_router
    slot=PetSlot(0); item_slot=InventorySlot(0)
    actor=session.player_state.pets[slot]
    rows=[]; skipped=[]
    for index,(command,expected) in enumerate(path):
        origin=session.player_position
        planned=coordinator.walk_one_cell_with_runtime_collision(session,destination=command)
        assert planned.resolution.moved and planned.session.player_position==expected
        if expected.floor_id==origin.floor_id:
            session=planned.session
            continue
        edge=topology.active_warp_at(command)
        assert planned.resolution.warp_triggered and edge is not None and edge.destination==expected
        if planned.collision_provider_kind!=PROVIDER:
            skipped.append({"index":index,"reason":"non_server_collision_provider","provider":planned.collision_provider_kind})
            session=planned.session
            continue
        placement=None
        for dx,dy in DIRECTIONS:
            candidate=MapPosition(origin.floor_id,origin.x+dx,origin.y+dy)
            if candidate==command or not topology.is_valid_position(candidate) or topology.active_warp_at(candidate) is not None or registry.query(candidate).objects:
                continue
            check=resolve_runtime_collision_with_occupancy(router=router,origin=origin,destination=candidate,
                        destination_occupants=registry.query(candidate).occupants)
            if check.decision.allowed and check.static.route.provider_kind==PROVIDER:
                placement=candidate
                break
        if placement is None:
            skipped.append({"index":index,"reason":"no_qualified_adjacent_placement"})
            session=planned.session
            continue
        prior=dict(registry.objects)
        assert PREFIX+"2" not in prior
        loyalty=read_owned_pet_loyalty(session,slot=slot,owner=owner,effective_charm=50,enemybase_runtime=templates)
        inventory=dict(session.player_state.inventory)
        item=InventoryItem(item_slot,ItemTemplateId(19624),MappingProxyType({
            "source_row_sha256":item_source["source_line_sha256"],"use_argument":80,"use_callback":"ITEM_petFollow"}))
        assert item_slot not in inventory or inventory[item_slot]==item
        inventory[item_slot]=item
        prepared=replace(session,player_state=replace(session.player_state,inventory=inventory))
        before_key="source-warp-before-"+str(index)
        after_key="source-warp-after-"+str(index)
        coordinator.save_game(before_key,session)
        before_save=coordinator.persistence.load(before_key)
        follow=FollowCoordinator(coordinator,prepared,Owner(owner["index"],owner["key"],owner["name"]))
        decision=follow.use_item(item_slot=item_slot,target_slot=slot,battle=False,loyalty=loyalty,
                         placement=Placement(RuntimeObjectId(2),placement),overable=False)
        assert decision["reason"]=="drop_request_succeeded" and follow.state.follower.actor==actor
        original_state=follow.state; original_registry=dict(registry.objects)
        counter=original_state.follower.walk_count
        try:
            follow.walk_with_follower(destination=command,follower_map_objmove_ok=False)
        except ValueError as error:
            assert "follower warp relocation refused" in str(error)
        else:
            raise AssertionError("controlled relocation failure unexpectedly committed")
        assert follow.state==original_state and dict(registry.objects)==original_registry
        outcome=follow.walk(destination=command)
        assert outcome.resolution.warp_triggered and outcome.resolution.moved
        assert outcome.collision_provider_kind==PROVIDER
        assert outcome.session==follow.state.session and outcome.session.player_position==expected
        assert follow.state.follower.actor==actor and follow.state.follower.walk_count==counter
        assert follow.state.follower.placement.position==expected
        assert follow.state.tile_objects=={expected:(RuntimeObjectId(2),)}
        assert registry.objects[PREFIX+"2"].position==expected
        assert {k:v for k,v in registry.objects.items() if k!=PREFIX+"2"}==prior
        assert follow.prepare_logout(after_key,save=True)=={"collected":True,"saved":True}
        assert dict(registry.objects)==prior
        session=follow.state.session
        fresh=FollowCoordinator.continue_game(LocalRuntimeSessionCoordinator(coordinator.stack,coordinator.persistence),
                                                after_key,follow.state.owner)
        assert encode_local_runtime_session(fresh.state.session)==encode_local_runtime_session(session)
        assert fresh.state.session.player_state.pets[slot]==actor
        assert fresh.state.session.player_state.inventory[item_slot]==item
        assert read_owned_pet_loyalty(fresh.state.session,slot=slot,owner=owner,effective_charm=50,enemybase_runtime=templates)==loyalty
        assert coordinator.persistence.load(before_key)==before_save
        def xyz(pos): return [pos.floor_id,pos.x,pos.y]
        rows.append({"route_index":index,"origin":xyz(origin),"entry":xyz(command),"placement":xyz(placement),
            "destination":xyz(expected),"provider":outcome.collision_provider_kind,"counter_before":counter,
            "counter_after":counter,"controlled_failure_atomic":True,"unrelated_occupancy_unchanged":True,
            "actual_save_reload":True,"actor_item_loyalty_unchanged":True,"old_save_unchanged":True})
    assert rows, ("no source-collision-qualified active follower cross-floor route",skipped)
    return {"schema":"stoneage.pet.recovered25.source_map_active_warp.r1","source_item_report_sha256":sha256(source).hexdigest(),
        "route_steps":len(path),"cross_floor_cases":rows,"skipped_cross_floor":skipped,
        "controlled_item_grant_placement_overability":True,"controlled_failure_not_native_semantics":True,
        "native_owner_call_executed":False,"active_follower_save_supported":False,
        "official_closures":0,"npc_locked":True}
