"""Integrate actual source-derived starter actors with local follower commands.

Called only after original numeric birth/status/skill and local owner checks.
Use recovered topology bounds, but controlled static passability and an
explicit inventory grant based on the accepted native item row. No original
client art, historical map path, native item allocation or live server claim.
"""
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from types import MappingProxyType, SimpleNamespace

from tools.pet_recovered25_follow_coordinator import FollowCoordinator, PREFIX
from tools.pet_recovered25_follow_session import Owner, Placement
from tools.pet_recovered25_rebirth_shared_session import read_owned_pet_loyalty
from tools.stoneage_singleplayer_domain import InventoryItem, InventorySlot, ItemTemplateId, MapPosition, PetSlot, RuntimeObjectId
from tools.stoneage_local_runtime_core import encode_local_runtime_session
from tools.stoneage_local_runtime_session_coordinator import LocalRuntimeSessionCoordinator
from tools.stoneage_map_collision_model import CollisionDecision

ROOT=Path(__file__).resolve().parents[1]


def exercise_source_actor(coordinator, resumed, owner, templates, loyalty, index):
    path=ROOT/"evidence/source-screen/recovered25-native-follow-dispatch-placement-r1.json"
    raw=path.read_bytes()
    # The exact Git blob is checked in the workflow before this runs.
    report=json.loads(raw)
    assert report["source_item_native_factory_used"] and report["actual_placement_executed"]
    assert report["item_id"]==19624 and type(report["instance_use_argument"]) is int and report["instance_use_argument"]==80
    assert report["instance_use_callback_symbol"]=="ITEM_petFollow"
    assert all(report["cases"][k]["inventory_slot_before"]==report["cases"][k]["inventory_slot_after"]
               and not report["cases"][k]["item_pool_changed"] for k in ("empty","occupied"))
    item_slot=InventorySlot(0);pet_slot=PetSlot(0)
    assert item_slot not in resumed.player_state.inventory
    actor=resumed.player_state.pets[pet_slot]
    assert actor.state["level"]==1
    item=InventoryItem(item_slot,ItemTemplateId(report["item_id"]),MappingProxyType({
        "source_row_sha256":report["source_line_sha256"],"use_argument":report["instance_use_argument"],
        "use_callback":report["instance_use_callback_symbol"]}))
    items=dict(resumed.player_state.inventory);items[item_slot]=item
    start=replace(resumed,player_state=replace(resumed.player_state,inventory=items))
    pos=start.player_position;topology=coordinator.topology
    assert topology.is_valid_position(pos)
    # Find a short deterministic same-floor line in the actual topology;
    # the router below is explicit controlled passability, not original tiles.
    trail=None
    for dx,dy in ((1,0),(-1,0),(0,1),(0,-1),(1,1),(-1,-1),(1,-1),(-1,1)):
        candidate=[MapPosition(pos.floor_id,pos.x+i*dx,pos.y+i*dy) for i in (-1,0,1,2,3)]
        if all(topology.is_valid_position(p) and topology.active_warp_at(p) is None for p in candidate):
            trail=candidate;break
    assert trail is not None,("no controlled same-floor path at source start",pos)
    router=SimpleNamespace(routed_step_verdict=lambda **kw:SimpleNamespace(
        decision=CollisionDecision(True,"controlled_source_actor_loop"),
        route=SimpleNamespace(provider_kind="CONTROLLED_FIXTURE",evidence_class="CONTROLLED_FIXTURE",
            semantic_profile="CONTROLLED_FIXTURE",exact_recovered25_binary_proof=None)))
    stack=replace(coordinator.stack,collision_router=router)
    local=LocalRuntimeSessionCoordinator(stack,coordinator.persistence)
    key="source-starter-follow-"+str(index)
    a=FollowCoordinator(local,start,Owner(owner["index"],owner["key"],owner["name"]))
    original_file=coordinator.persistence.load("starter-"+str(index))
    decision=a.use_item(item_slot=item_slot,target_slot=pet_slot,battle=False,loyalty=loyalty,
        placement=Placement(RuntimeObjectId(2),trail[0]),overable=False)
    assert decision["reason"]=="drop_request_succeeded",decision
    assert a.state.follower.actor==actor and a.state.follower.walk_count==0
    assert not a.state.session.player_state.pets
    for i,dest in enumerate(trail[2:],1):
        step=a.walk(destination=dest)
        assert step.resolution.moved and step.session==a.state.session
        assert a.state.follower.walk_count==i and a.state.follower.actor==actor
        assert a.state.follower.placement.position==trail[i]
        assert local.occupancy_registry.objects[PREFIX+"2"].position==trail[i]
        assert a.state.session.player_state.inventory[item_slot]==item
    assert a.pickup()
    assert a.state.session.player_state.pets[pet_slot]==actor and not a.state.follower
    assert PREFIX+"2" not in local.occupancy_registry.objects
    a.save(key)
    fresh=FollowCoordinator.continue_game(LocalRuntimeSessionCoordinator(stack,coordinator.persistence),
                                           key,a.state.owner)
    assert encode_local_runtime_session(fresh.state.session)==encode_local_runtime_session(a.state.session)
    restored=fresh.state.session.player_state.pets[pet_slot]
    assert restored==actor and restored.growth==actor.growth and restored.skills==actor.skills
    assert fresh.state.session.player_state.inventory[item_slot]==item
    current=read_owned_pet_loyalty(fresh.state.session,slot=pet_slot,owner=owner,
        effective_charm=50,enemybase_runtime=templates)
    assert current==loyalty
    assert coordinator.persistence.load("starter-"+str(index))==original_file
    return dict(enemy=actor.variant_id.value,template=actor.template_id.value,
        source_item_id=report["item_id"],source_item_report_sha256=sha256(raw).hexdigest(),
        level=actor.state["level"],floor=pos.floor_id,
        start=[pos.x,pos.y],final=[trail[-1].x,trail[-1].y],
        successful_steps=3,manual_pickup=True,unchanged_growth_skill_status=True,
        unchanged_owner_loyalty=True,loyalty=current,unchanged_item=True,
        save_reload=True,original_starter_save_untouched=True,
        static_collision_controlled=True,original_map_tile_passability_not_claimed=True)
