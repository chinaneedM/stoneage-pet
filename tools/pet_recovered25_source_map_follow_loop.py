"""Join source-derived starter to real recovered map collision and local follow.

The existing new-game approach walks into source floor 100 before placement.
The follow item is an explicit controlled inventory grant and placement and
overability are supplied; no original item acquisition or placement target
algorithm inferred. Both owner and pet use the existing recovered server
collision router and live occupancy. No active follower warp or encounter
during this bounded same-floor command sequence.
"""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from types import MappingProxyType
import json

from tools.pet_recovered25_follow_coordinator import FollowCoordinator,PREFIX
from tools.pet_recovered25_follow_session import Owner,Placement,follow_step_target
from tools.pet_recovered25_rebirth_shared_session import read_owned_pet_loyalty
from tools.stoneage_singleplayer_domain import InventoryItem,InventorySlot,ItemTemplateId,MapPosition,PetSlot,RuntimeObjectId
from tools.stoneage_local_runtime_session_coordinator import LocalRuntimeSessionCoordinator
from tools.stoneage_local_runtime_core import encode_local_runtime_session
from tools.stoneage_runtime_dynamic_occupancy import resolve_runtime_collision_with_occupancy

ROOT=Path(__file__).resolve().parents[1]
PROVIDER="RECOVERED25_SERVER_COLLISION"
DIRECTIONS=((1,0),(0,1),(-1,0),(0,-1),(1,1),(-1,1),(-1,-1),(1,-1))


def exercise(coordinator,session,owner,templates,approach_steps,approach_warps):
    source=(ROOT/"evidence/source-screen/recovered25-native-follow-dispatch-placement-r1.json").read_bytes()
    report=json.loads(source)
    assert report["source_item_native_factory_used"] and report["item_id"]==19624
    assert report["instance_use_argument"]==80 and report["instance_use_callback_symbol"]=="ITEM_petFollow"
    start=session.player_position;topo=coordinator.topology;reg=coordinator.occupancy_registry
    assert start.floor_id==100 and approach_steps>0 and approach_warps>0
    router=coordinator.stack.collision_router
    assert router is not None
    initial_registry=dict(reg.objects)
    def pos_from(p,dx,dy):return MapPosition(p.floor_id,p.x+dx,p.y+dy)
    def legal(p,q):
        if p==q or not topo.is_valid_position(q) or topo.active_warp_at(q) is not None:return None
        layered=resolve_runtime_collision_with_occupancy(router=router,origin=p,destination=q,
                        destination_occupants=reg.query(q).occupants)
        if not layered.decision.allowed:return None
        if layered.static.route.provider_kind!=PROVIDER:return None
        return {"provider":layered.static.route.provider_kind,
                "evidence_class":layered.static.route.evidence_class,
                "semantic_profile":layered.static.route.semantic_profile}
    def search(o,f,steps):
        if len(steps)==3:return steps
        for dx,dy in DIRECTIONS:
            target=pos_from(o,dx,dy)
            if target==f:continue
            oc=legal(o,target)
            if not oc:continue
            ft=follow_step_target(f,target)
            if ft is None or ft==target:continue
            fc=legal(f,ft)
            if not fc:continue
            next_steps=steps+[(target,ft,oc,fc)]
            result=search(target,ft,next_steps)
            if result:return result
        return None
    selected=None
    for dx,dy in DIRECTIONS:
        f=pos_from(start,dx,dy)
        if reg.query(f).objects or legal(start,f) is None:continue
        steps=search(start,f,[])
        if steps:
            selected=f,steps;break
    assert selected is not None,"No actual collision-qualified 3-step follow path at source arrival"
    placement,steps=selected
    slot=PetSlot(0);item_slot=InventorySlot(0)
    assert item_slot not in session.player_state.inventory
    original=session.player_state.pets[slot]
    loyalty=read_owned_pet_loyalty(session,slot=slot,owner=owner,effective_charm=50,enemybase_runtime=templates)
    item=InventoryItem(item_slot,ItemTemplateId(19624),MappingProxyType({
        "source_row_sha256":report["source_line_sha256"],"use_argument":80,"use_callback":"ITEM_petFollow"}))
    items=dict(session.player_state.inventory);items[item_slot]=item
    prepared=replace(session,player_state=replace(session.player_state,inventory=items))
    coordinator.save_game("source-follow-before",session)
    old_save=coordinator.persistence.load("source-follow-before")
    a=FollowCoordinator(coordinator,prepared,Owner(owner["index"],owner["key"],owner["name"]))
    decision=a.use_item(item_slot=item_slot,target_slot=slot,battle=False,loyalty=loyalty,
                        placement=Placement(RuntimeObjectId(2),placement),overable=False)
    assert decision["reason"]=="drop_request_succeeded" and a.state.follower.actor==original
    observed=[]
    for n,(target,ft,oc,fc) in enumerate(steps,1):
        result=a.walk(destination=target)
        assert result.resolution.moved and not result.resolution.warp_triggered
        assert result.collision_provider_kind==PROVIDER and result.session==a.state.session
        assert a.state.follower.walk_count==n and a.state.follower.placement.position==ft
        assert a.state.follower.actor==original and a.state.tile_objects=={ft:(RuntimeObjectId(2),)}
        assert reg.objects[PREFIX+"2"].position==ft
        assert {k:v for k,v in reg.objects.items() if k!=PREFIX+"2"}==initial_registry
        observed.append({"owner":[target.floor_id,target.x,target.y],"pet":[ft.floor_id,ft.x,ft.y],
                         "owner_static":oc,"pet_static":fc,"counter":n})
    assert a.pickup() and a.state.follower is None and a.state.tile_objects=={}
    assert dict(reg.objects)==initial_registry
    assert a.state.session.player_state.pets[slot]==original
    assert a.state.session.player_state.inventory[item_slot]==item
    a.save("source-follow-after")
    fresh=FollowCoordinator.continue_game(LocalRuntimeSessionCoordinator(coordinator.stack,coordinator.persistence),
                                           "source-follow-after",a.state.owner)
    assert encode_local_runtime_session(fresh.state.session)==encode_local_runtime_session(a.state.session)
    assert fresh.state.session.player_state.pets[slot]==original
    assert fresh.state.session.player_state.inventory[item_slot]==item
    after_loyalty=read_owned_pet_loyalty(fresh.state.session,slot=slot,owner=owner,effective_charm=50,enemybase_runtime=templates)
    assert after_loyalty==loyalty and coordinator.persistence.load("source-follow-before")==old_save
    return {"schema":"stoneage.pet.recovered25.source_map_follow_loop.r1",
            "source_item_report_sha256":sha256(source).hexdigest(),"source_actor_template":original.template_id.value,
            "source_actor_variant":original.variant_id.value,"approach_steps_without_active_follower":approach_steps,
            "approach_warps_without_active_follower":approach_warps,"start":[start.floor_id,start.x,start.y],
            "placement":[placement.floor_id,placement.x,placement.y],"steps":observed,
            "original_source_collision_router_used":True,"controlled_static_collision":False,
            "controlled_item_grant_and_placement":True,"controlled_overability":True,
            "manual_pickup":True,"unchanged_growth_skills_owner_loyalty":True,"unchanged_item":True,
            "actual_save_reload":True,"original_save_untouched":True,"active_follower_warp_executed":False,
            "native_client_execution":False,"official_closures":0,"npc_locked":True}
