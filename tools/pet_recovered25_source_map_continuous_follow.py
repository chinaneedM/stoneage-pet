"""Continuous local follower on the already qualified recovered map route.

One controlled grant and placement, no re-placement or synthetic collision.
Stop on unresolved route behavior; preserve exact first stop, not a false pass.
"""
from dataclasses import replace
from hashlib import sha256
import json
from types import MappingProxyType

from tools.pet_recovered25_source_map_follow_loop import ROOT, PROVIDER, DIRECTIONS
from tools.pet_recovered25_follow_coordinator import FollowCoordinator, PREFIX
from tools.pet_recovered25_follow_session import Owner, Placement
from tools.pet_recovered25_rebirth_shared_session import read_owned_pet_loyalty
from tools.stoneage_singleplayer_domain import InventoryItem, InventorySlot, ItemTemplateId, MapPosition, PetSlot, RuntimeObjectId
from tools.stoneage_local_runtime_session_coordinator import LocalRuntimeSessionCoordinator
from tools.stoneage_local_runtime_core import encode_local_runtime_session
from tools.stoneage_runtime_dynamic_occupancy import resolve_runtime_collision_with_occupancy


def xyz(p):
    return [p.floor_id, p.x, p.y]


def exercise(coordinator, session, owner, templates, path):
    raw = (ROOT / "evidence/source-screen/recovered25-native-follow-dispatch-placement-r1.json").read_bytes()
    src = json.loads(raw)
    assert src["source_item_native_factory_used"] and src["item_id"] == 19624
    assert src["instance_use_argument"] == 80 and src["instance_use_callback_symbol"] == "ITEM_petFollow"
    topo, reg, router = coordinator.topology, coordinator.occupancy_registry, coordinator.stack.collision_router
    slot, item_slot = PetSlot(0), InventorySlot(0)
    actor = session.player_state.pets[slot]
    prior = dict(reg.objects)
    assert PREFIX + "2" not in prior and item_slot not in session.player_state.inventory
    # Reuse the previously accepted route and first qualified pre-warp placement.
    start = None
    placement = None
    for index, (command, expected) in enumerate(path):
        origin = session.player_position
        step = coordinator.walk_one_cell_with_runtime_collision(session, destination=command)
        assert step.resolution.moved and step.session.player_position == expected
        if expected.floor_id != origin.floor_id and step.collision_provider_kind == PROVIDER:
            for dx, dy in DIRECTIONS:
                candidate = MapPosition(origin.floor_id, origin.x + dx, origin.y + dy)
                if candidate == command or not topo.is_valid_position(candidate) or topo.active_warp_at(candidate) is not None or reg.query(candidate).objects:
                    continue
                check = resolve_runtime_collision_with_occupancy(router=router, origin=origin,
                    destination=candidate, destination_occupants=reg.query(candidate).occupants)
                if check.decision.allowed and check.static.route.provider_kind == PROVIDER:
                    placement = candidate
                    break
            if placement is not None:
                start = index
                break
        session = step.session
    assert start is not None, "no qualified initial placement on recovered route"
    loyalty = read_owned_pet_loyalty(session, slot=slot, owner=owner, effective_charm=50, enemybase_runtime=templates)
    item = InventoryItem(item_slot, ItemTemplateId(19624), MappingProxyType({
        "source_row_sha256": src["source_line_sha256"], "use_argument": 80, "use_callback": "ITEM_petFollow"}))
    prepared = replace(session, player_state=replace(session.player_state, inventory={**session.player_state.inventory, item_slot: item}))
    coordinator.save_game("continuous-before", session)
    old = coordinator.persistence.load("continuous-before")
    follow = FollowCoordinator(coordinator, prepared, Owner(owner["index"], owner["key"], owner["name"]))
    result = follow.use_item(item_slot=item_slot, target_slot=slot, battle=False, loyalty=loyalty,
                             placement=Placement(RuntimeObjectId(2), placement), overable=False)
    assert result["reason"] == "drop_request_succeeded"
    rows, stop = [], None
    first_block = None
    blocked_reasons = {}
    for index in range(start, len(path)):
        command, expected = path[index]
        before, occupancy = follow.state, dict(reg.objects)
        assert before.follower is not None and before.follower.actor == actor
        counter = before.follower.walk_count
        preview = coordinator.walk_one_cell_with_runtime_collision(before.session, destination=command)
        assert follow.state == before and dict(reg.objects) == occupancy
        if not preview.resolution.moved or preview.collision_provider_kind != PROVIDER:
            stop = {"index": index,
                    "reason": "owner_blocked" if not preview.resolution.moved else "non_server_collision_provider",
                    "command": xyz(command), "owner": xyz(before.session.player_position),
                    "pet": xyz(before.follower.placement.position)}
            break
        assert preview.session.player_position == expected
        if preview.resolution.warp_triggered:
            try:
                follow.walk_with_follower(destination=command, follower_map_objmove_ok=False)
            except ValueError as exc:
                assert "follower warp relocation refused" in str(exc)
                assert follow.state == before and dict(reg.objects) == occupancy
            else:
                raise AssertionError("controlled warp failure committed")
        try:
            detail = follow.walk_with_follower(destination=command)
        except ValueError as exc:
            # Only a specifically documented unresolved projection is a bounded stop.
            if str(exc) not in ("follower warp-cell behavior not source-qualified",
                                "active follower warp not source-qualified"):
                raise
            assert follow.state == before and dict(reg.objects) == occupancy
            stop = {"index": index, "reason": str(exc), "command": xyz(command),
                    "owner": xyz(before.session.player_position), "pet": xyz(before.follower.placement.position)}
            break
        step = detail.owner_walk
        if not step.resolution.moved:
            assert follow.state == before and dict(reg.objects) == occupancy
            stop = {"index": index, "reason": detail.follower_status, "command": xyz(command),
                    "owner": xyz(before.session.player_position), "pet": xyz(before.follower.placement.position)}
            break
        assert follow.state.session.player_position == expected
        assert step.session == follow.state.session and follow.state.follower is not None
        f = follow.state.follower
        assert f.actor == actor and f.placement.object_id == RuntimeObjectId(2)
        assert reg.objects[PREFIX + "2"].position == f.placement.position
        assert follow.state.tile_objects == {f.placement.position: (RuntimeObjectId(2),)}
        assert {k: v for k, v in reg.objects.items() if k != PREFIX + "2"} == prior
        if detail.follower_status == "warped":
            assert f.placement.position == expected and f.walk_count == counter
        elif detail.follower_status == "moved":
            assert f.walk_count == counter + 1
        else:
            assert f.walk_count == counter
        if detail.follower_status == "follower_blocked":
            target = detail.follower_target
            origin = before.follower.placement.position
            check = resolve_runtime_collision_with_occupancy(router=router, origin=origin,
                    destination=target, destination_occupants=reg.query(target).occupants)
            assert not check.decision.allowed and check.decision == detail.collision
            reason = check.decision.reason
            blocked_reasons[reason] = blocked_reasons.get(reason, 0) + 1
            if first_block is None:
                neighbours = []
                for dx, dy in DIRECTIONS:
                    p = MapPosition(origin.floor_id, origin.x + dx, origin.y + dy)
                    if not topo.is_valid_position(p):
                        continue
                    q = reg.query(p)
                    v = resolve_runtime_collision_with_occupancy(router=router, origin=origin,
                            destination=p, destination_occupants=q.occupants)
                    neighbours.append({"position": xyz(p), "provider": v.static.route.provider_kind,
                        "static_allowed": v.static_allowed, "static_reason": v.static.decision.reason,
                        "dynamic_allowed": v.dynamic_allowed, "dynamic_reason": v.dynamic.reason,
                        "allowed": v.decision.allowed, "objects": list(q.object_ids),
                        "warp_cell": topo.active_warp_at(p) is not None})
                first_block = {"index": index, "origin": xyz(origin), "owner": xyz(expected),
                    "target": xyz(target), "static_allowed": check.static_allowed,
                    "static_reason": check.static.decision.reason, "dynamic_allowed": check.dynamic_allowed,
                    "dynamic_reason": check.dynamic.reason, "provider": check.static.route.provider_kind,
                    "objects": list(reg.query(target).object_ids), "neighbours": neighbours}
                assert follow.state.follower == before.follower and dict(reg.objects) == occupancy
        rows.append({"index": index, "owner": xyz(expected), "pet": xyz(f.placement.position),
                     "status": detail.follower_status, "provider": step.collision_provider_kind,
                     "counter": f.walk_count})
        assert step.collision_provider_kind == PROVIDER
    assert rows and rows[0]["status"] == "warped"
    assert follow.prepare_logout("continuous-after", save=True) == {"collected": True, "saved": True}
    assert dict(reg.objects) == prior
    fresh = FollowCoordinator.continue_game(LocalRuntimeSessionCoordinator(coordinator.stack, coordinator.persistence),
                                            "continuous-after", follow.state.owner)
    assert encode_local_runtime_session(fresh.state.session) == encode_local_runtime_session(follow.state.session)
    assert fresh.state.session.player_state.pets[slot] == actor
    assert fresh.state.session.player_state.inventory[item_slot] == item
    assert read_owned_pet_loyalty(fresh.state.session, slot=slot, owner=owner, effective_charm=50, enemybase_runtime=templates) == loyalty
    assert coordinator.persistence.load("continuous-before") == old
    return {"schema": "stoneage.pet.recovered25.source_map_continuous_follow.r2",
            "source_item_report_sha256": sha256(raw).hexdigest(), "route_steps": len(path),
            "start_index": start, "initial_placement": xyz(placement), "steps": rows, "stop": stop,
            "complete_route": stop is None and len(rows) == len(path) - start,
            "warp_count": sum(row["status"] == "warped" for row in rows),
            "first_block_diagnostic": first_block, "blocked_reasons": blocked_reasons,
            "normal_tracking_verified": stop is None and not blocked_reasons and not any(row["status"] == "follower_bounds" for row in rows),
            "controlled_grant_placement_overability": True, "single_placement": True,
            "actual_save_reload_after_collection": True, "original_save_unchanged": True,
            "native_owner_call_executed": False, "active_follower_save_supported": False,
            "official_closures": 0, "npc_locked": True}
