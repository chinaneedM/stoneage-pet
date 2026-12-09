"""PET-owned adapter to the actual local occupancy and save coordinator.

The shared coordinator remains authoritative for collision, map bounds and
persistence. The follower state is transient and kept by this adapter; callers
must not bypass it with the roster-only session while a follower exists.
Object allocation, placement coordinates and overability remain explicit
inputs, not a claim of original engine allocation/collision rules.
"""
from dataclasses import dataclass, replace
from tools.pet_recovered25_follow_session import (
    FollowSession, Placement, follow_step_target, pickup_follower, use_follow_item,
)
from tools.stoneage_local_runtime_session_coordinator import LocalRuntimeSessionCoordinator
from tools.stoneage_runtime_occupancy_registry import LiveRuntimeObject
from tools.stoneage_map_collision_model import CHARACTER
from tools.stoneage_runtime_dynamic_occupancy import resolve_runtime_collision_with_occupancy

PREFIX = "pet-follow:"
PROVENANCE = "recovered25:bounded-local-follow-placement"


def _key(placement):
    return PREFIX + str(placement.object_id.value)


@dataclass(frozen=True)
class FollowWalkResult:
    owner_walk: object
    follower_status: str
    follower_target: object = None
    collision: object = None
    counter_after: int | None = None
    recalled: bool = False


class FollowCoordinator:
    """One bounded local session, with explicit unresolved lifecycle guards."""

    def __init__(self, coordinator, session, owner):
        if not isinstance(coordinator, LocalRuntimeSessionCoordinator):
            raise TypeError("actual local runtime coordinator required")
        coordinator._validate_session(session)
        self.coordinator = coordinator
        self._state = FollowSession(session, owner, {})
        self._object = None
        self._check()

    @property
    def state(self):
        return self._state

    def _check(self):
        registry = self.coordinator.occupancy_registry
        actual = {k:v for k,v in registry.objects.items() if k.startswith(PREFIX)}
        expected = {} if self._object is None else {self._object.object_id:self._object}
        if actual != expected:
            raise ValueError("follower occupancy mismatch; no ownership mutation")
        if (self._state.follower is None) != (self._object is None):
            raise ValueError("follower state mismatch")
        if self._object is not None:
            p = self._state.follower.placement
            if self._object.object_id != _key(p) or self._object.position != p.position:
                raise ValueError("follower placement mismatch")
        self.coordinator._validate_session(self._state.session)
        self.coordinator._validate_occupancy_registry(registry)

    def use_item(self, *, item_slot, target_slot, battle, loyalty, placement, overable, battle_work0=0):
        self._check()
        if type(overable) is not bool:
            raise TypeError("explicit overability boolean required")
        if placement is not None and not isinstance(placement, Placement):
            raise TypeError("explicit placement required")
        new, decision = use_follow_item(self._state, item_slot=item_slot,
            target_slot=target_slot, battle=battle, loyalty=loyalty, placement=placement,
            battle_work0=battle_work0)
        if new is self._state:
            return decision
        registry = self.coordinator.occupancy_registry
        if not self.coordinator.topology.is_valid_position(placement.position):
            raise ValueError("follower placement outside topology")
        if _key(placement) in registry.objects:
            raise ValueError("follower object ID collision")
        obj = LiveRuntimeObject(_key(placement), CHARACTER, placement.position,
                                overable, PROVENANCE)
        registry.upsert(obj)
        self._state = new
        self._object = obj
        self._check()
        return decision

    def pickup(self):
        self._check()
        new, success = pickup_follower(self._state)
        if not success:
            return False
        # No unrelated object changes or synthetic state reseeding.
        removed = self.coordinator.occupancy_registry.remove(self._object.object_id)
        if removed != self._object:
            raise ValueError("follower removal mismatch")
        self._object = None
        # The coordinator owns only its transient follower links. Vacated
        # empty cells are not live objects and must not accumulate in memory.
        self._state = replace(new,tile_objects={p:ids for p,ids in new.tile_objects.items() if ids})
        self._check()
        return True

    def walk(self, *, destination, map_objmove_ok=True):
        """Ordinary local movement now uses the qualified follower path.

        Keep the existing LocalRuntimeWalkResult API, but return the committed
        session including any automatic pickup. The detailed follower outcome
        is available through walk_with_follower. Bounded source-backed player
        warp success relocates the follower to the same destination.
        """
        result=self.walk_with_follower(destination=destination,map_objmove_ok=map_objmove_ok)
        return replace(result.owner_walk,session=self._state.session)

    def walk_with_follower(self, *, destination, map_objmove_ok=True,
                           follower_map_objmove_ok=True, allow_warp=True):
        """Bounded local direct-owner step; separate from original caller execution.

        Same-floor ordinary motion and bounded successful player warp.
        Shared collision/router and transient occupancy remain authoritative;
        active persistence and unresolved pet-only warp cells stay locked.
        Original field86 placement and manual pickup resets are source-backed
        by PR #573. No party path inferred; active persistence remains separate.
        """
        self._check()
        if any(type(v) is not bool for v in (map_objmove_ok,follower_map_objmove_ok,allow_warp)):
            raise TypeError("explicit map move outcomes required")
        state=self._state
        owner_walk=self.coordinator.walk_one_cell_with_runtime_collision(
            state.session,destination=destination,map_objmove_ok=map_objmove_ok)
        f=state.follower
        if f is None:
            self._state=replace(state,session=owner_walk.session)
            self._check()
            return FollowWalkResult(replace(owner_walk,session=self._state.session),"absent")
        if not owner_walk.resolution.moved:
            return FollowWalkResult(replace(owner_walk,session=self._state.session),"owner_blocked",counter_after=f.walk_count)
        pos=owner_walk.session.player_position
        if owner_walk.resolution.warp_triggered:
            if not allow_warp:
                raise ValueError("active follower warp not source-qualified")
            # Original recursive guard, relocation and full pet warp return
            # are qualified. The owner call is a separate local composition.
            # Failed relocation refuses the entire local transaction rather
            # than projecting original partial-failure semantics.
            return self._follow_warp(state,owner_walk,
                       follower_map_objmove_ok=follower_map_objmove_ok)
        if pos!=destination or pos.floor_id!=f.placement.position.floor_id:
            raise ValueError("active follower warp not source-qualified")
        new=replace(state,session=owner_walk.session)
        origin=f.placement.position
        target=follow_step_target(origin,pos)
        if target is None:
            self._state=new
            self._check()
            return FollowWalkResult(replace(owner_walk,session=self._state.session),"adjacent",counter_after=f.walk_count)
        topo=self.coordinator.topology
        if not topo.is_valid_position(target):
            self._state=new
            self._check()
            return FollowWalkResult(replace(owner_walk,session=self._state.session),"follower_bounds",target,counter_after=f.walk_count)
        if topo.active_warp_at(target) is not None:
            raise ValueError("follower warp-cell behavior not source-qualified")
        reg=self.coordinator.occupancy_registry
        old_obj=self._object
        query=reg.query(target)
        layered=resolve_runtime_collision_with_occupancy(
            router=self.coordinator.stack.collision_router,origin=origin,
            destination=target,destination_occupants=query.occupants)
        if not layered.decision.allowed or not follower_map_objmove_ok:
            self._state=new
            self._check()
            return FollowWalkResult(replace(owner_walk,session=self._state.session),"follower_blocked",target,
                                    layered.decision,f.walk_count)
        oid=f.placement.object_id
        tiles=dict(state.tile_objects)
        remaining=tuple(v for v in tiles[origin] if v!=oid)
        if remaining:tiles[origin]=remaining
        else:del tiles[origin]
        tiles[target]=tiles.get(target,())+(oid,)
        count=f.walk_count+1
        threshold=count>1000
        new=replace(new,tile_objects=tiles,follower=replace(f,
                    placement=replace(f.placement,position=target),
                    walk_count=0 if threshold else count))
        recalled=False
        if threshold:
            new,recalled=pickup_follower(new)
            if recalled:
                new=replace(new,tile_objects={p:ids for p,ids in new.tile_objects.items() if ids})
        # Compute and validate the value projection before mutating the registry.
        self.coordinator._validate_session(new.session)
        try:
            if recalled:
                if reg.remove(old_obj.object_id)!=old_obj:
                    raise ValueError("follower removal mismatch")
                self._object=None
            else:
                self._object=reg.move(old_obj.object_id,target)
            self._state=new
            self._check()
        except Exception:
            reg.upsert(old_obj)
            self._object=old_obj
            self._state=state
            raise
        return FollowWalkResult(replace(owner_walk,session=self._state.session),
                    "recalled" if recalled else "recall_refused" if threshold else "moved",
                    target,layered.decision,0 if threshold else count,recalled)

    def _follow_warp(self, state, owner_walk, *, follower_map_objmove_ok):
        """Bounded source-backed success projection, not original failure behavior.

        The native recursive warp forwards the same final floor/x/y, not an
        ordinary follower step. Original map relocation preserves field86 and
        unrelated objects even on occupied destinations. Shared owner entry
        collision stays authoritative; no ordinary collision at warp landing.
        """
        resolution=owner_walk.resolution
        f=state.follower
        origin=f.placement.position
        target=owner_walk.session.player_position
        topo=self.coordinator.topology
        edge=topo.active_warp_at(resolution.entered_position)
        if (not resolution.moved or not resolution.warp_triggered or edge is None
                or edge.destination!=target or resolution.final_position!=target
                or not topo.is_valid_position(target) or not topo.is_valid_position(origin)
                or origin.floor_id!=state.session.player_position.floor_id
                or resolution.map_objmove_ok is not True or not follower_map_objmove_ok):
            raise ValueError("follower warp relocation refused; no state committed")
        oid=f.placement.object_id
        tiles=dict(state.tile_objects)
        remaining=tuple(v for v in tiles[origin] if v!=oid)
        if remaining:tiles[origin]=remaining
        else:del tiles[origin]
        tiles[target]=tiles.get(target,())+(oid,)
        new=replace(state,session=owner_walk.session,tile_objects=tiles,
                    follower=replace(f,placement=replace(f.placement,position=target)))
        self.coordinator._validate_session(new.session)
        reg=self.coordinator.occupancy_registry;old=self._object
        try:
            self._object=reg.move(old.object_id,target)
            self._state=new
            self._check()
        except Exception:
            reg.upsert(old);self._object=old;self._state=state
            raise
        return FollowWalkResult(replace(owner_walk,session=new.session),"warped",
                                target,None,f.walk_count,False)

    def save(self, key):
        self._check()
        self.coordinator.save_game(key, self._state.session_for_save())

    def prepare_logout(self, key, *, save):
        """Collect an owned follower, optionally persist the complete local state.

        Only normal bound pickup is supported. A failed pickup refuses logout
        preparation rather than serializing an incomplete roster; this is a
        local safety boundary, not the original mismatch behavior. Save errors
        propagate; a collected pet stays owned in memory for a retry. Does not
        close the session, remove the player, or claim original disk semantics.
        """
        if type(save) is not bool:
            raise TypeError("explicit local save boolean required")
        if save and (not isinstance(key, str) or not key.strip()):
            raise ValueError("non-empty local save key required")
        self._check()
        collected = self._state.follower is not None
        if collected and not self.pickup():
            raise ValueError("follower pickup failed; refuse incomplete logout")
        if save:
            self.save(key)
        return {"collected": collected, "saved": save}

    @classmethod
    def continue_game(cls, coordinator, key, owner):
        # Use a freshly constructed coordinator at the caller's session boundary.
        # An orphaned follower registry entry is rejected on construction.
        return cls(coordinator, coordinator.continue_game(key), owner)
