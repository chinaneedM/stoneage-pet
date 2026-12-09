"""Bounded recovered25 local follow/pickup transition candidate.

Reuses the shared PetActor/session and source-qualified item decision. External
placement (object ID, tile and success) is supplied, not a native allocator.
The selected-default clear on successful placement is qualified by the exact
native selector R2 and field23 placement matrix; no historical active-follow
save, item consumption, movement or logout execution is inferred.
"""
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Mapping

from tools.pet_recovered25_follow_item_model import ITEM_ID, follow_item_decision
from tools.stoneage_local_runtime_core import LocalRuntimeSessionState
from tools.stoneage_singleplayer_domain import (
    InventorySlot, MapPosition, PetActor, PetSlot, RuntimeObjectId,
)

OWNER_META = "recovered25_rebirth"


@dataclass(frozen=True)
class Owner:
    index: int
    key: str
    name: str

    def __post_init__(self):
        if type(self.index) is not int or self.index < 0:
            raise ValueError("explicit local owner index required")
        if any(not isinstance(s, str) or not s for s in (self.key, self.name)):
            raise ValueError("explicit local owner key and name required")


def _bound(pet, owner):
    meta = pet.state.get(OWNER_META)
    if (not isinstance(meta, Mapping)
            or meta.get("owner_key") != owner.key
            or meta.get("owner_name") != owner.name
            or ("owner_index" in meta and meta["owner_index"] != owner.index)):
        raise ValueError("unqualified or conflicting local pet owner binding")


@dataclass(frozen=True)
class Placement:
    object_id: RuntimeObjectId
    position: MapPosition

    def __post_init__(self):
        if not isinstance(self.object_id, RuntimeObjectId) or not isinstance(self.position, MapPosition):
            raise TypeError("explicit placement object and position required")


@dataclass(frozen=True)
class Follower:
    actor: PetActor
    placement: Placement
    # Recovered25 original field86: successful placement and pickup reset to
    # zero (native count lifecycle, PR #573). Keep transient; no active save.
    walk_count: int = 0

    def __post_init__(self):
        if type(self.walk_count) is not int or not 0 <= self.walk_count <= 1000:
            raise ValueError("bounded local follower count required")


def follow_step_target(origin, owner):
    """One-cell target derived from the accepted native direction matrix."""
    if not isinstance(origin, MapPosition) or not isinstance(owner, MapPosition):
        raise TypeError("explicit map positions required")
    if origin.floor_id != owner.floor_id:
        raise ValueError("cross-floor follow not qualified")
    def sign(v): return (v > 0) - (v < 0)
    dx,dy=owner.x-origin.x,owner.y-origin.y
    sx,sy=sign(dx-sign(dx)),sign(dy-sign(dy))
    if sx==sy==0:return None
    return MapPosition(origin.floor_id,origin.x+sx,origin.y+sy)


@dataclass(frozen=True)
class FollowSession:
    session: LocalRuntimeSessionState
    owner: Owner
    tile_objects: Mapping[MapPosition, tuple[RuntimeObjectId, ...]]
    follower: Follower | None = None

    def __post_init__(self):
        if not isinstance(self.session, LocalRuntimeSessionState) or self.session.world_profile != "recovered25":
            raise ValueError("recovered25 session required")
        if not isinstance(self.owner, Owner):
            raise TypeError("explicit local owner required")
        ps = self.session.player_state
        if ps.character is None or ps.character.fields.get("name") != self.owner.name:
            raise ValueError("local character owner name mismatch")
        if any(not isinstance(k, PetSlot) or not isinstance(v, PetActor) or k != v.slot for k, v in ps.pets.items()):
            raise ValueError("inconsistent local roster")
        if ps.default_pet_slot is not None and ps.default_pet_slot not in ps.pets:
            raise ValueError("default selection must refer to an owned roster pet")
        tiles = {pos: tuple(ids) for pos, ids in self.tile_objects.items()}
        if any(not isinstance(pos, MapPosition) for pos in tiles):
            raise TypeError("explicit map positions required")
        ids = [oid for chain in tiles.values() for oid in chain]
        if any(not isinstance(oid, RuntimeObjectId) for oid in ids) or len(ids) != len(set(ids)):
            raise ValueError("duplicate or invalid map object identity")
        if self.follower is not None:
            if not isinstance(self.follower, Follower):
                raise TypeError("invalid follower")
            f = self.follower
            _bound(f.actor, self.owner)
            if any(p is f.actor for p in ps.pets.values()):
                raise ValueError("same actor in roster and follower")
            if f.placement.object_id not in tiles.get(f.placement.position, ()):
                raise ValueError("follower map link missing")
        object.__setattr__(self, "tile_objects", MappingProxyType(tiles))

    def session_for_save(self):
        # Safety guard for this adapter only; NOT an original logout/save rule.
        # Do not hand an incomplete roster to the existing persistence encoder.
        if self.follower is not None:
            raise ValueError("active follower persistence not yet qualified; collect first")
        return self.session


def use_follow_item(state, *, item_slot, target_slot, battle, loyalty, placement, battle_work0=0):
    """Return (state, item decision). None placement is a controlled failure.

    Only item 19624 is admitted; the caller supplies map/allocator work.
    The original callback's controlled CHAR_CHECKJOINENEMY result (battle)
    is distinct from the native placement work0 gate (battle_work0).
    The joined original seven-case report observed no consumption, including
    two successful placements. Other items and versions are not inferred.
    Nonzero work0 is the local projection of the native placement gate;
    the joined report specifically exercises work0=1.
    """
    if not isinstance(state, FollowSession):
        raise TypeError("FollowSession required")
    if not isinstance(item_slot, InventorySlot) or not isinstance(target_slot, PetSlot):
        raise TypeError("explicit local slots required")
    if placement is not None and not isinstance(placement, Placement):
        raise TypeError("explicit placement or None required")
    if type(battle_work0) is not int or not -(1<<31) <= battle_work0 < (1<<31):
        raise ValueError("signed placement battle work0 required")
    ps = state.session.player_state
    item = ps.inventory.get(item_slot)
    if item is not None and item.template_id.value != ITEM_ID:
        raise ValueError("item not source-qualified for this adapter")
    pet = ps.pets.get(target_slot)
    decision = follow_item_decision(existing="valid" if state.follower else "absent",
                                    battle=battle, target_valid=pet is not None,
                                    item_valid=item is not None,
                                    level=pet.state.get("level") if pet is not None else 0,
                                    loyalty=loyalty, target_slot=target_slot.value,
                                    drop_result=placement is not None and battle_work0==0)
    # Do not change the independent pure callback model or pretend to
    # execute its original code. Annotate the actual local placement gate.
    decision["placement_battle_work0"] = battle_work0
    decision["placement_blocked_by_battle_work"] = (
        battle_work0 != 0 and bool(decision["follow_requested_at_slots"]))
    if decision["reason"] != "drop_request_succeeded":
        return state, decision
    _bound(pet, state.owner)
    if placement.position.floor_id != state.session.player_position.floor_id:
        raise ValueError("cross-floor placement not source-qualified")
    if any(placement.object_id in ids for ids in state.tile_objects.values()):
        raise ValueError("placement object identity already linked")
    pets = dict(ps.pets)
    actor = pets.pop(target_slot)
    tiles = dict(state.tile_objects)
    tiles[placement.position] = tiles.get(placement.position, ()) + (placement.object_id,)
    # Exact PET_SelectBattleEntryPet establishes numeric field23 as the
    # selected battle roster slot; PET_dropPetFollow resets it only on a
    # successful placement of that slot. Do not infer notification delivery.
    selected = None if ps.default_pet_slot == target_slot else ps.default_pet_slot
    session = replace(state.session, player_state=replace(ps, pets=pets,
                                                           default_pet_slot=selected))
    return replace(state, session=session, tile_objects=tiles,
                   follower=Follower(actor, placement)), decision


def pickup_follower(state):
    """Return (state, success) for the bound, implicit pickup path only."""
    if not isinstance(state, FollowSession):
        raise TypeError("FollowSession required")
    if state.follower is None:
        return state, False
    f = state.follower
    _bound(f.actor, state.owner)
    ps = state.session.player_state
    free = next((PetSlot(i) for i in range(5) if PetSlot(i) not in ps.pets), None)
    if free is None:
        return state, False
    pets = dict(ps.pets)
    pets[free] = replace(f.actor, slot=free)
    tiles = dict(state.tile_objects)
    chain = tuple(oid for oid in tiles[f.placement.position] if oid != f.placement.object_id)
    tiles[f.placement.position] = chain
    session = replace(state.session, player_state=replace(ps, pets=pets))
    return replace(state, session=session, tile_objects=tiles, follower=None), True
