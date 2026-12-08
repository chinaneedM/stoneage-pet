"""Connect the bounded recovered25 rebirth transition to existing local sessions.

This is a version-scoped adapter, not the original dialogue, compliance setter,
EXP setter, RNG or commercial save. Explicit local owner and projection inputs
are mandatory; legacy saves missing rebirth metadata are not silently migrated.
The numbered-field transition stays owned by PET. Shared session and storage
types are imported from the existing governance repository.
"""
from dataclasses import replace
from types import MappingProxyType

from tools.pet_recovered25_loyalty_model import visible_loyalty
from tools.pet_recovered25_rebirth_offline_transition import ordinary_rebirth
from tools.stoneage_local_runtime_core import LocalRuntimeSessionState
from tools.stoneage_singleplayer_domain import PetGrowthState, PetSlot

META = "recovered25_rebirth"
EVENT_71 = "recovered25:event:71"
PROJECTION_FIELDS = {"max_hp", "attack", "defense", "quick", "exp", "max_exp"}


def read_pet_loyalty(session, *, slot, owner_level, effective_charm,
                     owner_transmigration, owner_valid, modai):
    """Project loyalty using the current owned pet and explicit owner inputs."""
    if (not isinstance(session, LocalRuntimeSessionState)
            or session.world_profile != "recovered25"):
        raise ValueError("recovered25 session required")
    pet = session.player_state.pets.get(slot)
    if pet is None or pet.slot != slot or pet.growth is None:
        raise ValueError("owned pet with persistent growth required")

    return visible_loyalty(
        owner_level=owner_level, effective_charm=effective_charm,
        pet_level=pet.state.get("level"), modai=modai,
        variable_ai=pet.growth.variable_ai, owner_valid=owner_valid,
        owner_transmigration=owner_transmigration,
    )


def resolve_owner_transmigration(character, supplied=None):
    """Read the local persistent player count, not a pet's rebirth count.

    Native recovered25 loyalty reads player int field 79. The existing
    descendant-supported player transition names its output 'transmigrations'.
    This local schema key is explicit; absence is not zero or a migration.
    An external value remains supported for old fixtures, but cannot conflict
    with an available local count. No historical save parsing is claimed.
    """
    fields = {} if character is None else character.fields
    if "transmigrations" in fields:
        count = fields["transmigrations"]
        if type(count) is not int or not 0 <= count < 2**31:
            raise ValueError("invalid persisted owner transmigrations")
        if supplied is not None and (type(supplied) is not int or supplied != count):
            raise ValueError("owner transmigration source mismatch")
        return count
    if type(supplied) is not int or not 0 <= supplied < 2**31:
        raise ValueError("explicit owner transmigration source required")
    return supplied


def read_owned_pet_loyalty(session, *, slot, owner, effective_charm,
                           enemybase_runtime, owner_transmigration=None):
    """Read current loyalty, never the historical capture-time observation.

    The current character level, pet level, individual VARIABLEAI and exact
    versioned template MODAI are consumed on every call. Effective charm and
    owner transmigration is read from explicit persistent state when available. This local
    owned-pet path rejects unbound or conflicting identities rather than
    assuming native server ownership of a legacy save.
    """
    from tools.stoneage_recovered25_enemybase_runtime import Recovered25EnemybaseRuntime
    if not isinstance(session, LocalRuntimeSessionState) or session.world_profile != "recovered25":
        raise ValueError("recovered25 session required")
    if not isinstance(enemybase_runtime, Recovered25EnemybaseRuntime):
        raise ValueError("recovered25 enemybase runtime required")
    if (set(owner) != {"index", "key", "name"}
            or type(owner["index"]) is not int or owner["index"] < 0
            or any(not isinstance(owner[k], str) or not owner[k] for k in ("key", "name"))):
        raise ValueError("explicit local owner required")
    if not isinstance(slot, PetSlot):
        raise TypeError("explicit PetSlot required")
    pet = session.player_state.pets.get(slot)
    if pet is None or pet.slot != slot or pet.growth is None:
        raise ValueError("owned pet with persistent growth required")
    meta = pet.state.get(META)
    if not isinstance(meta, dict) or any(
            meta.get(field) != owner[key] for field, key in (
                ("owner_key", "key"), ("owner_name", "name"), ("owner_index", "index"))):
        raise ValueError("persisted pet owner identity mismatch")
    character = session.player_state.character
    if character is None or "level" not in character.fields:
        raise ValueError("current owner level required")
    template = enemybase_runtime.templates.get(pet.template_id.value)
    if template is None or template.tempno != pet.template_id.value:
        raise ValueError("missing exact recovered25 target template")
    return read_pet_loyalty(
        session, slot=slot, owner_level=character.fields["level"],
        effective_charm=effective_charm,
        owner_transmigration=resolve_owner_transmigration(character, owner_transmigration),
        owner_valid=True, modai=template.ai)


def _validate_projection(projection):
    if (set(projection) != PROJECTION_FIELDS
            or any(type(v) is not int or v < 0 for v in projection.values())
            or projection["max_hp"] <= 0 or projection["max_exp"] <= 0
            or projection["exp"] > projection["max_exp"]):
        raise ValueError("explicit bounded external combat/EXP projection required")
    return dict(projection)


def apply_rebirth(session, *, owner, template_pet_id, initnum, projection,
                  offsets, destinations, reject_delete_slot=None,
                  reject_creation_index=False):
    """Return a new existing session, result, and controlled effect trace.

    The bounded caller domain is slot 0, level 130, ranks 0 through 5 and
    prior count 0 or 1. Outer dialogue eligibility remains unverified. Synthetic trace indexes are not runtime object IDs.
    The caller supplies external compliance/EXP projection results, not a
    purported recovered implementation of those callbacks.
    """
    if (not isinstance(session, LocalRuntimeSessionState)
            or session.world_profile != "recovered25"):
        raise ValueError("recovered25 session required")
    if (set(owner) != {"index", "key", "name"}
            or type(owner["index"]) is not int or owner["index"] < 0
            or any(not isinstance(owner[k], str) or not owner[k] for k in ("key", "name"))):
        raise ValueError("explicit local owner required")
    resolved = None if callable(projection) else _validate_projection(projection)

    def resolve_hp(internal):
        nonlocal resolved
        resolved = _validate_projection(projection(internal))
        return resolved["max_hp"]

    old = session.player_state
    raw = {"owner": dict(owner), "pets": {}, "inventory": {}, "event_calls": []}
    for slot, pet in old.pets.items():
        if pet.slot != slot or pet.growth is None:
            raise ValueError("missing or inconsistent persistent pet growth")
        meta = pet.state.get(META)
        if (not isinstance(meta, dict)
                or type(meta.get("count")) is not int or meta["count"] < 0
                or any(not isinstance(meta.get(k), str)
                       for k in ("owner_key", "owner_name"))):
            raise ValueError("missing explicit persisted rebirth identity")
        raw["pets"][str(slot.value)] = {
            "index": 11 + slot.value,
            "ints": {"53": pet.template_id.value, "61": pet.growth.alloc_point,
                     "65": pet.growth.pet_rank, "8": pet.state["level"],
                     "79": meta["count"]},
            "chars": {"3": meta["owner_key"], "4": meta["owner_name"]},
            "work": {},
        }
    for slot, item in old.inventory.items():
        if item.slot != slot:
            raise ValueError("inconsistent inventory slot")
        raw["inventory"][str(slot.value)] = item.template_id.value

    after, result, trace = ordinary_rebirth(
        raw, template_pet_id=template_pet_id, initnum=initnum,
        max_hp=resolve_hp if callable(projection) else resolved["max_hp"],
        offsets=offsets, destinations=destinations,
        reject_delete_slot=reject_delete_slot,
        reject_creation_index=reject_creation_index)
    pets = {slot: pet for slot, pet in old.pets.items()
            if str(slot.value) in after["pets"]}
    inventory = {slot: item for slot, item in old.inventory.items()
                 if str(slot.value) in after["inventory"]}
    flags = session.world_flags
    if result:
        slot = PetSlot(0)
        pet = pets[slot]
        written = after["pets"]["0"]
        fields = written["ints"]
        state = dict(pet.state)
        if resolved is None:
            raise AssertionError("successful creation lacks a resolved projection")
        state.update(resolved)
        state.update({"level": fields["8"], "hp": fields["10"],
                      "max_skill_slots": fields["23"]})
        # Nested state is already JSON-compatible in persistence r4. The
        # numbered fields 54/90 are kept raw rather than guessed into S:K.
        state[META] = {**state[META], "count": fields["79"],
                       "owner_key": written["chars"]["3"],
                       "owner_name": written["chars"]["4"],
                       "owner_index": written["work"]["83"],
                       "field_54": fields["54"], "field_90": fields["90"]}
        pets[slot] = replace(
            pet, state=MappingProxyType(state),
            growth=PetGrowthState(
                pet_rank=fields["65"], alloc_point=fields["61"],
                internal_vital=fields["13"], internal_strength=fields["14"],
                internal_toughness=fields["15"], internal_dexterity=fields["16"],
                variable_ai=pet.growth.variable_ai))
        if after["event_calls"] != [71]:
            raise AssertionError("unexpected recovered25 rebirth event")
        flags = flags | {EVENT_71}
    # Local persistence requires the default pet to reference an owned slot.
    # Clearing a deleted selection is an explicit modern adapter invariant,
    # not a recovered original CHAR setter behavior.
    default = old.default_pet_slot
    if default not in pets:
        default = None
    updated = replace(old, pets=pets, inventory=inventory, default_pet_slot=default)
    return replace(session, player_state=updated, world_flags=flags), result, trace
