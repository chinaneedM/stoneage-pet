"""Attach native-proven initial rebirth identity only to ordinary capture.

Use the existing coordinator's successful-capture factory port. This is a
PET-owned adapter, not another capture algorithm, server account system, or
automatic migration of legacy/reward/fusion/transfer pets.
"""
from dataclasses import replace
from types import MappingProxyType

from tools.pet_recovered25_rebirth_shared_session import META
from tools.stoneage_singleplayer_domain import PetActor, PetSlot


def wrap_ordinary_capture_factory(factory, *, world_profile, owner):
    """Wrap the coordinator's success-only factory; preserve the source pet.

    Owner values are supplied by the local runtime identity boundary. The
    numeric index is local metadata, not a claim of historical server index
    persistence. Reject pre-existing metadata rather than silently resetting
    a reused owned pet. Do not use for transfer or non-capture acquisition.
    """
    if world_profile != "recovered25":
        raise ValueError("recovered25 ordinary capture required")
    if not callable(factory):
        raise TypeError("capture factory must be callable")
    if (set(owner) != {"index", "key", "name"}
            or type(owner["index"]) is not int or owner["index"] < 0
            or any(not isinstance(owner[k], str) or not owner[k] for k in ("key", "name"))):
        raise ValueError("explicit local capture owner required")
    identity = {"count": 0, "owner_key": owner["key"],
                "owner_name": owner["name"], "owner_index": owner["index"]}

    def captured(target, slot):
        pet = factory(target, slot)
        if not isinstance(pet, PetActor) or pet.slot != PetSlot(slot):
            raise ValueError("capture factory returned inconsistent pet slot")
        if META in pet.state:
            raise ValueError("capture factory returned existing rebirth identity")
        if pet.growth is None:
            raise ValueError("capture factory must preserve individual growth")
        if (pet.variant_id.value != target.source_variant_id
                or pet.template_id.value != target.source_template_id):
            raise ValueError("capture factory returned different source identity")
        state = dict(pet.state)
        state[META] = dict(identity)
        return replace(pet, state=MappingProxyType(state))

    return captured
