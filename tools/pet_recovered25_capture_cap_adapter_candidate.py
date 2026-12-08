"""Bounded recovered25 ordinary capture settlement, after shared validation.

The existing success-only factory and shared coordinator still validate the
zero-initialized growth identity. Only the newly owned actor in the returned
working snapshot is eligible for the source-scoped initial adjustment (loaded-master PR392/393).
No write to the input context or disk is performed here.
"""
from dataclasses import replace

from tools.pet_recovered25_capture_cap_candidate import project_capture_settlement
from tools.pet_recovered25_capture_rebirth_factory import CAPTURE_LOYALTY
from tools.stoneage_singleplayer_domain import PetSlot
from tools.stoneage_singleplayer_persistence import (
    decode_persistent_state, encode_persistent_state,
)


def apply_initial_capture_cap(before, after, result):
    if before.world_profile != "recovered25" or after.world_profile != before.world_profile:
        raise ValueError("recovered25 ordinary capture only")
    if before.contract_id != after.contract_id:
        raise ValueError("capture context contract drift")
    prior = decode_persistent_state(before.working_persistent_state_payload
        if before.working_persistent_state_payload is not None else before.persistent_state_payload)
    working = decode_persistent_state(after.working_persistent_state_payload)
    successful = [PetSlot(int(event.capture_resolution.assigned_pet_slot))
                  for event in result.round.events
                  if event.capture_resolution is not None and event.capture_resolution.success]
    if len(successful) != len(set(successful)):
        raise ValueError("duplicate success slot")
    if set(working.pets)-set(prior.pets) != set(successful):
        raise ValueError("capture success/new owned slot mismatch")
    if any(working.pets.get(slot) != pet for slot,pet in prior.pets.items()):
        raise ValueError("existing pet changed during candidate capture")
    if not successful:
        return after
    for slot in successful:
        pet = working.pets[slot]
        obs = pet.state.get(CAPTURE_LOYALTY)
        expected = {"owner_level","effective_charm","owner_transmigration","pet_level",
                    "modai","variable_ai","owner_valid","fixed_ai"}
        if (pet.growth is None or pet.growth.variable_ai != 0 or not isinstance(obs,dict)
                or set(obs) != expected or obs["variable_ai"] != 0 or obs["owner_valid"] is not True
                or obs["pet_level"] != pet.state.get("level")):
            raise ValueError("candidate requires unadjusted captured identity")
        inputs = {k:obs[k] for k in ("owner_level","effective_charm","owner_transmigration","pet_level","modai")}
        cap = project_capture_settlement(**inputs)
        if cap.pre_cap_fixed_ai != obs["fixed_ai"]:
            raise ValueError("pre-cap observation drift")
        observation = {**obs,"pre_cap_fixed_ai":cap.pre_cap_fixed_ai,
                       "variable_ai":cap.variable_ai,"fixed_ai":cap.fixed_ai_at_return,
                       "initial_cap_only":True}
        working.pets[slot] = replace(pet,
            growth=replace(pet.growth,variable_ai=cap.variable_ai),
            state={**pet.state,CAPTURE_LOYALTY:observation})
    return replace(after,working_persistent_state_payload=encode_persistent_state(working))
