"""Attach native-proven initial rebirth identity only to ordinary capture.

Use the existing coordinator's successful-capture factory port. This is a
PET-owned adapter, not another capture algorithm, server account system, or
automatic migration of legacy/reward/fusion/transfer pets.
"""
from dataclasses import replace
from types import MappingProxyType

from tools.pet_recovered25_rebirth_shared_session import META, resolve_owner_transmigration
from tools.pet_recovered25_loyalty_model import visible_loyalty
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


CAPTURE_LOYALTY = "recovered25_capture_loyalty"


def wrap_ordinary_capture_with_loyalty(factory, *, world_profile, owner,
                                        owner_level, effective_charm,
                                        owner_transmigration, modai_by_template):
    """Project the first post-notice owned-pet refresh on successful capture.

    The shared coordinator invokes this factory only after a successful roll.
    Owner and template inputs are explicit source responsibilities. Persist
    a pre-cap capture-time observation, not a permanently current loyalty value.
    The ordinary capture service applies the initial cap after shared validation.
    The actual native network notices are not executed by this offline port.
    """
    attached = wrap_ordinary_capture_factory(
        factory, world_profile=world_profile, owner=owner)
    owner_inputs = {
        "owner_level": owner_level, "effective_charm": effective_charm,
        "owner_transmigration": owner_transmigration,
    }
    visible_loyalty(**owner_inputs, pet_level=1, modai=100,
                    variable_ai=0, owner_valid=True)
    modifiers = dict(modai_by_template)
    if any(type(key) is not int or type(value) is not int
           for key, value in modifiers.items()):
        raise TypeError("explicit integer template MODAI required")

    def captured(target, slot):
        pet = attached(target, slot)
        if CAPTURE_LOYALTY in pet.state:
            raise ValueError("capture factory returned existing loyalty observation")
        if pet.growth.variable_ai != 0:
            raise ValueError("captured pet variable_ai must be zero at capture")
        template = pet.template_id.value
        if template not in modifiers:
            raise ValueError("capture template lacks explicit MODAI source")
        inputs = {**owner_inputs, "pet_level": pet.state.get("level"),
                  "modai": modifiers[template], "variable_ai": pet.growth.variable_ai,
                  "owner_valid": True}
        fixed_ai = visible_loyalty(**inputs)
        state = dict(pet.state)
        state[CAPTURE_LOYALTY] = {**inputs, "fixed_ai": fixed_ai}
        return replace(pet, state=MappingProxyType(state))

    return captured


def resolve_capture_round_with_loyalty(coordinator, context, *, owner,
                                         effective_charm, captured_pet_factory=None,
                                         spawn_capture_inputs_by_target_id=None,
                                         owner_transmigration=None, **round_options):
    """Bind the existing capture application service to its loaded master.

    Charm is the explicit effective WORKFIXCHARM input, not the raw character
    charm or a guessed synonym for the capture-roll charm. The owner level
    comes from the active battle player and MODAI from the version-bound
    enemybase. For an unchanged ordinary spawn, pass explicit live inputs keyed
    by participant ID and reuse the shared birth-to-owned builder. A custom
    success-only factory remains available for callers with separate live
    records. Exactly one input route is required; no new birth RNG.
    """
    from tools.stoneage_local_runtime_session_coordinator import (
        LocalRuntimeSessionCoordinator, LocalRuntimeBattleContext,
    )
    from tools.stoneage_recovered25_enemybase_runtime import Recovered25EnemybaseRuntime
    if (not isinstance(coordinator, LocalRuntimeSessionCoordinator)
            or not isinstance(context, LocalRuntimeBattleContext)
            or context.world_profile != "recovered25"
            or context.contract_id != coordinator.profile.contract_id
            or coordinator.profile.runtime_world_profile != "recovered25"
            or context.persistent_battle_state is None):
        raise ValueError("active recovered25 capture battle required")
    master = getattr(coordinator.stack, "enemybase_runtime", None)
    if not isinstance(master, Recovered25EnemybaseRuntime):
        raise ValueError("recovered25 enemybase runtime required")
    if "captured_pets_by_target_id" in round_options:
        raise ValueError("capture loyalty requires the success-only factory")
    if (captured_pet_factory is None) == (spawn_capture_inputs_by_target_id is None):
        raise ValueError("exactly one capture factory or live spawn input mapping required")
    if spawn_capture_inputs_by_target_id is not None:
        from tools.stoneage_enemy_spawn_model import build_ordinary_spawn_capture
        spawns = {spawn.participant.participant_id: spawn for spawn in context.spawned_enemies}
        if len(spawns) != len(context.spawned_enemies):
            raise ValueError("ordinary capture requires unique spawned identities")
        live_inputs = {key: dict(value) for key, value in spawn_capture_inputs_by_target_id.items()}
        if not set(live_inputs) <= set(spawns):
            raise ValueError("ordinary capture inputs contain unknown spawned identity")

        def captured_pet_factory(target, slot):
            key = target.participant_id
            if key not in spawns or key not in live_inputs:
                raise ValueError("successful capture requires explicit live spawn inputs")
            spawn = spawns[key]
            if master.templates.get(spawn.template.tempno) != spawn.template:
                raise ValueError("ordinary capture spawned master drift")
            return build_ordinary_spawn_capture(spawn, target, slot, **live_inputs[key])

    from tools.stoneage_singleplayer_persistence import decode_persistent_state
    payload = (context.persistent_state_payload if context.working_persistent_state_payload is None
               else context.working_persistent_state_payload)
    working = decode_persistent_state(payload)
    count = resolve_owner_transmigration(working.character, owner_transmigration)
    wrapped = wrap_ordinary_capture_with_loyalty(
        captured_pet_factory, world_profile=context.world_profile, owner=owner,
        owner_level=context.persistent_battle_state.session.player.level,
        effective_charm=effective_charm, owner_transmigration=count,
        modai_by_template={key: template.ai for key, template in master.templates.items()})
    after, result = coordinator.resolve_persistent_capture_round(
        context, captured_pet_factory=wrapped, **round_options)
    # Keep the shared zero-reset validation before the original post-capture
    # adjustment. Do not cap later loyalty refresh or noncapture acquisition.
    from tools.pet_recovered25_capture_cap_adapter_candidate import apply_initial_capture_cap
    return apply_initial_capture_cap(context, after, result), result
