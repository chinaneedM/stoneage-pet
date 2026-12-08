"""Resolve an owned pet's selected basic skill in a local battle."""

from tools.stoneage_battle_round_model import BATTLE_COM_ATTACK, BATTLE_COM_GUARD, BattleCommand
from tools.stoneage_battle_state_model import ACTIVE
from tools.stoneage_enemy_ai_petskill_bridge import NORMAL_ATTACK, NORMAL_GUARD
from tools.stoneage_local_runtime_session_coordinator import LocalRuntimeBattleContext
from tools.stoneage_recovered25_petskill_runtime import Recovered25PetSkillRuntime
from tools.stoneage_singleplayer_domain import PetSlot
from tools.stoneage_singleplayer_persistence import decode_persistent_state


def _can_act(state, participant_id):
    return (
        participant_id in state.slots
        and state.hp_by_participant_id.get(participant_id, 0) > 0
        and participant_id not in state.ultimate_exited_participant_ids
        and participant_id not in state.battle_exited_participant_ids
    )


def resolve_owned_basic_skill(context, *, pet_slot, skill_id, runtime, enemy_id=None):
    """Return the current allied participant ID and its ordinary round command."""
    if not isinstance(context, LocalRuntimeBattleContext) or context.world_profile != "recovered25":
        raise ValueError("recovered25 battle context required")
    if not isinstance(pet_slot, PetSlot) or type(skill_id) is not int or skill_id <= 0:
        raise ValueError("explicit pet slot and positive skill ID required")
    if not isinstance(runtime, Recovered25PetSkillRuntime):
        raise ValueError("recovered25 pet-skill runtime required")

    state = context.persistent_battle_state
    if state is None or state.phase != ACTIVE:
        raise ValueError("active battle required")
    actor = next((pet for pet in state.session.allied_pets if pet.source_pet_slot == pet_slot.value), None)
    if actor is None or not _can_act(state, actor.participant_id):
        raise ValueError("owned pet is not a living allied combatant")

    payload = context.working_persistent_state_payload
    if payload is None:
        payload = context.persistent_state_payload
    pet = decode_persistent_state(payload).pets.get(pet_slot)
    if pet is None or (pet.variant_id.value, pet.template_id.value) != (
        actor.source_variant_id, actor.source_template_id,
    ):
        raise ValueError("battle pet identity differs from owned roster")
    if not any(skill.template_id == skill_id for skill in pet.skills):
        raise ValueError("skill is absent from the pet's current learned roster")

    entry = runtime.skills.get(skill_id)
    if entry is None:
        raise ValueError("learned skill lacks a source definition")
    if entry.function_name == NORMAL_ATTACK:
        if not any(enemy.participant_id == enemy_id for enemy in state.session.enemies) or not _can_act(state, enemy_id):
            raise ValueError("basic attack requires a living enemy target")
        command = BattleCommand(BATTLE_COM_ATTACK, command2=state.slots[enemy_id])
    elif entry.function_name == NORMAL_GUARD:
        if enemy_id is not None:
            raise ValueError("basic guard does not target an enemy")
        command = BattleCommand(BATTLE_COM_GUARD, command2=state.slots[actor.participant_id])
    else:
        raise ValueError("selected callback is outside the basic owned-pet skill scope")
    return actor.participant_id, command
