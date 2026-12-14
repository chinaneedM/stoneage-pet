"""Bounded single-player default entry consumer of #825.

This is modern code, not the original executable. The numeric evidence inputs
remain explicit and bound to the current roster object. Native side/slot is not
a local formation coordinate. No network, CRT, or full battle-start claim.
"""
from __future__ import annotations
from dataclasses import dataclass, replace
from typing import Mapping, Sequence

from tools.stoneage_singleplayer_domain import (
    EncounterRequest, GroupEncounterRequest, PetActor, PetSlot,
    SinglePlayerHistoricalDomain,
)
from tools.stoneage_singleplayer_battle import (
    BattleParticipant, BattleSession, begin_battle, begin_group_battle,
)
from tools.stoneage_battle_state_model import (
    PersistentBattleState, begin_persistent_battle,
)

from tools.stoneage_enemy_spawn_model import EnemyBirthRolls
from tools.stoneage_local_runtime_core import LocalRuntimeSessionState
from tools.stoneage_local_runtime_session_coordinator import (
    LocalRuntimeBattleContext, LocalRuntimeSessionCoordinator,
)
from tools.stoneage_singleplayer_persistence import (
    decode_persistent_state, encode_persistent_state,
)

WITNESS_SHA256 = "859c7adcd9fba480b674277b301b9fc62202ef5ca6577e8b4785ba6b9ed6ffbb"
DIRECT_TAIL_SHA256 = "818d2392e82fcebc8db0807026bd24c9991327a539672d1b6fdc50126a5e9579"


def _integer(value: int, label: str) -> None:
    if type(value) is not int or not -(2**31) <= value < 2**31:
        raise ValueError(label + " must be a signed 32-bit integer")


@dataclass(frozen=True)
class PetEntryObservation:
    actor: PetActor
    field10: int
    flag8: bool
    field54: int

    def __post_init__(self) -> None:
        if not isinstance(self.actor, PetActor):
            raise ValueError("entry observation requires a roster actor")
        _integer(self.field10, "field10")
        _integer(self.field54, "field54")
        if type(self.flag8) is not bool:
            raise ValueError("flag8 must be a boolean")


@dataclass(frozen=True)
class EntryRecordObservation:
    side: int
    side_state: int
    occupied_prefix: int

    def __post_init__(self) -> None:
        for field in ("side", "side_state", "occupied_prefix"):
            _integer(getattr(self, field), field)
        if self.side not in (0, 1) or self.side_state not in (0, 1):
            raise ValueError("unsupported native side/state")
        # Direct #824 and composed #825 witnesses cover precisely these prefixes.
        if self.occupied_prefix not in (0, 1, 5, 9, 10):
            raise ValueError("unverified native occupancy prefix")
        if self.side_state == 0 and self.occupied_prefix != 0:
            raise ValueError("unverified state/occupancy combination")


@dataclass(frozen=True)
class DefaultEntryDecision:
    reason: str
    selected_before: PetSlot | None
    selected_after: PetSlot | None
    allied_slot: PetSlot | None
    delegated_code: int | None
    native_side: int | None = None
    native_index: int | None = None


def decide_default_entry(
    domain: SinglePlayerHistoricalDomain,
    *,
    observation: PetEntryObservation | None = None,
    record: EntryRecordObservation | None = None,
) -> DefaultEntryDecision:
    """No mutation; no automatic numeric field inference from local HP."""
    selected = domain.persistent.default_pet_slot
    if selected is None:
        if observation is not None:
            raise ValueError("observation without a selected pet")
        return DefaultEntryDecision("unselected", None, None, None, None)
    if type(selected) is not PetSlot:
        raise ValueError("invalid persistent default slot identity")
    actor = domain.persistent.pets.get(selected)
    if actor is None:
        if observation is not None:
            raise ValueError("observation for absent roster pet")
        return DefaultEntryDecision("missing", selected, None, None, None)
    if actor.slot != selected:
        raise ValueError("roster actor does not match selected slot")
    if observation is None or observation.actor is not actor:
        raise ValueError("current selected actor observation required")
    if observation.flag8 or observation.field10 <= 0:
        reason = "flag8" if observation.flag8 else "field10_nonpositive"
        return DefaultEntryDecision(reason, selected, None, None, None)
    if observation.field54 != 2 or record is None:
        raise ValueError("only observed kind2 entry record domain admitted")
    # The local runtime has HP semantics; a contradiction fails closed rather
    # than guessing the identity of the raw numeric field.
    hp = actor.state.get("hp")
    if type(hp) is not int or hp <= 0:
        raise ValueError("positive entry observation conflicts with local HP")
    if record.side_state == 0:
        return DefaultEntryDecision("state_rejected", selected, selected, None, 5, record.side)
    if record.occupied_prefix == 10:
        return DefaultEntryDecision("full", selected, selected, None, 4, record.side)
    return DefaultEntryDecision("admitted", selected, selected, selected, 0,
                                record.side, record.occupied_prefix)


@dataclass(frozen=True)
class DefaultEntryBattle:
    decision: DefaultEntryDecision
    state: PersistentBattleState


def _apply_entry_to_battle(
    session: BattleSession,
    decision: DefaultEntryDecision,
    base_slots: Mapping[str, int],
    local_pet_position: int | None,
) -> PersistentBattleState:
    if not isinstance(base_slots, Mapping):
        raise ValueError("base slots must be a participant mapping")
    slots = dict(base_slots)
    admitted = decision.allied_slot
    if admitted is not None:
        if type(local_pet_position) is not int or not 0 <= local_pet_position < 10:
            raise ValueError("admitted pet needs explicit local player-side position")
        pid = f"pet:{admitted.value}"
        if pid in slots:
            raise ValueError("base slots already contain the selected pet")
        slots[pid] = local_pet_position
    elif local_pet_position is not None:
        raise ValueError("no active pet to place")
    retained = decision.selected_after if admitted is None else None
    session = replace(session, retained_inactive_default_pet_slot=(
        None if retained is None else retained.value))
    return begin_persistent_battle(session, slots=slots,
                default_pet_slot=None if admitted is None else admitted.value)


def start_default_entry_battle(
    domain: SinglePlayerHistoricalDomain,
    encounter: EncounterRequest | GroupEncounterRequest,
    *,
    enemies: Sequence[BattleParticipant],
    base_slots: Mapping[str, int],
    local_pet_position: int | None = None,
    ride_pet_slot: int | None = None,
    observation: PetEntryObservation | None = None,
    record: EntryRecordObservation | None = None,
) -> DefaultEntryBattle:
    """Create actual shared multi-round state, then commit selection changes.

    Base positions are explicit local formation inputs, not recovered native
    slot mapping. A retained roster selection is distinct from active entry.
    """
    decision = decide_default_entry(domain, observation=observation, record=record)
    admitted = decision.allied_slot
    if isinstance(encounter, GroupEncounterRequest):
        begin = begin_group_battle
    elif isinstance(encounter, EncounterRequest):
        begin = begin_battle
    else:
        raise ValueError("unsupported encounter request")
    session = begin(domain, encounter, enemies=enemies,
                    allied_pet_slots=() if admitted is None else (admitted.value,),
                    ride_pet_slot=ride_pet_slot)
    state = _apply_entry_to_battle(session, decision, base_slots, local_pet_position)
    # Failed placement, stale encounter or invalid ride never changes selection.
    domain.persistent.default_pet_slot = decision.selected_after
    return DefaultEntryBattle(decision, state)


@dataclass(frozen=True)
class CoordinatedDefaultEntry:
    decision: DefaultEntryDecision
    context: LocalRuntimeBattleContext


def start_coordinated_default_entry(
    coordinator: LocalRuntimeSessionCoordinator,
    session: LocalRuntimeSessionState,
    encounter: GroupEncounterRequest,
    *,
    entry_count_roll: int,
    selection_rolls: Sequence[int],
    birth_rolls: Sequence[EnemyBirthRolls],
    player_position: int,
    enemy_positions: Sequence[int],
    local_pet_position: int | None = None,
    ride_pet_slot: int | None = None,
    observation: PetEntryObservation | None = None,
    record: EntryRecordObservation | None = None,
) -> CoordinatedDefaultEntry:
    """PET-owned entry adapter using the existing shared coordinator.

    Read the authoritative session without mutating it; spawn via the real
    coordinator and maintain its original/working snapshot split. The output
    can be passed directly to ordinary round and terminal settlement methods.
    Formation and observed native eligibility remain explicit inputs.
    """
    if not isinstance(coordinator, LocalRuntimeSessionCoordinator):
        raise TypeError("shared local runtime coordinator required")
    if not isinstance(session, LocalRuntimeSessionState):
        raise TypeError("authoritative local session required")
    if not isinstance(encounter, GroupEncounterRequest):
        raise TypeError("group encounter required")
    decision = decide_default_entry(
        SinglePlayerHistoricalDomain(persistent=session.player_state),
        observation=observation, record=record)
    admitted = decision.allied_slot
    context = coordinator.start_group_battle(
        session, encounter, entry_count_roll=entry_count_roll,
        selection_rolls=selection_rolls, birth_rolls=birth_rolls,
        allied_pet_slots=() if admitted is None else (admitted.value,),
        ride_pet_slot=ride_pet_slot)
    positions = tuple(enemy_positions)
    if len(positions) != len(context.battle.enemies):
        raise ValueError("explicit enemy positions must match spawned enemies")
    slots = {"player": player_position}
    for enemy, position in zip(context.battle.enemies, positions):
        if enemy.participant_id in slots:
            raise ValueError("duplicate spawned participant identity")
        slots[enemy.participant_id] = position
    state = _apply_entry_to_battle(context.battle, decision, slots, local_pet_position)
    working = decode_persistent_state(context.persistent_state_payload)
    if working.default_pet_slot != decision.selected_before:
        raise ValueError("selection drift during coordinator snapshot")
    if observation is not None and working.pets.get(decision.selected_before) != observation.actor:
        raise ValueError("selected actor drift during coordinator snapshot")
    working.default_pet_slot = decision.selected_after
    return CoordinatedDefaultEntry(decision, replace(
        context, battle=state.session, persistent_battle_state=state,
        working_persistent_state_payload=encode_persistent_state(working)))
