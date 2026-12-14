"""PET-owned application command over the canonical local runtime.

Movement and encounter frequency come from the shared coordinator; PET entry
uses its existing source-qualified adapter. No inferred native eligibility,
formation, random values or historical species configuration.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Sequence

from tools.stoneage_local_application_facade import LocalApplicationFacade
from tools.stoneage_local_runtime_core import LocalRuntimeSessionState
from tools.stoneage_local_runtime_session_coordinator import LocalRuntimeEncounterWalkResult
from tools.stoneage_singleplayer_domain import EncounterRolls, MapPosition, PetActor, PetSlot
from tools.stoneage_singleplayer_persistence import decode_persistent_state, encode_persistent_state
from tools.stoneage_map_collision_model import DynamicOccupant
from tools.stoneage_enemy_spawn_model import EnemyBirthRolls
from tools.pet_default_entry_runtime import (
    CoordinatedDefaultEntry, EntryRecordObservation, PetEntryObservation,
    start_coordinated_default_entry,
)


@dataclass(frozen=True)
class PetEncounterEntryInputs:
    entry_count_roll: int
    selection_rolls: tuple[int, ...]
    birth_rolls: tuple[EnemyBirthRolls, ...]
    player_position: int
    enemy_positions: tuple[int, ...]
    local_pet_position: int | None = None
    ride_pet_slot: int | None = None
    observation: PetEntryObservation | None = None
    record: EntryRecordObservation | None = None


@dataclass(frozen=True)
class PetApplicationStep:
    movement: LocalRuntimeEncounterWalkResult
    battle: CoordinatedDefaultEntry | None = None

    @property
    def session(self) -> LocalRuntimeSessionState:
        return self.movement.session


@dataclass(frozen=True)
class PetSelectionResult:
    session: LocalRuntimeSessionState
    accepted: bool
    reason: str


class PetApplicationFacade(LocalApplicationFacade):
    """Explicit move/encounter command for the local reconstructed reference."""

    def observe_owned_attacks(self, before_context, after_context, result):
        """Read-only handoff from an already resolved ordinary battle round."""
        from tools.pet_battle_visual_handoff import owned_attack_events
        return owned_attack_events(before_context, after_context, result)

    def review_battle_round(self,before_context,after_context,result,*,sprites,atlas,atlas_data,templates):
        """Actual round event -> explicit same-bundle resource comparison."""
        from tools.pet_battle_round_review import BattleRoundReview
        return BattleRoundReview(before_context,after_context,result,sprites=sprites,
                                 atlas=atlas,atlas_data=atlas_data,templates=templates)

    def select_default_pet(
        self, session: LocalRuntimeSessionState, *, slot: PetSlot | None,
        battle_work0: int, actor: PetActor | None = None, flag8: bool | None = None,
    ) -> PetSelectionResult:
        """Bounded recovered25 selector semantics, not native UI delivery.

        R2 witness: 54bf58948d4a2d97ab0bc501ab8e8d022c9877f5.
        Only observed battle-work values 0/1 admitted. Flag8 is an explicit
        observation, not inferred from HP, status counters or slot identity.
        The flag8 rejection is supported by the static branch, not a replay
        of the true-flag selector case. Local invalid inputs raise, rather
        than claiming an original native invalid-index return.
        """
        if not isinstance(session, LocalRuntimeSessionState):
            raise TypeError("authoritative local session required")
        if type(battle_work0) is not int or battle_work0 not in (0, 1):
            raise ValueError("explicit admitted battle-work observation required")
        if slot is not None and type(slot) is not PetSlot:
            raise ValueError("selection requires PetSlot or None")
        if battle_work0 == 1:
            return PetSelectionResult(session, False, "battle_active")
        if slot is None:
            if actor is not None or flag8 is not None:
                raise ValueError("clear does not inspect a pet")
        else:
            owned = session.player_state.pets.get(slot)
            if owned is None:
                if actor is not None or flag8 is not None:
                    raise ValueError("observation for absent pet")
                return PetSelectionResult(session, False, "missing")
            if owned.slot != slot or actor is not owned or type(flag8) is not bool:
                raise ValueError("exact selected actor and flag observation required")
            if flag8:
                return PetSelectionResult(session, False, "flag8")
        snapshot = decode_persistent_state(encode_persistent_state(session.player_state))
        snapshot.default_pet_slot = slot
        return PetSelectionResult(replace(session, player_state=snapshot), True,
                                  "cleared" if slot is None else "selected")

    def move_with_pet_encounter(
        self, session: LocalRuntimeSessionState, *,
        destination: MapPosition,
        frequency_roll: int | None,
        encounter_rolls: EncounterRolls,
        entry: PetEncounterEntryInputs | None = None,
        destination_occupants: Sequence[DynamicOccupant] = (),
        map_objmove_ok: bool = True,
        encounter_eligible: bool = True,
    ) -> PetApplicationStep:
        if entry is not None and not isinstance(entry, PetEncounterEntryInputs):
            raise TypeError("explicit PET encounter entry inputs required")
        previous_frequency = self.coordinator.encounter_frequency
        try:
            movement = self.coordinator.walk_one_cell_with_runtime_collision_and_encounter_frequency(
                session, destination=destination, frequency_roll=frequency_roll,
                encounter_rolls=encounter_rolls, destination_occupants=destination_occupants,
                map_objmove_ok=map_objmove_ok, encounter_eligible=encounter_eligible,
            )
            triggered = movement.frequency is not None and movement.frequency.encounter_triggered
            if not triggered:
                if movement.group_encounter is not None:
                    raise ValueError("unexpected group without encounter trigger")
                return PetApplicationStep(movement)
            if movement.group_encounter is None or entry is None:
                raise ValueError("triggered encounter requires explicit group and entry inputs")
            battle = start_coordinated_default_entry(
                self.coordinator, movement.session, movement.group_encounter,
                entry_count_roll=entry.entry_count_roll,
                selection_rolls=entry.selection_rolls, birth_rolls=entry.birth_rolls,
                player_position=entry.player_position, enemy_positions=entry.enemy_positions,
                local_pet_position=entry.local_pet_position, ride_pet_slot=entry.ride_pet_slot,
                observation=entry.observation, record=entry.record,
            )
            return PetApplicationStep(movement, battle)
        except Exception:
            # The step did not return a new authoritative session. Restore
            # the shared transient frequency state for a valid retry.
            self.coordinator.encounter_frequency = previous_frequency
            raise
