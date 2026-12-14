"""Bind actual reconstructed ordinary attack events to pre-round owned pets.

A battle position is not an owner slot. A mounted owner attack is not an
independent pet attack. No SPR action, direction or original protocol mapping
is inferred. This observer has no settlement, RNG, write or audio operation.
"""
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class OwnedPetAttack:
    turn: int
    sequence: int
    participant_id: str
    battle_slot: int
    owner_slot: int
    template_id: int
    variant_id: int
    graphic_id: int
    target_slot: int
    damage: int
    target_hp_before: int
    target_hp_after: int
    source_version: str = "recovered25"
    native_action_code: None = None
    native_direction: None = None
    native_action_mapping_verified: bool = False


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def _project(state, events, roster, attack_command):
    """Pure projection. All roster identities come from the pre-round snapshot."""
    allies = {}
    slots = state.slots
    require(type(state.turn) is int and state.turn >= 0, "invalid battle turn")
    require(all(type(k) is str and type(v) is int and 0 <= v < 20
                for k, v in slots.items()) and len(set(slots.values())) == len(slots),
            "invalid battle formation")
    ride = state.session.ride_pet
    for actor in state.session.allied_pets:
        owner = actor.source_pet_slot
        pid = actor.participant_id
        require(type(owner) is int and 0 <= owner < 5 and pid == f"pet:{owner}"
                and actor.kind == "pet" and pid in slots and slots[pid] < 10
                and pid not in allies, "invalid independent pet placement")
        require(ride is None or (ride.participant_id != pid and ride.source_pet_slot != owner),
                "independent pet overlaps mounted pet")
        row = roster.get(owner)
        require(row is not None and type(row["template_id"]) is int
                and type(row["variant_id"]) is int
                and type(actor.source_template_id) is int
                and type(actor.source_variant_id) is int
                and (row["template_id"], row["variant_id"]) ==
                    (actor.source_template_id, actor.source_variant_id),
                "battle pet identity differs from owned snapshot")
        allies[pid] = (owner, row)
    rows = []
    for sequence, event in enumerate(events):
        pid = event.participant_id
        require(type(pid) is str and pid in slots and type(event.slot) is int
                and slots[pid] == event.slot, "battle event actor/position mismatch")
        if pid not in allies:
            # Player attacks (including mounted ones) and enemy attacks remain
            # separate actors, even if a pet receives EXP or shares a graphic.
            require(not pid.startswith("pet:"), "unbound independent pet event")
            continue
        if (event.command1 != attack_command or event.result != "normal"
                or event.is_counter or event.is_combo):
            continue
        owner, row = allies[pid]
        graphic = row["graphic_id"]
        target = event.resolved_target_slot
        require(type(graphic) is int and graphic > 0, "owned pet has no qualified graphic")
        require(type(target) is int and target in slots.values() and 10 <= target < 20
                and all(type(v) is int for v in (event.damage, event.target_hp_before,
                                                event.target_hp_after))
                and event.damage > 0 and 0 <= event.target_hp_after < event.target_hp_before,
                "ordinary attack target/HP boundary")
        rows.append(OwnedPetAttack(state.turn, sequence, pid, event.slot, owner,
            row["template_id"], row["variant_id"], graphic, target, event.damage,
            event.target_hp_before, event.target_hp_after))
    return tuple(rows)


def _owned_snapshot(before_context, after_context, result):
    from tools.stoneage_battle_state_model import PersistentRoundResult
    from tools.stoneage_local_runtime_session_coordinator import LocalRuntimeBattleContext
    from tools.stoneage_singleplayer_persistence import decode_persistent_state
    require(isinstance(before_context, LocalRuntimeBattleContext)
            and isinstance(after_context, LocalRuntimeBattleContext)
            and isinstance(result, PersistentRoundResult), "actual local round required")
    require(before_context.world_profile == after_context.world_profile == "recovered25",
            "recovered25 ordinary round only")
    require(before_context.persistent_battle_state is result.before
            and after_context.persistent_battle_state is result.after
            and result.before is not result.after
            and before_context.battle is after_context.battle
            and before_context.contract_id == after_context.contract_id
            and before_context.persistent_state_payload == after_context.persistent_state_payload
            and before_context.working_persistent_state_payload ==
                after_context.working_persistent_state_payload,
            "round/context identity or ownership payload mismatch")
    payload = before_context.working_persistent_state_payload
    if payload is None:
        payload = before_context.persistent_state_payload
    return decode_persistent_state(payload)


def owned_attack_events(before_context, after_context, result):
    from tools.stoneage_battle_round_model import BATTLE_COM_ATTACK
    from tools.stoneage_pet_presentation_events import roster_snapshot
    player = _owned_snapshot(before_context, after_context, result)
    return _project(result.before, result.round.events, roster_snapshot(player)["slots"],
                    BATTLE_COM_ATTACK)


def explicit_attack_preview(before_context, after_context, result, *, sequence,
                            atlas, templates, providers, option, policy, tw10_tick_ms=None):
    """Optional manual comparison for that round's exact owned pet.

    Rebuild visual bindings from the original pre-round snapshot, not a later
    save or selected slot. The caller explicitly chooses the candidate source
    and sequence. This is never a native command-to-SPR mapping.
    """
    from stoneage_pet_roster_preview_assets import RuntimeRosterAssets
    from tools.pet_compatible_playback import CompatiblePlayback
    from tools.pet_tw10_attack_preview import source_events
    rows = owned_attack_events(before_context, after_context, result)
    require(type(sequence) is int, "explicit event sequence required")
    matches = tuple(row for row in rows if row.sequence == sequence)
    require(len(matches) == 1, "no independently acting owned pet at event sequence")
    row = matches[0]
    require(type(option) is dict and set(option) ==
            {"source", "source_id", "spr_sha256", "sequence_index"},
            "explicit source sequence option required")
    player = _owned_snapshot(before_context, after_context, result)
    assets = RuntimeRosterAssets(atlas, source_version="recovered25", player=player,
                                 templates=templates, providers=providers)
    playback = CompatiblePlayback(assets, slot=row.owner_slot, option=option,
                                  policy=policy, tw10_tick_ms=tw10_tick_ms)
    binding = playback.binding
    require((binding["roster"]["slot"], binding["roster"]["template_id"],
             binding["roster"]["variant_id"], binding["graphic"]) ==
            (row.owner_slot, row.template_id, row.variant_id, row.graphic_id),
            "visual binding does not match owned event")
    source_events(assets, binding)
    return row, playback
