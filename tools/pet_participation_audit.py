"""Exercise the existing shared public test fixtures, without original resources.

Run from a checked-out shared revision with its root and tests on PYTHONPATH.
These are synthetic caller choices, not an observation of automatic selection.
"""
from argparse import ArgumentParser
from collections import Counter
from dataclasses import replace
from hashlib import sha256
import inspect
import json
from pathlib import Path
import subprocess
from types import MappingProxyType

import test_stoneage_local_runtime_session_coordinator as fixture
import test_stoneage_singleplayer_battle as actors
from tools.stoneage_battle_state_model import active_participants, selected_default_pet_participant_id
from tools.stoneage_local_runtime_core import encode_local_runtime_session
from tools.stoneage_singleplayer_battle import BattleOutcome, apply_battle_outcome, begin_battle
from tools.stoneage_singleplayer_domain import PetSlot


def check(condition, message):
    if not condition:
        raise ValueError(message)


def digest(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def harness():
    test = fixture.LocalRuntimeSessionCoordinatorTests
    test.setUpClass()
    case = test()
    case.setUp()
    return case


def make_context(case, *, default=None, allies=(), ride=None, missing=None):
    player = fixture._battle_player_state()
    # Identical template, variant, graphic, name and attributes. Only slot differs.
    pet = actors.allied_pet()
    for slot in range(5):
        if slot != missing:
            key = PetSlot(slot)
            player.pets[key] = replace(pet, slot=key,
                state=MappingProxyType(dict(pet.state, graphic_id=900)))
    player.default_pet_slot = None if default is None else PetSlot(default)
    state = fixture.LocalRuntimeSessionState(
        case.profile.contract_id, case.profile.runtime_world_profile, 1,
        fixture.MapPosition(1, 0, 0), player)
    group = case.stack.request_encounter_group(state, group_roll=0)
    before = encode_local_runtime_session(state)
    try:
        ctx = case.coordinator.start_group_battle(
            state, group, entry_count_roll=1, selection_rolls=(0,),
            birth_rolls=(fixture.EnemyBirthRolls(level_roll=1, birth_offsets=(0, 0, 0, 0),
                spawn_allocation_rolls=(0, 1, 2, 3, 0, 1, 2, 3, 0, 1)),),
            allied_pet_slots=allies, ride_pet_slot=ride)
    finally:
        check(encode_local_runtime_session(state) == before, "entry mutated the input session")
    return state, ctx


def placement(ctx):
    slots = {"player": 0, ctx.battle.enemies[0].participant_id: 10}
    slots.update({p.participant_id: i for i, p in enumerate(ctx.battle.allied_pets, 1)})
    return slots


def exercise(case, default, allies, ride):
    state, ctx = make_context(case, default=default, allies=allies, ride=ride)
    before = encode_local_runtime_session(state)
    slots = placement(ctx)
    ready = case.coordinator.begin_persistent_group_battle(ctx, slots=slots)
    s = ready.persistent_battle_state
    names = tuple(f"pet:{slot}" for slot in allies)
    check(tuple(p.participant_id for p in s.session.allied_pets) == names, "wrong allied IDs")
    check(tuple(p.source_pet_slot for p in s.session.allied_pets) == allies, "wrong source slots")
    selected = selected_default_pet_participant_id(s)
    check(selected == (None if default is None else f"pet:{default}"), "wrong default")
    rider = s.session.ride_pet
    check((None if rider is None else rider.source_pet_slot) == ride, "wrong mount")
    recipients = {"player", *names}
    if ride is not None:
        recipients.add(f"pet:{ride}")
    check(set(s.pending_exp_by_participant_id) == recipients, "wrong EXP recipient keys")
    # A wait-only command for each actual actor tests who reaches the round.
    # Same-model fixture pets also tie in action value. Check both supplied
    # tie orders without inferring the historical order of equal values.
    args = dict(commands={k: fixture.BattleCommand(fixture.BATTLE_COM_WAIT) for k in slots},
        profiles={k: fixture.BattleCombatProfile(fixed_dex=60-i, fixed_luck=0,
            earth=0, water=0, fire=0, wind=0) for i, k in enumerate(slots)},
        initiative_random_subtracts={k: 0 for k in slots}, attack_rolls={},
        defense_profile="newpower_70pct")
    orders = (tuple(slots), tuple(reversed(slots))) if len(allies) == 2 else (tuple(slots),)
    for order in orders:
        _, result = case.coordinator.resolve_persistent_attack_wait_round(
            ready, tie_break_order=order, **args)
        events = [(e.participant_id, e.slot) for e in result.round.events]
        check(len(events) == len(slots) and dict(events) == slots, "actor set or position changed")
        check(all(e.result == "wait" for e in result.round.events), "non-wait event")
        if len(allies) == 2:
            check([k for k, _ in events if k in names] == [k for k in order if k in names],
                  "explicit tie order was not applied")
    check(encode_local_runtime_session(state) == before, "round touched source session")
    return [default, allies, ride, selected, sorted(recipients), sorted(events)]


def rejection(case, *, at="start", **selection):
    try:
        _, ctx = make_context(case, **selection)
    except (ValueError, KeyError, TypeError):
        check(at == "start", "unexpected entry failure")
        return
    if at == "promotion":
        try:
            case.coordinator.begin_persistent_group_battle(ctx, slots=placement(ctx))
        except ValueError as exc:
            check("default pet" in str(exc) or "ride pet" in str(exc), "unrelated promotion error")
            return
    raise ValueError(f"expected {at} refusal for {selection}")


def role_matrix(case):
    rows = [exercise(case, None, (), None)]
    negative = Counter()
    for slot in range(5):
        rows.extend((exercise(case, None, (slot,), None), exercise(case, slot, (slot,), None),
                     exercise(case, None, (), slot)))
        for other in range(5):
            if slot != other:
                rows.append(exercise(case, slot, (slot,), other))
                rows.append(exercise(case, other, (slot, other), None))
        for reason, args in (
            ("missing_ally", dict(missing=slot, allies=(slot,))),
            ("missing_mount", dict(missing=slot, ride=slot)),
            ("duplicate_ally", dict(allies=(slot, slot))),
            ("same_ally_and_mount", dict(at="promotion", allies=(slot,), ride=slot)),
            ("default_without_ally", dict(at="promotion", default=slot)),
            ("default_not_in_allies", dict(at="promotion", default=slot, allies=((slot+1)%5,))),
            ("default_mount_only", dict(at="promotion", default=slot, ride=slot))):
            rejection(case, **args)
            negative[reason] += 1
    check(len(rows) == 56 and sum(negative.values()) == 35, "incomplete role coverage")
    return dict(valid_combinations=len(rows), wait_rounds=len(rows)+20, reverse_ties=20, matrix_sha256=digest(rows),
                actor_events=sum(len(row[-1]) * (2 if len(row[1])==2 else 1) for row in rows), refusals=dict(negative))


def input_controls(case):
    accepted = {}
    for role in ("ally", "ride", "formation"):
        accepted[role] = []
        for raw in (True, False, 1.0, 1.9, "1"):
            if role == "formation":
                _, ctx = make_context(case, allies=(4,))
                slots = placement(ctx)
                slots["pet:4"] = raw
                try:
                    ready = case.coordinator.begin_persistent_group_battle(ctx, slots=slots)
                except (ValueError, TypeError):
                    continue
                actual = ready.persistent_battle_state.slots["pet:4"]
            else:
                try:
                    _, ctx = make_context(case, **({"allies": (raw,)} if role == "ally" else {"ride": raw}))
                except (ValueError, TypeError):
                    continue
                pet = ctx.battle.ride_pet if role == "ride" else ctx.battle.allied_pets[0]
                actual = pet.source_pet_slot
            accepted[role].append([repr(raw), actual])
    return accepted


def reassignment():
    results = {}
    for role, kwargs in (("ally", {"allied_pet_slots": (2,)}), ("ride", {"ride_pet_slot": 2})):
        for kind in ("empty", "same_model", "equal_copy", "unchanged"):
            domain = actors.domain_for_battle()
            req = actors.encounter()
            battle = begin_battle(domain, req, enemies=(actors.enemy_spawn(req),), **kwargs)
            key = PetSlot(2)
            original = domain.persistent.pets.pop(key)
            if kind == "same_model":
                domain.persistent.pets[key] = replace(original, state=dict(original.state, name="other"))
            elif kind == "equal_copy":
                domain.persistent.pets[key] = replace(original)
            elif kind == "unchanged":
                domain.persistent.pets[key] = original
            player = domain.persistent.character
            occupant = domain.persistent.pets.get(key)
            try:
                apply_battle_outcome(domain, battle, BattleOutcome("victory", {"hp": 70}, {2: {"hp": 9}}))
            except (ValueError, KeyError) as exc:
                check(domain.persistent.character is player and domain.persistent.pets.get(key) is occupant,
                      "partial write on refusal")
                status = "refused_" + type(exc).__name__
            else:
                check(domain.persistent.pets[key].state["hp"] == 9, "unexpected test result")
                status = "applied"
            results[role + "/" + kind] = status
    return results


def boundaries(case):
    """Separate explicit placement, default validation and action eligibility."""
    state, ctx = make_context(case, default=4, allies=(4,), ride=2)
    source = encode_local_runtime_session(state)
    c = case.coordinator
    enemy = ctx.battle.enemies[0].participant_id
    # Select the same owned pet at two explicit positions. These are test
    # inputs, never a claim that a source automatically places it at either.
    valid = {"player": 0, "pet:4": 1, enemy: 10}
    for pos in (1, 5, 9):
        mapping = {**valid, "pet:4": pos}
        ready = c.begin_persistent_group_battle(ctx, slots=mapping).persistent_battle_state
        mapping["pet:4"] = -1
        check(ready.slots["pet:4"] == pos and selected_default_pet_participant_id(ready) == "pet:4",
              "default identity moved with placement")
    checks = {}
    for name, mapping in (
            ("false_player", {**valid, "player": False}), ("true_ally", {**valid, "pet:4": True}),
            ("fraction", {**valid, "pet:4": 1.9}), ("text", {**valid, enemy: "10"}),
            ("swapped_side", {**valid, enemy: 8}), ("overlap", {**valid, "pet:4": 0}),
            ("extra_mount", {**valid, "pet:2": 2}), ("missing_ally", {"player": 0, enemy: 10})):
        try:
            c.begin_persistent_group_battle(ctx, slots=mapping)
        except ValueError:
            checks[name] = "refused"
        else:
            raise ValueError("invalid formation admitted: " + name)
    check(encode_local_runtime_session(state) == source, "placement changed source")
    # Controlled zero-HP observation: the second model-identical pet (slot 2)
    # must never silently substitute for the selected slot 4.
    state.player_state.pets[PetSlot(4)] = replace(state.player_state.pets[PetSlot(4)],
        state=MappingProxyType(dict(state.player_state.pets[PetSlot(4)].state, hp=0)))
    group = case.stack.request_encounter_group(state, group_roll=0)
    original = encode_local_runtime_session(state)
    zero = c.start_group_battle(state, group, entry_count_roll=1, selection_rolls=(0,),
        birth_rolls=(fixture.EnemyBirthRolls(level_roll=1, birth_offsets=(0, 0, 0, 0),
            spawn_allocation_rolls=(0, 1, 2, 3, 0, 1, 2, 3, 0, 1)),), allied_pet_slots=(4,))
    zero = c.begin_persistent_group_battle(zero, slots=valid)
    s = zero.persistent_battle_state
    check(s.hp_by_participant_id["pet:4"] == 0 and "pet:2" not in s.slots, "unexpected substitute")
    active = tuple(a.participant_id for a in active_participants(s))
    check(set(active) == {"player", enemy}, "zero-HP actor incorrectly active")
    _, outcome = c.resolve_persistent_attack_wait_round(zero,
        commands={k: fixture.BattleCommand(fixture.BATTLE_COM_WAIT) for k in active},
        profiles={k: fixture.BattleCombatProfile(fixed_dex=60, fixed_luck=0,
            earth=0, water=0, fire=0, wind=0) for k in active},
        initiative_random_subtracts={k: 0 for k in active}, attack_rolls={},
        tie_break_order=active, defense_profile="newpower_70pct")
    pet_events = [(e.participant_id, e.result) for e in outcome.round.events
                  if e.participant_id.startswith("pet:")]
    check(not any(pid != "pet:4" or result == "wait" for pid, result in pet_events),
          "inactive pet or its substitute received a normal wait event")
    check(encode_local_runtime_session(state) == original, "inactive case mutated source")
    return dict(explicit_positions=[1, 5, 9], default_owned_slot=4, distinct_mount=2, invalid=checks,
                zero_hp=dict(before_default=selected_default_pet_participant_id(s),
                             after_default=selected_default_pet_participant_id(outcome.after),
                             active_ids=active, pet_events=pet_events, fallback_to_slot2=False))


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--head", required=True)
    parser.add_argument("--boundaries", action="store_true")
    args = parser.parse_args()
    root = Path.cwd().resolve()
    check(subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() == args.head,
          "wrong shared checkout")
    check(Path(inspect.getfile(fixture.LocalRuntimeSessionCoordinator)).resolve().parents[1] == root,
          "wrong coordinator module")
    case = harness()
    data = dict(schema="stoneage.pet.participation-audit.r1", shared=args.head,
                synthetic=True, actual_game=False, automatic_selection_verified=False,
                native_action_code=None, role_matrix=role_matrix(case),
                coerced_inputs=input_controls(case), reassignment=reassignment())
    if args.boundaries:
        data["boundaries"] = boundaries(case)
    print(json.dumps(data, sort_keys=True))


if __name__ == "__main__":
    main()
