"""Replay accepted native skill/outer/reset evidence through shared persistent rounds.

Only a controlled integration probe: source-bound cases reuse qualified original
row/slot receipts, not new table extraction or a production AI selector.
The original outer and reset executions were separate; this composes their
bounded observations in the reconstructed engine, not a native full turn.
"""
from collections import Counter
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path

from test_stoneage_battle_state_model import participant, session, profile
from tools.stoneage_battle_round_model import (
    BattleCommand, OrdinaryAttackRolls, BATTLE_COM_NONE, BATTLE_COM_ATTACK,
    BATTLE_COM_GUARD, BATTLE_COM_WAIT, BATTLE_COM_S_EARTHROUND1,
)
from tools.stoneage_battle_state_model import (
    ACTIVE, begin_persistent_battle, resolve_persistent_ordinary_round,
)

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "evidence/source-screen"
PINS = {
    "recovered25-native-ai-skill-caller-r1.json":
        "90512a1c18ccc0fa47ba03c74c8ea456cf37d479144eadadafcdb59e6b9f2ec1",
    "recovered25-native-outer-ai-commit-r1.json":
        "cf6214d4cbced5f5d119a5dd617912e63e46343680afd092b72c71b751ec7417",
    "recovered25-native-battle-readiness-r1.json":
        "43d3d464d1086338116d7279f74c2d748aaecb6c82a195002fef0bc9978116b0",
}
BASIC = {0: BATTLE_COM_NONE, 1: BATTLE_COM_ATTACK, 2: BATTLE_COM_GUARD}
REFUSALS = {-1, 580}


def verified_reports():
    reports = []
    for name, want in PINS.items():
        raw = (EVIDENCE / name).read_bytes()
        if sha256(raw).hexdigest() != want:
            raise ValueError("native evidence digest mismatch: " + name)
        reports.append(json.loads(raw))
    caller, outer, reset = reports
    assert caller["continuation"]["case_count"] == 56
    assert not caller["continuation"]["mismatch_keys"]
    assert outer["continuation"]["matches"] == 234
    assert outer["continuation"]["prior_report_sha256"] == next(iter(PINS.values()))
    assert reset["reset_matching_count"] == 55 and reset["reset_execution_verified"]
    assert set(reset["preserved_command_ids"]) == {1005, 1009, 1010}
    for command in (0, 1, 2):
        for mode in range(5):
            case = reset["reset_cases"][f"{command}:{mode}"]
            assert case["returned"] and case["final"] == case["expected"]
            for actor in ("1", "2"):
                assert case["final"][actor] == {
                    "0": 2, "3": 0, "4": case["initial"][actor]["4"],
                }
    return caller["continuation"]["expectations"], outer["continuation"]["cases"]


def replay_command(expectation, observed, *, prior_target):
    """Project a previously observed enemy-side callback onto ordinary reset.

    Refusal does not commit the stale output attack or the old command.
    Only the already-observed normal reset rule retains the previous target.
    No carried charge or other callback admitted here.
    """
    sid = expectation["skill_id"]
    if sid not in BASIC and sid not in REFUSALS:
        raise ValueError("unqualified callback")
    actual = observed["actual"]
    if not observed["matched"] or not actual["returned"] or actual["error"]:
        raise ValueError("unaccepted outer execution")
    if actual["outer"]["side"] != 1 or actual["outer"]["function"] not in ("one", "all"):
        raise ValueError("outside enemy-side ordinary replay")
    normal, = actual["normal_calls"]
    use, = actual["use_calls"]
    if use["slot"] != expectation["slot"] or normal["target"] != expectation["expected_target"]:
        raise ValueError("source slot/target drift")
    if use["target"] != normal["target"]:
        raise ValueError("native use target drift")
    final = actual["final_work"]
    if sid in REFUSALS:
        if (normal["eax"] != 0 or use["eax"] != 0 or
                actual["outer_work_writes"] or actual["skill_work_writes"] or
                final != actual["outer"]["initial_work"]):
            raise ValueError("refusal altered native state")
        return BattleCommand(BATTLE_COM_NONE, command2=prior_target, input_complete=False)
    if (normal["eax"] != 1 or use["eax"] != 1 or
            final["0"] != 3 or final["3"] != sid or
            final["4"] != expectation["expected_target"]):
        raise ValueError("successful native commit drift")
    return BattleCommand(BASIC[sid], command2=final["4"], input_complete=True)


def fixture(expectation):
    p = participant("player", "player", "player", hp=500, quick=20)
    pet = participant("pet:0", "player", "pet", hp=500, quick=10, source_pet_slot=0)
    enemy = participant("enemy", "enemy", "enemy", hp=500, attack=100, quick=100,
                        reward_exp=1, source_variant_id=expectation.get("enemy"),
                        source_template_id=expectation.get("template"))
    return begin_persistent_battle(session(p, (enemy,), pets=(pet,)),
                                  slots={"player": 0, "pet:0": 5, "enemy": 10})


def run_round(state, command):
    if state.phase != ACTIVE or state.carried_commands_by_participant_id:
        raise ValueError("ordinary active round without carried commands required")
    commands = {"player": BattleCommand(BATTLE_COM_WAIT),
                "pet:0": BattleCommand(BATTLE_COM_WAIT), "enemy": command}
    rolls = ({"enemy": OrdinaryAttackRolls(
        dodge_roll_1_10000=10000, critical_roll_1_10000=10000, damage_roll=1,
        minimum_damage_roll_0_1=1)}
        if command.input_complete and command.command1 == BATTLE_COM_ATTACK else {})
    return resolve_persistent_ordinary_round(
        state, commands=commands, initiative_random_subtracts={k: 0 for k in commands},
        profiles={k: profile() for k in commands}, attack_rolls=rolls,
        defense_profile="newpower_70pct",
    )


def negative_gates(expectations, outer):
    """Mutated receipts must fail closed; a real carried command must not enter."""
    k = "control:1:0:high"
    bad_key = "control:-1:0:low"
    good = outer["one:1:" + k]
    refused = outer["one:1:" + bad_key]
    checked = []

    def reject(label, expected, observed):
        try:
            replay_command(expected, observed, prior_target=5)
        except ValueError:
            checked.append(label)
        else:
            raise AssertionError("unexpected acceptance: " + label)

    reject("unsupported_callback", dict(expectations[k], skill_id=301), good)
    reject("wrong_slot", dict(expectations[k], slot=3), good)
    reject("wrong_target", dict(expectations[k], expected_target=0), good)
    for label, field, value in (("unmatched", "matched", False),):
        bad = deepcopy(good)
        bad[field] = value
        reject(label, expectations[k], bad)
    bad = deepcopy(good)
    bad["actual"]["outer"]["side"] = 0
    reject("wrong_side", expectations[k], bad)
    bad = deepcopy(good)
    bad["actual"]["final_work"]["0"] = 2
    reject("not_ready", expectations[k], bad)
    bad = deepcopy(refused)
    bad["actual"]["outer_work_writes"] = [{"field": 3, "value": 1}]
    reject("refusal_write", expectations[bad_key], bad)
    bad = deepcopy(refused)
    bad["actual"]["final_work"]["3"] = 1
    reject("refusal_mutation", expectations[bad_key], bad)

    state = fixture(expectations[k])
    cmds = {"player": BattleCommand(BATTLE_COM_S_EARTHROUND1, command2=10, command3=50),
            "pet:0": BattleCommand(BATTLE_COM_WAIT), "enemy": BattleCommand(BATTLE_COM_WAIT)}
    carried = resolve_persistent_ordinary_round(
        state, commands=cmds, initiative_random_subtracts={k: 0 for k in cmds},
        profiles={k: profile() for k in cmds}, attack_rolls={},
        defense_profile="newpower_70pct",
    ).after
    assert "player" in carried.carried_commands_by_participant_id
    try:
        run_round(carried, BattleCommand(BATTLE_COM_NONE, input_complete=False))
    except ValueError as exc:
        assert "without carried commands" in str(exc)
        checked.append("actual_carried_command")
    else:
        raise AssertionError("carried command improperly admitted")
    assert len(checked) == 9
    return checked


def derive():
    expectations, outer = verified_reports()
    negative = negative_gates(expectations, outer)
    counts, events, targets = Counter(), Counter(), Counter()
    for key, expected in sorted(expectations.items()):
        for fn in ("one", "all"):
            command = replay_command(expected, outer[f"{fn}:1:{key}"], prior_target=9)
            state = fixture(expected)
            if expected["source_bound"]:
                actor, = state.session.enemies
                assert actor.source_variant_id == expected["enemy"]
                assert actor.source_template_id == expected["template"]
            before = dict(state.hp_by_participant_id)
            result = run_round(state, command)
            event, = [e for e in result.round.events if e.participant_id == "enemy"]
            assert result.after.turn == 1 and result.after.phase == ACTIVE
            assert state.turn == 0 and dict(state.hp_by_participant_id) == before
            assert result.after.last_commands["enemy"] == command
            sid = expected["skill_id"]
            if sid in REFUSALS:
                assert command.command1 == BATTLE_COM_NONE and not command.input_complete
                assert command.command2 == 9 and event.result == "skipped_incomplete"
                assert dict(result.after.hp_by_participant_id) == before
            elif sid == 0:
                assert command.input_complete and command.command1 == BATTLE_COM_NONE
                assert event.result == "status_no_action"
                assert dict(result.after.hp_by_participant_id) == before
            elif sid == 2:
                assert event.result == "guard" and command.input_complete
                assert dict(result.after.hp_by_participant_id) == before
            else:
                target = {0: "player", 5: "pet:0"}[command.command2]
                assert event.damage > 0 and event.resolved_target_slot == command.command2
                assert result.after.hp_by_participant_id[target] < before[target]
                assert all(result.after.hp_by_participant_id[p] == hp
                           for p, hp in before.items() if p != target)
                targets[target] += 1
            counts["source" if expected["source_bound"] else "control"] += 1
            events[str(sid)] += 1

    # Sequential controlled composition: prior attack, normal reset, refusal.
    attack_key = "control:1:0:high"
    refuse_key = "control:-1:0:low"
    first_command = replay_command(expectations[attack_key], outer["one:1:" + attack_key],
                                   prior_target=9)
    first = run_round(fixture(expectations[attack_key]), first_command)
    refusal = replay_command(expectations[refuse_key], outer["one:1:" + refuse_key],
                             prior_target=first_command.command2)
    second = run_round(first.after, refusal)
    assert second.after.turn == 2 and refusal.command2 == 5
    assert second.after.hp_by_participant_id == first.after.hp_by_participant_id
    assert next(e for e in second.round.events if e.participant_id == "enemy").result == "skipped_incomplete"
    assert counts == {"source": 72, "control": 40}
    assert set(targets) == {"player", "pet:0"}
    return {"schema": "stoneage.pet.recovered25.basic_skill_readiness_round_probe.r1",
            "case_counts": dict(counts), "skill_case_counts": dict(events),
            "attack_targets": dict(targets), "sequential_composition": True,
            "negative_gates": negative,
            "original_full_round_executed": False, "production_skill_gate_relaxed": False,
            "official_closures": 0, "npc_locked": True}


if __name__ == "__main__":
    print(json.dumps(derive(), sort_keys=True))
