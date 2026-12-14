"""Read-only review of the #786 controlled observations. No engine or save access.

From the PET checkout run python tools/pet_settlement_review.py --html > review.html
The source member + JSON pointer identifies an observation. Neither the payload
nor a slot nor an event sequence number is a global battle identifier.
"""
import argparse
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
from pathlib import Path
from uuid import UUID
import sys

if __package__:
    from .pet_settlement_observer import POST_REBIRTH, SOURCES
else:
    from pet_settlement_observer import POST_REBIRTH, SOURCES

SOURCE = Path(__file__).resolve().parents[1] / "evidence/source-screen"
LIFECYCLE = "b1a4900ebab5d3797c3a3d26303c6376843e40b4f2abf9e0dddd0726d6d8f6cf"
EVENTS = "432e5b0a73907b6c6b9d9af751c7b1230d110ad39057ed59cf87663e3ff79070"
FIELD = "independent_pet_participation"


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def canonical(value):
    return (json.dumps(value, sort_keys=True) + "\n").encode()


def source_members(root=SOURCE):
    """Recover both original derived members byte for byte, including the newline."""
    old = (root / "recovered25-source-lifecycle-r5.json").read_bytes()
    delta = (root / "recovered25-independent-participation-r1.json").read_bytes()
    events = (root / "recovered25-source-presentation-events-r1.json").read_bytes()
    report, branches = json.loads(old), json.loads(delta)
    require(FIELD not in report and canonical(report) == old and canonical(branches) == delta,
            "overlap or noncanonical lifecycle inputs")
    full = canonical({**report, FIELD: branches})
    require(sha256(full).hexdigest() == LIFECYCLE, "lifecycle member mismatch")
    require(sha256(events).hexdigest() == EVENTS, "event member mismatch")
    return full, events


@dataclass(frozen=True)
class Observation:
    key: str
    attacker: str
    battle_slot: int
    sequence: int
    target: int
    damage: int
    hp_before: int
    hp_after: int
    pet_exp: int
    before: tuple
    after: tuple

    @property
    def hp_lost(self):
        return self.hp_before - self.hp_after


def check_origin(t):
    require(t["native_action_code"] is None and t["native_action_mapping_verified"] is False,
            "unsupported native action claim")


def check_reload(t):
    check_origin(t)
    require(t["phase"] == "save_reloaded" and t["battle_events"] == [] and t["changes"] == []
            and t["default_slot_before"] == t["default_slot_after"], "reload contains side effects")


def observe(key, t, before, award, *, independent):
    """Constrain this one controlled normal hit. No general damage or growth rule inferred."""
    check_origin(t)
    require(t["phase"] == "battle_settled" and t["default_slot_before"] is None
            and t["default_slot_after"] is None and len(t["changes"]) == 1, "settlement scope")
    change, = t["changes"]
    require(change["kind"] == "slot_changed" and change["slot"] == 0 and change["before"] == before,
            "broken owner state chain")
    after = change["after"]
    require(all(after[k] == before[k] for k in ("template_id", "variant_id", "graphic_id")),
            "pet identity changed")
    events = t["battle_events"]
    wait = ("player", 0, 11, "wait")
    enemy = ("enemy:120:0", 10, 11, "wait" if independent else "skipped_dead")
    expected = ([wait, enemy, ("pet:0", 1, 1, "normal")] if independent
                else [("player", 0, 1, "normal"), enemy])
    require(len(events) == len(expected), "extra or missing action")
    for i, (e, fields) in enumerate(zip(events, expected, strict=True)):
        require(e["sequence"] == i and e["capture_resolution_present"] is False
                and (e["participant_id"], e["battle_slot"], e["command1"], e["result"]) == fields,
                "actor, order or command mismatch")
        if e["command1"] == 11:
            require(e["damage"] == 0 and all(e[k] is None for k in
                    ("resolved_target_slot", "target_hp_before", "target_hp_after")),
                    "non-attack carries a hit")
    hit, = (e for e in events if e["command1"] == 1)
    require((hit["resolved_target_slot"], hit["target_hp_before"], hit["target_hp_after"]) == (10, 1, 0)
            and hit["damage"] == (1 if independent else 148), "wrong target, damage or HP")
    start, end = [(row["level"], row["exp"], row["max_exp"]) for row in (before, after)]
    # At most one level boundary in these observations. Check, never apply, the award.
    crossed = end[0] - start[0]
    require(crossed in (0, 1) and award == (3 if independent else 1)
            and end[1] + crossed * start[2] == start[1] + award
            and 0 <= end[1] < end[2] and end[2] == {1: 2, 2: 6}.get(end[0]),
            "inconsistent award or level boundary")
    return Observation(key, hit["participant_id"], hit["battle_slot"], hit["sequence"],
                       hit["resolved_target_slot"], hit["damage"], hit["target_hp_before"],
                       hit["target_hp_after"], award, start, end)


def audit(report, stream):
    """Two alternative trials from one baseline, plus one separate two-battle series."""
    p = report[FIELD]
    require(p["schema"] == "stoneage.pet.recovered25.independent-participation.r1"
            and all(p[k] is True for k in ("source_loaded", "same_baseline_retained", "controlled_rng",
                "controlled_commands", "controlled_enemy_hp", "npc_locked"))
            and all(p[k] is False for k in ("native_action_mapping_verified", "original_runtime_verified",
                "natural_participation_verified", "official_identity_verified")), "trial qualification")
    require([t["phase"] for t in stream] == ["capture_settled", "save_reloaded", "battle_settled",
            "battle_settled", "save_reloaded", "rebirth_settled", "save_reloaded"], "phase order")
    for t in stream:
        check_origin(t)
        if t["phase"] == "save_reloaded":
            check_reload(t)
    # The runtime indexes slots by int. JSON object keys are strings.
    # Require exactly one unambiguous zero key, including its exact type.
    slots = p["baseline"]["slots"]
    require(type(slots) is dict and len(slots) == 1, "ambiguous baseline slot")
    key, = slots
    require((type(key) is int and key == 0) or (type(key) is str and key == "0"),
            "invalid baseline slot")
    baseline = slots[key]
    require(p["baseline"] == {"default_slot": None, "slots": {key: baseline}}
            and stream[0]["changes"] == [{"slot": 0, "kind": "slot_added", "before": None, "after": baseline}]
            and (p["variant"], p["template"], p["graphic"]) ==
                (baseline["variant_id"], baseline["template_id"], baseline["graphic_id"]) == (119, 113, 100297)
            and (baseline["level"], baseline["exp"], baseline["max_exp"]) == (1, 0, 2),
            "capture baseline mismatch")
    trials = p["modes"]
    require(set(trials) == {"independent", "mounted_only"}, "unexpected trial set")
    observations = []
    for name in ("independent", "mounted_only"):
        m = trials[name]
        require(m["owner_slot"] == 0 and m["saved_pet_equal"] is True and
                (m["source_enemy_variant"], m["source_enemy_template"], m["source_enemy_level"],
                 m["controlled_enemy_hp"], m["enemy_reward_exp"]) == (120, 113, 3, 1, 3), "trial context")
        check_reload(m["reload_event"])
        record = observe(SOURCES[name, 1],
                         m["transition"], baseline, m["pet_exp_award"], independent=name == "independent")
        require((record.attacker, record.battle_slot) == (m["attacker"], m["battle_slot"]),
                "summary disagrees with actual actor")
        observations.append(record)
    require(len(report["battle_results"]) == 2, "expected two successive battles")
    before = baseline
    for pos, result in enumerate(report["battle_results"], start=2):
        t = stream[pos]
        record = observe(SOURCES["progression", pos-1], t, before, result["ride_award"],
                         independent=False)
        require(record.after == (result["level"], result["remaining_exp"], result["next_threshold"])
                and record.after[0] - record.before[0] == result["levels_gained"]
                and (result["enemy_exp"], result["enemy_level"], result["enemy_variant"]) == (3, 3, 120),
                "series disagrees with lifecycle")
        observations.append(record)
        before = t["changes"][0]["after"]
    return tuple(observations)


def audit_inbox(inbox, report, stream):
    """Consume the actual notices and verify them against their producer paths."""
    return audit_primary_notices(inbox.snapshot(), report, stream)


def audit_primary_notices(notices, report, stream):
    """The four source paths admitted by the #796 offline report."""
    from copy import deepcopy
    require(tuple((n.branch, n.number) for n in notices) == tuple(SOURCES), "incomplete observation")
    trial_copy, stream_copy = deepcopy(report), deepcopy(stream)
    for notice in notices:
        value = notice.transition()
        if notice.branch == "progression":
            stream_copy[notice.number + 1] = value
        else:
            trial_copy[FIELD]["modes"][notice.branch]["transition"] = value
    require(canonical(trial_copy) == canonical(report) and canonical(stream_copy) == canonical(stream),
            "settlement delivery disagrees with its producer")
    return audit(trial_copy, stream_copy)


def load_observations(root=SOURCE):
    return audit(*(json.loads(b) for b in source_members(root)))


DELIVERY_RECEIPT = "recovered25-settlement-delivery-r1.json"
DELIVERY_SHA256 = "611d755ded705ba24e0aef7d3125060ef6e33f8c95c8c1dbf241f79016d63d77"


FULL_RECEIPT = "recovered25-settlement-delivery-r2.json"
FULL_SHA256 = "ad322e0cf5437269b15e3d3817740942f87d91aa4da0a480aa77b82d949bde0d"


def post_rebirth_members(receipt, stream):
    """#803 matched each earlier action list byte for byte. Restore only measured differences."""
    from copy import deepcopy
    rows = []
    for key, diff in zip(POST_REBIRTH, receipt["post_rebirth_deltas"], strict=True):
        require((diff["branch"], diff["ordinal"]) == key, "misdirected rebirth record")
        branch, ordinal = key
        t = deepcopy(stream[ordinal + 1])
        for point in ("before", "after"):
            require(set(diff[point]) == {"hp", "max_hp"}, "unexpected rebirth override")
            t["changes"][0][point].update(diff[point])
        t["growth"] = diff["growth"]
        payload = json.dumps(t, allow_nan=False, sort_keys=True, separators=(",", ":")).encode()
        rows.append(dict(branch=branch, ordinal=ordinal, source_summary=POST_REBIRTH[key],
                         event_sequences=[e["sequence"] for e in t["battle_events"]],
                         payload_sha256=sha256(payload).hexdigest(), transition=t))
    return rows


def delivery_members(receipt, original):
    """Reconstruct the two distinct run receipts using the four existing source paths."""
    report, events = map(json.loads, original)
    members = dict(zip(("pet-source-lifecycle.json", "pet-source-presentation-events.json"),
                       original, strict=True))
    expected = {"delivery-observed.json", "delivery-comparison.json"}
    require(set(receipt["instances"]) == expected, "missing or unknown delivery trial")
    ids = set()
    rows = []
    for (branch, number), source in SOURCES.items():
        t = (events[number + 1] if branch == "progression"
             else report[FIELD]["modes"][branch]["transition"])
        payload = json.dumps(t, allow_nan=False, sort_keys=True, separators=(",", ":")).encode()
        rows.append(dict(branch=branch, ordinal=number, source=source,
                         event_sequences=[e["sequence"] for e in t["battle_events"]],
                         payload_sha256=sha256(payload).hexdigest()))
    extra = receipt["common"].get("post_rebirth", [])
    if "post_rebirth_deltas" in receipt:
        require(extra == post_rebirth_members(receipt, events), "unverified rebirth projection")
    for name, instance in receipt["instances"].items():
        run = UUID(hex=instance["run_id"])
        require(run.version == 4 and run.hex == instance["run_id"], "invalid run identifier")
        ids.update((run, row["branch"], row["ordinal"], seq)
                   for row in rows + extra for seq in row["event_sequences"])
        members[name] = canonical({**receipt["common"], **instance, "settlements": rows})
    require(len(ids) == (34 if extra else 18), "run or event identity collision")
    require({k: {"bytes": len(v), "sha256": sha256(v).hexdigest()} for k, v in members.items()}
            == receipt["members"], "archived delivery member mismatch")
    return members


def load_delivery(root=SOURCE, *, full=False):
    path, digest = (FULL_RECEIPT, FULL_SHA256) if full else (DELIVERY_RECEIPT, DELIVERY_SHA256)
    data = (root / path).read_bytes()
    require(sha256(data).hexdigest() == digest, "unreviewed delivery receipt")
    receipt = json.loads(data)
    original = source_members(root)
    if full:
        receipt["common"]["post_rebirth"] = post_rebirth_members(receipt, json.loads(original[1]))
    delivery_members(receipt, original)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--html", action="store_true", help="write the offline review to stdout")
    parser.add_argument("--delivery", action="store_true", help="include the eight verified #803 settlements")
    args = parser.parse_args()
    delivery = load_delivery(full=True) if args.delivery else None
    records = load_observations()
    if args.html:
        if __package__:
            from .pet_settlement_report import render
        else:
            from pet_settlement_report import render
        sys.stdout.buffer.write(render(records, delivery=delivery).encode("utf-8"))
    else:
        rows = [dict(asdict(r), hp_lost=r.hp_lost) for r in records]
        print(json.dumps(rows if delivery is None else dict(observations=rows, delivery=delivery), indent=2))


if __name__ == "__main__":
    main()
