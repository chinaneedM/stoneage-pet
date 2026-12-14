"""Cross-check already archived, derived selection evidence. No client or server execution."""
import argparse
from collections import Counter
from hashlib import sha1, sha256
import json
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "evidence/source-screen"
SELECTOR = "recovered25-native-battle-pet-selector-r2.json"
SCREEN = "recovered25-native-field23-source-screen.json"
FOLLOW = "recovered25-native-follow-field23-matrix.json"
PUBLIC_PINS = {
    SELECTOR: "54bf58948d4a2d97ab0bc501ab8e8d022c9877f5",
    SCREEN: "ede5793c7dc3e6171b222a2dc45c3406534687d5",
    FOLLOW: "c33fb464c97b9e45da68390276c86945f90f2578",
    "recovered25-independent-participation-r1.json": "6eea53826b7fb28fcc94916be6280e094815b587",
}
OTHER_PINS = {
    "research/recovered/STONEAGE-PARTY-PET-ENTRY-FUNCTION-RUNTIME-ACCEPTANCE-R1.json":
        "adbde9631c860003ebbc207a99efd17498b27b6d",
    "research/recovered/STONEAGE-PARTY-PET-REALHEADER-ACCEPTANCE-R1.json":
        "865c51013bad7d3989a1e48d678882b92691249c",
}


def check(value, message):
    if not value:
        raise ValueError(message)


def load_pinned(base, pins):
    data = {}
    for name, want in pins.items():
        raw = (base / name).read_bytes()
        check(sha1(b"blob %d\0" % len(raw) + raw).hexdigest() == want, "changed " + name)
        data[name] = json.loads(raw)
    return data


def check_selector(selector, screen, follow):
    for k in ("archive_sha256", "executable_sha256"):
        check(selector[k] == screen[k] == follow[k], "carrier mismatch")
    raw = (DATA / FOLLOW).read_bytes()
    check(selector["matrix_sha256"] == screen["matrix_sha256"] == sha256(raw).hexdigest(),
          "wrong matrix dependency")
    check(all(d["source_field_name_verified"] is False and d["official_closures"] == 0
              for d in (selector, screen, follow)), "overstated archive")
    check(selector["live_protocol_delivery"] is False, "not a live protocol test")
    ks, = [r for r in screen["selected_windows"] if "lssproto_KS_recv" in r["names"]]
    receiver = selector["receiver"]
    check(ks["window_sha256"] == receiver["sha256"] and ks["start"] == receiver["start"]
          and ks["end"] == receiver["end"], "receiver window mismatch")
    for edges in (ks["edges"], receiver["calls"]):
        call, = [r for r in edges if "PET_SelectBattleEntryPet" in r["names"]]
        check(call["target"] == selector["selector"]["start"], "no selector identity")
    check(follow["source_integer_index"] == 23 and follow["source_byte_offset"] == 96,
          "different numeric field")
    counts = Counter()
    cases = selector["cases"]
    expected = {f"owned:{i}:{seed}" for i in range(5) for seed in (-1, i, (i+1) % 5)}
    expected.update(f"{k}:{v}" for k, values in (
        ("clear", (-1, 0, 4)), ("missing", range(5)), ("invalid", (-2, 5, 6)),
        ("battle", range(-1, 5))) for v in values)
    check(set(cases) == expected, "wrong selector coverage")
    for name, c in cases.items():
        group, value, *other = name.split(":")
        slot = -1 if group == "clear" else int(value)
        seed = int(other[0]) if other else int(value) if group == "clear" else 4
        owned = group == "owned" or (group == "battle" and slot >= 0)
        check((c["slot"], c["seed"], c["owned"], c["battle_work0"]) ==
              (slot, seed, owned, int(group == "battle")), "case inputs")
        check(c["owner_roster"] == [2 if owned and i == slot else -1 for i in range(5)],
              "fixture occupancy")
        counts[group] += 1
        accepted = group in ("owned", "clear")
        if group == "invalid":
            # A register value at the observation boundary is not a return.
            check(c["returned"] is False and len(c["boundary"]) == 1 and
                  c["boundary"][0]["kind"] == "unadmitted_code", "unfinished selector case")
        else:
            check(c["returned"] is True and not c["boundary"] and c["error"] is None
                  and c["eax"] == int(accepted), "wrong completed result")
            counts["completed"] += 1
        check(c["owner_field23_after"] == (slot if accepted else seed), "field mismatch")
        check(c["pool_changed"] is (accepted and slot != seed), "same-value write miscounted")
        writes = c["field23_accessor_calls"]
        if accepted:
            check(len(writes) == 1 and writes[0]["names"] == ["CHAR_setInt"]
                  and writes[0]["stack_args"][-3:] == [1, 23, slot]
                  and c["writes"] == [[1, 96, seed, slot]], "wrong selection write")
            counts["changed" if slot != seed else "rewritten_same_value"] += 1
        else:
            check(not writes and not c["writes"], "unexpected state change")
    # Join matching follow examples only. These are isolated observations,
    # never consecutive calls from a single live character.
    for i in range(5):
        ok = follow["cases"][f"empty:slot{i}:field{i}"]
        fail = follow["cases"][f"empty_failure:slot{i}:field{i}"]
        check((ok["native_return"], ok["owner_field23_after"]) == (1, -1)
              and (fail["native_return"], fail["owner_field23_after"]) == (0, i),
              "matching follow counterexample")
    return dict(counts)


def compare(public, other):
    counts = check_selector(public[SELECTOR], public[SCREEN], public[FOLLOW])
    trials = public["recovered25-independent-participation-r1.json"]
    independent = trials["modes"]["independent"]
    mounted = trials["modes"]["mounted_only"]
    check(trials["baseline"]["default_slot"] is None and trials["controlled_commands"]
          and trials["natural_participation_verified"] is False, "wrong trial qualification")
    for mode, actor, pos in ((independent, "pet:0", 1), (mounted, "player", 0)):
        t = mode["transition"]
        attack, = [e for e in t["battle_events"] if e["command1"] == 1]
        check((mode["owner_slot"], mode["attacker"], mode["battle_slot"]) == (0, actor, pos)
              and (attack["participant_id"], attack["battle_slot"]) == (actor, pos)
              and t["native_action_code"] is None and not t["native_action_mapping_verified"],
              "trial actor or binding mismatch")
    check(not any(e["participant_id"] == "pet:0" for e in mounted["transition"]["battle_events"])
          and mounted["pet_exp_award"] == 1, "mounted reward is not a pet turn")
    isolated, headers = (other[p] for p in OTHER_PINS)
    check(isolated["pinned_source_commits"] == headers["pinned_profiles"]
          and isolated["scenarios_each_profile"] == 13 and isolated["controlled_actor_battle_admission_stubs"]
          and isolated["conclusion"] == headers["conclusion"] == "success"
          and headers["original_entrance_only"] and not headers["original_jss1999_taiwan_v1_proven"]
          and headers["real_pet_battle_slot"] == 5, "separate profile bounds")
    return dict(selector=counts, matching_follow_pairs=5, controlled_trial_position=1,
                separate_header_fixture_position=5, original_field_name_verified=False,
                recovered25_auto_entry_verified=False, same_carrier_position_equivalence=False,
                official_identity_closures=0, native_action_code=None, npc_locked=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--shared", required=True, type=Path)
    print(json.dumps(compare(load_pinned(DATA, PUBLIC_PINS),
                             load_pinned(p.parse_args().shared, OTHER_PINS)), sort_keys=True))
