"""Verify what the saved controls can establish without running an external program."""
from collections import Counter
from copy import deepcopy
import hashlib
import json
import unittest
from tools.pet_native_evidence import git_blob, read_local

BASE = "evidence/source-screen/recovered25-"
PRIOR = "native-addexpitem-r3"
ITEMS = ("native-addexpitem-r4", "native-item-routing-r1", "native-item-overflow-probe-r3")
OVERFLOW = ("native-item-overflow-probe-r1", "native-item-overflow-probe-r2")
PLAYER = "native-player-compliance-r9"
SELECT = "native-battle-pet-selector-r2"
START = "starter-new-game-candidate-run"
GUARD, SAVE, LOST = "native-logout-save-guard-r1", "native-logout-save-request-r1", "native-lost-pet-save-r1"
CALLER = "native-getexpgold-entry-r6"
HANDOFFS = ("payout-compliance-r1", "payout-compliance-r2")
INPUTS = (PRIOR, *ITEMS, *OVERFLOW, PLAYER, SELECT, START, GUARD, SAVE, LOST, CALLER, *HANDOFFS)


def inputs():
    data = {name: read_local(BASE + name + ".json") for name in INPUTS}
    return ({k: json.loads(raw) for k, raw in data.items()},
            {k: hashlib.sha256(raw).hexdigest() for k, raw in data.items()})


def check_identity(records):
    # A package can contain multiple members. The starter report only names the package.
    member = records[CALLER]["exe_sha256"]
    package = records[SELECT]["archive_sha256"]
    for name in INPUTS:
        item = records[name]
        assert item["official_closures"] == 0 and item["npc_locked"] is True
        if "archive_sha256" in item:
            assert item["archive_sha256"] == package
        if name == START:
            assert item["archive_sha256"] == package and item["controlled_player_and_rng"]
            assert not item["full_original_process_started"] and not item["native_starter_grant_equivalence"]
            continue
        if name in HANDOFFS:
            assert item["source_member_sha256"] == member and not item["full_native_payout"]
        elif name in (SELECT, GUARD, SAVE, LOST):
            assert item["executable_sha256"] == member
        else:
            assert item["source"]["witness"]["member_sha256"] == member
            if name != PLAYER:
                assert item["exe_sha256"] == member


def item_observations(records):
    previous = records[PRIOR]["cases"]
    assert len(previous) == 53 and previous == records[ITEMS[0]]["cases"][:53]
    groups = [records[name]["cases"] for name in ITEMS]
    assert [len(g) for g in groups] == [77, 12, 19]
    for name in OVERFLOW:
        # Earlier versions reused the first 16 keys. Do not add them as new samples.
        assert [x["key"] for x in records[name]["cases"]] == [x["key"] for x in groups[-1][:16]]
    rows = [x for g in groups for x in g]
    assert len({x["key"] for x in rows}) == len(rows) == 108
    seeded = [x for x in rows if "initial_ai" in x]
    assert all(x["fixed_after"]["7"]["87"] == -1 for x in seeded)
    reads, stops = [], []
    for row in rows:
        for event, target in (("calls", reads), ("boundary", stops)):
            for call in row[event]:
                if call.get("args", [])[:2] != [7, 87]:
                    continue
                assert call["names"] == ["CHAR_getInt"] and call["function"] == "BATTLE_getRidePet"
                if event == "calls":
                    assert "initial_ai" in row and call["value"] == -1
                else:
                    assert "initial_ai" not in row and call["kind"] == "unqualified_call"
                target.append(row["key"])
    assert len(reads) == len(set(reads)) == 26 and len(stops) == len(set(stops)) == 10
    assert len(seeded) == 55
    nonzero = Counter(x["initial_ai"] for x in seeded if x["initial_ai"])
    assert nonzero == {-10000: 4, 9990: 2, 10000: 2}
    return dict(distinct_cases=len(rows), controlled_87=len(seeded), observed_87_reads=len(reads),
                stopped_before_read=len(stops), nonzero_18=sum(nonzero.values()))


def selection_observations(report):
    assert not report["source_field_name_verified"] and not report["live_protocol_delivery"]
    rows = report["cases"]
    counts = Counter()
    for name, row in rows.items():
        category = name.split(":")[0]
        slot, seed = row["slot"], row["seed"]
        written = category in ("owned", "clear")
        counts[category] += 1
        calls = row["field23_accessor_calls"]
        assert row["returned"] == (category != "invalid")
        assert bool(row["boundary"]) == (category == "invalid")
        if written:
            call, = calls
            assert call["names"] == ["CHAR_setInt"] and call["stack_args"][-3:] == [1, 23, slot]
            assert row["writes"] == [[1, 96, seed, slot]]
            assert (slot == -1) == (category == "clear")
            assert row["owned"] == (slot != -1)
            if row["owned"]:
                assert slot in range(5) and row["owner_roster"][slot] == 2
            counts["changed" if seed != slot else "same_value"] += 1
        else:
            assert not calls and not row["writes"]
        assert row["owner_field23_after"] == (slot if written else seed)
        assert row["pool_changed"] == (written and seed != slot)
    assert counts == dict(owned=15, clear=3, missing=5, battle=6, invalid=3, changed=12, same_value=6)
    return dict(counts)


def player_observations(report):
    observed = set()
    for row in report["cases"] + report["field87_controls"]:
        if "only_input_delta" in row:
            delta = row["only_input_delta"]
            assert delta["from"] == 0 and delta["integer_field"] == 87 and delta["to"] in (4, -1)
            value = delta["to"]
        else:
            value = row["integer_field87"]
            assert value == 0
        observed.add((row["actor"], row["variant"], value))
        assert row["returned"] == (value == -1)
        if value == -1:
            assert row["return_value"] == 1 and not row["boundary"] and not row["slot_returns"]
        else:
            assert row["slot_returns"] == [dict(slot=value, eax=4294967295)]
            stop, = row["boundary"]
            assert stop["kind"] == "unqualified_actor_read" and stop["actor"] == -1
    assert len(report["cases"]) == 6 and len(report["field87_controls"]) == 12
    assert observed == {(actor, v, slot) for actor in (1, 4, 7)
                        for v in ("baseline", "higher_stats") for slot in (-1, 0, 4)}
    return dict(controls=len(observed), natural_initial_value=None)


def save_observations(records):
    def rows(name):
        cases = records[name]["cases"]
        return list(cases.values()) if isinstance(cases, dict) else cases
    guards, saves, lost = rows(GUARD), rows(SAVE), rows(LOST)
    assert [len(v) for v in (guards, saves, lost)] == [2, 8, 7]
    assert all(v["first_boundary"] for v in guards)
    assert all(v["actor_pool_unchanged"] and v["controlled_save_return"] in (0, 1) for v in saves)
    assert sum(len(v["save_requests"]) for v in saves) == 3
    file_attempts = 0
    for row in lost:
        calls = {v["name"] for v in row["lost_pet_probe"]["controlled_calls"]}
        assert "CHAR_makePetStringFromPetIndex" in calls
        if "fopen" in calls:
            assert "fclose" in calls
            file_attempts += 1
        else:
            assert calls == {"CHAR_makePetStringFromPetIndex"}
    assert file_attempts == 6
    return dict(guard_stops=len(guards), request_cases=len(saves), controlled_requests=3,
                controlled_pet_serializers=len(lost), simulated_file_attempts=file_attempts,
                player_round_trip_verified=False)


def status_observations(records):
    # A target name alone picks two different calls. Match the caller and return site.
    caller = records[CALLER]
    def windows(section, name):
        return [w for w in caller[section]["call_windows"] if w["call"]["names"] == [name]]
    service = "CHAR_send_P_StatusString"
    inner, = windows("exp_function", service)
    outer, = windows("function", service)
    prior, = windows("exp_function", "CHAR_complianceParameter")
    assert inner["call"]["target"] == outer["call"]["target"]
    assert inner["call"]["site"] != outer["call"]["site"]
    assert inner["before"][-4][0] == prior["call"]["site"]
    assert inner["before"][-3][0] == prior["call"]["return"]
    assert inner["before"][-2][2] == "edx, 0x200000"
    assert outer["before"][-2:] != inner["before"][-2:]
    results = []
    for name in HANDOFFS:
        report = records[name]
        assert report["caller_return"] == prior["call"]["return"]
        assert report["status_call"] == inner["call"]["site"]
        rows = report["cases"]
        for r in rows:
            stop, = r["boundary"]
            if r["return_observed"]:
                assert r["selector"] == -1 and r["return_value"] == 1
                assert stop == dict(kind="before_status_call", site=report["status_call"])
            else:
                assert r["selector"] in (0, 4) and stop["kind"] == "unqualified_actor_read"
                assert stop["actor"] == -1 and r["return_value"] is None
        results.append(sum(r["return_observed"] for r in rows))
    assert results == [18, 216]
    return dict(distinct_status_sites=2, stops_before_inner_call=results,
                observed_delivery=False, runtime_arguments_recorded=False)


def evaluate(records):
    check_identity(records)
    return dict(items=item_observations(records), player=player_observations(records[PLAYER]),
                battle_selection=selection_observations(records[SELECT]),
                saves=save_observations(records), status=status_observations(records))


class PayoutProvenance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not __debug__:
            raise RuntimeError("Evidence checks require assertions")
        cls.records, cls.hashes = inputs()

    def test_cross_report_provenance(self):
        receipt = json.loads(read_local(BASE + "payout-provenance-r3-receipt.json"))
        self.assertEqual(receipt["input_sha256"], self.hashes)
        self.assertEqual(receipt["source_member_sha256"], self.records[CALLER]["exe_sha256"])
        self.assertEqual(receipt["source_package_sha256"], self.records[SELECT]["archive_sha256"])
        self.assertEqual(receipt["observations"], evaluate(self.records))
        self.assertFalse(receipt["valid_owned_field87_observed"])
        registered = receipt["observations"]["items"]
        correction = receipt["correction"]
        self.assertEqual(correction["affected_keys"], registered["controlled_87"])
        self.assertEqual(correction["changed_words"], registered["controlled_87"] + registered["nonzero_18"])
        self.assertEqual(correction["fixture_keys"], registered["distinct_cases"])
        self.assertFalse(receipt["natural_selector_initializer_proven"])
        self.assertFalse(receipt["status_delivery_executed"])
        self.assertFalse(receipt["full_native_payout"])
        self.assertTrue(receipt["npc_locked"])
        self.assertEqual(receipt["official_closures"], 0)
        self.assertEqual(set(receipt["reruns"]), set(ITEMS[1:]))
        for name, report in receipt["reruns"].items():
            old = deepcopy(self.records[name])
            page, = old["source"]["pages"]
            page.update(bytes=report["page_bytes"], sha256=report["page_sha256"])
            # Preserve the archive's numeric key order, including "8" before "10".
            raw = (json.dumps(old) + "\n").encode()
            self.assertEqual(len(old["cases"]), report["rows"])
            self.assertEqual(len(raw), report["raw_bytes"])
            self.assertEqual(hashlib.sha256(raw).hexdigest(), report["raw_sha256"])
            self.assertEqual(git_blob(raw), report["raw_git_blob"])
            self.assertTrue(report["zip_crc_verified"] and report["log_payload_matches_zip"])

    def test_rejects_mixed_fields_and_unearned_claims(self):
        for name, path, value in (
            (GUARD, ("executable_sha256",), "other"),
            (START, ("controlled_player_and_rng",), False),
            (OVERFLOW[1], ("cases", 0, "key"), "duplicate"),
            (SELECT, ("cases", "owned:4:0", "field23_accessor_calls", 0, "stack_args", 3), 87),
            (SELECT, ("cases", "owned:4:4", "writes"), []),
            (SELECT, ("cases", "missing:4", "writes"), [[1, 96, 4, 4]]),
            (PLAYER, ("field87_controls", 0, "only_input_delta", "from"), -1),
            (ITEMS[0], ("cases", 53, "fixed_after", "7", "87"), 0),
            (HANDOFFS[1], ("status_call",), 5371549),
            (HANDOFFS[1], ("full_native_payout",), True),
        ):
            with self.subTest(name=name, path=path):
                modified = {**self.records, name: deepcopy(self.records[name])}
                node = modified[name]
                for part in path[:-1]:
                    node = node[part]
                self.assertNotEqual(node[path[-1]], value)
                node[path[-1]] = value
                with self.assertRaises(AssertionError):
                    evaluate(modified)
