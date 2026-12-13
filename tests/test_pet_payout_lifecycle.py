"""Cross-check retained measurements. Synthetic players never become historical witnesses."""
from collections import Counter
from copy import deepcopy
from hashlib import sha256
import json
import unittest

from tools.pet_native_evidence import git_blob, read_local

BASE = "evidence/source-screen/"
SOURCES = ("loaded-master-creator-bridge", "loaded-master-creation-return",
           "loaded-master-capture", "source-lifecycle")


def inputs():
    reports = []
    for kind in SOURCES:
        name = BASE + "recovered25-" + kind
        record = json.loads(read_local(name + "-receipt.json"))
        raw = read_local(name + ".json")
        assert record["raw_path"] == name + ".json"
        assert record["raw_sha256"] == sha256(raw).hexdigest()
        assert record["raw_git_blob"] == git_blob(raw)
        assert record["raw_matches_job_log"] and record["crc_verified"]
        reports.append(json.loads(raw))
    return reports


def compare_source(bridge, creator, capture, lifecycle):
    assert len({v["archive_sha256"] for v in (bridge, creator, capture, lifecycle)}) == 1
    assert len({v["exe_sha256"] for v in (bridge, creator, capture)}) == 1
    raw = read_local(BASE + "recovered25-loaded-master-creation-return.json")
    assert sha256(raw).hexdigest() == capture["accepted_creator_report_sha256"]
    assert all(bridge[k] == creator[k] for k in ("saved_source_inputs", "loaded_records", "birth_preallocation"))
    original = creator["creation"]["birth_fields_after"]
    data = creator["saved_source_inputs"]
    variant, template = data["instance"]["values"], data["template"]["values"]
    assert variant["ID"] == capture["instance"] == lifecycle["capture_variant"] == 119
    assert variant["TEMPNO"] == template["TEMPNO"] == original["template"] == 113
    assert original["template"] == capture["template"] == lifecycle["template"]
    assert original["level"] == lifecycle["capture_level"] == 1
    assert capture["separate_controlled_cpu_contexts"] and capture["controlled_owner_roster_and_battle"]
    assert not capture["historical_official_deployment_verified"] and not lifecycle["historical_official_deployment_verified"]
    assert lifecycle["scripted_rng"] and lifecycle["controlled_hp"] and lifecycle["source_skill_identity_only"]
    assert lifecycle["save_reload_verified"] and not lifecycle["full_original_process_started"]
    cases = {row["case"]: row for row in capture["cases"]}
    assert len(cases) == len(capture["cases"]) == 5
    assert len({r["source_record_sha256"] for r in cases.values()}) == 1
    assert len({r["transfer_sha256"] for r in cases.values()}) == 1
    assert set(original) == {"allocpoint", "dexterity", "level", "modai", "petrank", "strength",
                             "template", "toughness", "variable_ai", "vital"}
    for key, expected in (("ordinary_success", -4000), ("equal_owner_level", -1300),
                          ("low_charm_success", 0)):
        row = cases[key]
        assert row["result"] is True and row["wild_in_use_after"] == 0
        pet = row["owned"]
        assert pet["birth_fields"] == {**original, "variable_ai": expected}
        assert pet["roster"].count(pet["index"]) == 1
        assert pet["index"] == 5 and pet["roster"].index(pet["index"]) == 2
        assert pet["owner_index"] == 1
    for key in ("full_roster", "score_rejection"):
        row = cases[key]
        assert row["result"] is False and row["owned"] is None and row["wild_in_use_after"] == 1
        assert row["variable_ai_updates"] == []
    ordinary = cases["ordinary_success"]["owned"]
    assert lifecycle["capture_fixed_ai"] == ordinary["fixed_ai"]
    assert lifecycle["capture_variable_ai"] == ordinary["birth_fields"]["variable_ai"]
    assert lifecycle["initial_threshold"] == 2
    assert [(r["ride_award"], r["level"], r["remaining_exp"], r["next_threshold"])
            for r in lifecycle["battle_results"]] == [(1, 1, 1, 2), (1, 2, 0, 6)]
    assert lifecycle["final_variable_ai"] == -3500 and lifecycle["refreshed_loyalty"] == 64


def compare_retry(rows):
    assert set(rows) == {"99", "100", "101"}
    for key, row in rows.items():
        amount = int(key)
        prior, after = row["baseline"], row["after_retry"]
        assert row["pending_exp"] == {"player": 0, "pet:0": amount}
        assert row["pending_items"] == [501]
        assert row["baseline_disk_sha256"] == row["after_interrupted_replace_sha256"]
        assert row["after_retry_disk_sha256"] != row["baseline_disk_sha256"]
        assert row["projection_sha256"] == after["player_sha256"]
        assert prior["pet_identity"] == after["pet_identity"] == [700, 88]
        assert prior["inventory"] == {"5": 205, "7": 207}
        assert after["inventory"] == {**prior["inventory"], "6": 501}
        assert Counter(after["inventory"].values())[501] == 1
        for field, expected in (("gold", 101), ("player_exp", 0), ("pet_slot", 0),
                                ("hp", 10), ("mp", 17), ("skill_count", 1)):
            assert prior[field] == after[field] == expected
        assert (prior["level"], prior["exp"], prior["max_exp"]) == (4, 0, 100)
        assert prior["local_profile"] is None and after["local_profile"] == "per_level"
        assert row["only_marker_changed"] and row["legacy_exp"] == amount
        assert (after["level"], after["exp"], after["max_exp"], after["variable_ai"]) == {
            "99": (4, 99, 100, 1), "100": (5, 0, 900, 501), "101": (5, 1, 900, 501)
        }[key]


class PayoutLifecycle(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not __debug__:
            raise RuntimeError("Archive comparisons require assertions")
        cls.reports = inputs()
        cls.receipt = json.loads(read_local(BASE + "local-pet-lifecycle-r5-receipt.json"))
        cls.rows = cls.receipt["synthetic_rows"]

    def test_archive_and_synthetic_results_have_separate_scopes(self):
        compare_source(*self.reports)
        compare_retry(self.rows)
        receipt = self.receipt
        # The observer sorted integer award keys before JSON serialization.
        # A second text sort would move "99" behind "101".
        self.assertEqual(list(self.rows), ["99", "100", "101"])
        self.assertEqual(receipt["synthetic_rows_sha256"], sha256(
            (json.dumps(self.rows, indent=2) + "\n").encode()).hexdigest())
        for kind in SOURCES:
            source = BASE + "recovered25-" + kind
            pin = receipt["source_receipts"][kind]
            self.assertEqual(pin["receipt_git_blob"], git_blob(read_local(source + "-receipt.json")))
            self.assertEqual(pin["raw_sha256"], sha256(read_local(source + ".json")).hexdigest())
        self.assertFalse(receipt["same_individual_across_reports"])
        self.assertFalse(receipt["historical_rule_independently_verified"])
        self.assertFalse(receipt["natural_selector_initializer_proven"])
        self.assertFalse(receipt["full_native_payout"])
        self.assertTrue(receipt["npc_locked"])
        self.assertEqual(receipt["official_closures"], 0)

    def test_reject_wrong_owner_duplicate_slot_and_false_coverage(self):
        for kind in ("slot", "missing", "birth", "owner", "promotion", "override"):
            reports = deepcopy(self.reports)
            active = reports[2]["cases"][0]["owned"]
            if kind == "slot":
                active["roster"][0] = active["index"]
            elif kind == "missing":
                reports[2]["cases"].pop()
            elif kind == "birth":
                active["birth_fields"]["dexterity"] += 1
            elif kind == "owner":
                active["owner_index"] += 1
            elif kind == "promotion":
                reports[3]["historical_official_deployment_verified"] = True
            else:
                reports[3]["capture_variant"] = 700
            with self.subTest(fault=kind), self.assertRaises(AssertionError):
                compare_source(*reports)

    def test_reject_item_duplication_stale_save_and_swapped_profiles(self):
        for kind in ("item", "stale", "exp", "profile", "identity", "gold"):
            rows = deepcopy(self.rows)
            row = rows["100"]
            after = row["after_retry"]
            if kind == "item":
                after["inventory"]["8"] = 501
            elif kind == "stale":
                row["after_interrupted_replace_sha256"] = row["after_retry_disk_sha256"]
            elif kind == "exp":
                after["exp"] = 100
            elif kind == "profile":
                after["local_profile"] = "legacy_cumulative"
            elif kind == "identity":
                after["pet_identity"] = [119, 113]
            else:
                after["gold"] += 1
            with self.subTest(fault=kind), self.assertRaises(AssertionError):
                compare_retry(rows)
