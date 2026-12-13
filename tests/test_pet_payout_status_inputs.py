"""Offline cross-check of the input observations. Does not invoke the status service."""
import hashlib
import json
import struct
import unittest

from tools.pet_native_evidence import git_blob, read_local
from tools.pet_recovered25_payout_compliance_audit import checked_arguments

BASE = "evidence/source-screen/recovered25-"
NAME = BASE + "payout-status-inputs-r4"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def verify_bindings(report, caller, archives):
    def site(section):
        window, = [w for w in caller[section]["call_windows"]
                   if w["call"]["names"] == ["CHAR_send_P_StatusString"]]
        return window["call"]

    inner, outer = site("exp_function"), site("function")
    assert inner["target"] == outer["target"] and inner["site"] != outer["site"]
    assert report["inner_site"] == inner["site"]
    assert report["excluded_outer_site"] == outer["site"]
    live = {r["key"]: r for r in caller["cases"] if not r["returned"]}
    assert len(live) == 18
    observation, = report["observations"]
    assert observation["other_stack_bytes_unchanged"] is True
    assert observation["stack_bytes_checked"] == 196608
    assert observation["argument_bytes"] == 8
    assert observation["relative_steps"] == [[0, 3], [3, 5], [8, 4]]
    assert observation["relative_stack_writes"] == [[0, 0, 4, 7], [8, 4, 4, 2097152]]
    assert set(report["by_archive_row"]) == set(archives) == {"r1", "r2"}
    totals = {}
    for stage, archive in archives.items():
        assert report["caller_return"] == archive["caller_return"]
        assert report["inner_site"] == archive["status_call"]
        assert report["source_member_sha256"] == archive["source_member_sha256"] == caller["exe_sha256"]
        rows = archive["cases"]
        refs = report["by_archive_row"][stage]
        assert len(refs) == len(rows)
        reached = 0
        for row, ref in zip(rows, refs, strict=True):
            original = live[row["key"]]
            stop, = row["boundary"]
            if row["selector"] in (0, 4):
                assert ref is None and not row["return_observed"]
                assert stop["kind"] == "unqualified_actor_read" and stop["actor"] == -1
                continue
            assert row["selector"] == -1 and row["return_observed"] and row["return_value"] == 1
            assert type(ref) is int and ref == 0
            assert stop == dict(kind="before_status_call", site=inner["site"])
            assert observation["previous_words"] == original["boundary"][0]["args"][:2]
            assert observation["observed_words"] == [original["controlled_actor"], 2097152]
            assert row["pending_exp"] == original["pending_exp77"] and row["exp"] == 0
            assert row["gold_after"] == original["gold_record_after"] == row["gold_entry"]
            reached += 1
        totals[stage] = dict(reached=reached, guarded=len(rows) - reached)
    assert totals == {"r1": dict(reached=18, guarded=36), "r2": dict(reached=216, guarded=72)}
    return totals


class PayoutStatusInputs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not __debug__:
            raise RuntimeError("Replay requires assertions")
        cls.raw = read_local(NAME + ".json")
        cls.receipt = json.loads(read_local(NAME + "-receipt.json"))
        cls.caller_raw = read_local(BASE + "native-getexpgold-entry-r6.json")
        cls.inputs = {key: read_local(BASE + "payout-compliance-" + key + ".json")
                      for key in ("r1", "r2")}
        cls.caller = json.loads(cls.caller_raw)
        cls.archives = {key: json.loads(raw) for key, raw in cls.inputs.items()}

    def test_archive_bindings_and_all_four_payloads(self):
        report, receipt = json.loads(self.raw), self.receipt
        self.assertEqual(report["caller_sha256"], sha(self.caller_raw))
        self.assertEqual(report["archived_sha256"], {k: sha(v) for k, v in self.inputs.items()})
        self.assertEqual(report["source_member_sha256"], receipt["source_member_sha256"])
        self.assertEqual(verify_bindings(report, self.caller, self.archives), receipt["observed"])
        for obj in (receipt, report):
            for flag in ("status_delivery_executed", "full_native_payout", "natural_selector_initializer_proven"):
                self.assertIs(obj[flag], False)
            self.assertTrue(obj["npc_locked"])
            self.assertEqual(obj["official_closures"], 0)
        # Only the acquisition page changed in the fresh caller report.
        delta = receipt["payloads"]["PAYOUT"]
        fresh = json.loads(self.caller_raw)
        page, = fresh["source"]["pages"]
        page.update(bytes=delta["page_bytes"], sha256=delta["page_sha256"])
        caller_bytes = (json.dumps(fresh, sort_keys=True) + "\n").encode()
        for tag, raw in (("PAYOUT", caller_bytes), ("STATUS", self.raw),
                         ("HANDOFF", self.inputs["r1"]), ("NUMERIC", self.inputs["r2"])):
            evidence = receipt["payloads"][tag]
            self.assertTrue(evidence["zip_crc_verified"] and evidence["job_payload_identical"])
            self.assertEqual(len(raw), evidence["raw_bytes"])
            self.assertEqual(git_blob(raw), evidence["raw_git_blob"])
            self.assertEqual(sha(raw), evidence["raw_sha256"])

    def test_numeric_inputs_cover_multiple_outcomes_for_the_same_pair(self):
        report = json.loads(self.raw)
        pairs = zip(self.archives["r2"]["cases"], report["by_archive_row"]["r2"], strict=True)
        rows = [row for row, ref in pairs if ref is not None]
        self.assertEqual(len(rows), 216)
        self.assertEqual({row["key"] for row in rows},
                         {r["key"] for r in self.caller["cases"] if not r["returned"]})
        delta = [row["gold_after"] - row["gold_before"] for row in rows]
        contrast = dict(increased=sum(v > 0 for v in delta), unchanged=delta.count(0),
                        decreased=sum(v < 0 for v in delta),
                        nonzero_hp=sum(v["hp_out"] > 0 for v in rows),
                        zero_hp=sum(v["hp_out"] == 0 for v in rows),
                        pending_exp=sorted({v["pending_exp"] for v in rows}))
        self.assertEqual(contrast, self.receipt["r2_contrast"])

    def test_excludes_other_caller_mutated_words_and_false_coverage(self):
        for fault in ("outer", "skipped", "empty", "actor", "flag", "guard", "omitted", "alias"):
            report = json.loads(self.raw)
            refs = report["by_archive_row"]["r2"]
            seen = report["observations"][0]
            if fault == "outer":
                report["inner_site"] = report["excluded_outer_site"]
            elif fault == "empty":
                refs[refs.index(None)] = 0
            elif fault in ("skipped", "alias"):
                refs[refs.index(0)] = None if fault == "skipped" else False
            elif fault == "actor":
                seen["observed_words"][0] = 0
            elif fault == "flag":
                seen["observed_words"][1] += 1
            elif fault == "guard":
                seen["other_stack_bytes_unchanged"] = False
            else:
                refs.pop()
            with self.subTest(fault=fault), self.assertRaises(AssertionError):
                verify_bindings(report, self.caller, self.archives)

    def test_observation_checks_every_byte_and_the_same_value_store(self):
        before = bytearray(40)
        prior = [7, 5926920]
        struct.pack_into("<ii", before, 8, *prior)
        after = bytearray(before)
        struct.pack_into("<i", after, 12, 2097152)
        steps = [(0, 3), (3, 5), (8, 4)]
        writes = [(0, 0, 4, 7), (8, 4, 4, 2097152)]
        args = (before, after, 8, steps, writes, prior)
        self.assertEqual(checked_arguments(*args)["observed_words"], [7, 2097152])
        for index, replacement in ((2, 9), (3, steps[1:]), (4, writes[1:]),
                                   (5, [4, prior[1]]), (1, after[:-1]), (2, -1)):
            changed = list(args)
            changed[index] = replacement
            with self.assertRaises(AssertionError):
                checked_arguments(*changed)
        for byte in range(len(after)):
            changed = bytearray(after)
            changed[byte] ^= 1
            with self.subTest(byte=byte), self.assertRaises(AssertionError):
                checked_arguments(before, changed, *args[2:])
