"""Independent, offline replay of archived fixture writes; no executable needed."""
import hashlib
import json
import struct
from collections import Counter
import unittest
from tools.pet_native_evidence import read_local, git_blob

BASE = "evidence/source-screen/recovered25-"

def sha256(data):
    return hashlib.sha256(data).hexdigest()

def rebuild(row, selector, changes=()):
    # Reconstruct the ten initial records from the R6 input table, not R9 outputs.
    stride, work = 9380, 8052
    body = bytearray(stride * 10)
    start = row["controlled_actor"] * stride
    def put(offset, value):
        struct.pack_into("<i", body, start + offset, value)
    put(0, 1)
    fields = {8:20, 9:row["gold_record_after"], 10:500, 54:1, 79:row["controlled_field79"], 87:selector}
    fields.update(changes)
    for field, value in fields.items():
        put(4 + 4 * int(field), value)
    for offset in (1216, 7356):
        for slot in range(20 if offset == 1216 else 5):
            put(offset + 4 * slot, -1)
    for index, value in ((77, row["pending_exp77"]), (83, -1), (183, row["controlled_field183"])):
        put(work + 4 * index, value)
    return body, start

def replay(report, caller, controls):
    live = {c["key"]:c for c in caller["cases"] if not c["returned"]}
    actual = {(v["key"], v["selector"]):v for v in report["cases"]}
    assert len(actual) == len(report["cases"]) == 54
    assert set(actual) == {(k,s) for k in live for s in (0,4,-1)}
    assert len(live) == 18 and report["original_cases"]==28 and report["early_returns"]==10
    assert all(sha256(json.dumps(v,separators=(",",":")).encode())==k
               for k,v in report["actor_write_traces"].items())
    old = next(v for v in controls["cases"] if v["actor"]==7 and v["variant"]=="baseline")
    result = Counter()
    for (key, selector), sample in actual.items():
        row = live[key]
        body, start = rebuild(row, selector)
        assert sha256(body)==sample["entry_sha256"], (key,selector,'entry')
        assert sample['gold_before']==row['controlled_gold9']
        assert sample['gold_entry']==sample['gold_after']==row['gold_record_after']
        assert sample['pending_exp']==row['pending_exp77'] and sample['exp']==0
        writes = report['actor_write_traces'][sample['write_trace']]
        assert len(writes)==sample['actor_writes']==87+(selector==-1)
        assert sample['global_writes']==22
        assert all(sample[x] for x in ('same_cpu','caller_row_matched','whole_actor_pool_matches','whole_image_matches','battle_and_item_pool_unchanged'))
        assert sample['return_observed']==(selector==-1)
        assert sample['return_value']==(1 if selector==-1 else None)
        absent=Counter(o['offset'] for o in old['writes'])-Counter(w[0] for w in writes)
        assert absent==Counter({8128:1,8132:1})
        for offset, before, after in writes:
            assert 0<=offset<9380 and offset%4==0
            assert struct.unpack_from('<i',body,start+offset)[0]==before
            struct.pack_into('<i',body,start+offset,after)
        assert sha256(body)==sample["after_sha256"],(key,selector,"result")
        assert struct.unpack_from('<i',body,start+44)[0]==0
        assert struct.unpack_from('<i',body,start+40)[0]==row['gold_record_after']
        assert struct.unpack_from('<i',body,start+8052+77*4)[0]==row['pending_exp77']
        assert sample['slots']==([] if selector==-1 else [selector])
        if selector==-1:
            assert sample['boundary']==[{'kind':'before_status_call','site':5368494}]
        else:
            assert sample['boundary']==[{'kind':'unqualified_actor_read','site':4428759,'field':2,'actor':-1}]
        delta=row['gold_record_after']-row['controlled_gold9']
        result[selector,(delta>0)-(delta<0)]+=1
    for selector in (0, 4, -1):
        assert [result[selector, sign] for sign in (-1, 0, 1)] == [2, 11, 5]

def archived(revision):
    name = BASE + "payout-compliance-" + revision
    receipt = json.loads(read_local(name + "-receipt.json"))
    data = read_local(name + ".json")
    assert receipt["raw_path"] == name + ".json"
    assert len(data) == receipt["raw_bytes"]
    assert sha256(data) == receipt["raw_sha256"]
    assert git_blob(data) == receipt["raw_git_blob"]
    assert receipt["zip_crc_verified"] and receipt["job_log_payload_git_blob_matches_independent_zip"]
    report = json.loads(data)
    assert report["source_member_sha256"] == receipt["source_member_sha256"]
    for item in (receipt, report):
        assert not item["full_native_payout"] and item["official_closures"] == 0 and item["npc_locked"]
    assert not receipt["natural_selector_initializer_proven"] and not receipt["status_delivery_executed"]
    return receipt, report


def expected_profiles(controls):
    """Use the earlier independent R9 observations, never the R2 predictions."""
    profiles = {}
    for row in controls["cases"]:
        if row["actor"] != 7:
            continue
        kind = row["variant"]
        fields = {str(i): row["fixed_numeric_inputs"][str(i)] for i in range(12, 17)}
        limit = {"baseline": 32, "higher_stats": 45}[kind]
        assert [v["after"] for v in row["changed_words"] if v["offset"] == 8104] == [limit]
        for tag, hp in (("low", 20), ("equal", limit), ("one_over", limit + 1), ("high", 500)):
            profiles[kind + "_" + tag] = dict(inputs={**fields, "10": hp},
                                               selectors=[0, 4, -1] if tag == "low" else [-1])
        if kind == "baseline":
            for key in ("12", "13", "14", "15"):
                profiles["only_" + key] = dict(inputs={key: fields[key]}, selectors=[-1])
    return profiles


def replay_numeric(report, caller, controls, prior):
    profiles = expected_profiles(controls)
    assert report["profiles"] == profiles
    live = {r["key"]: r for r in caller["cases"] if not r["returned"]}
    previous = {(r["key"], r["selector"]): r for r in prior["cases"]}
    target = {(label, s, key) for label, p in profiles.items() for s in p["selectors"] for key in live}
    cases = report["cases"]
    assert len(cases) == len(target) == 288
    assert {(r["profile"], r["selector"], r["key"]) for r in cases} == target
    traces = report["actor_write_traces"]
    assert set(traces) == {r["write_trace"] for r in cases}
    assert all(sha256(json.dumps(v, separators=(",", ":")).encode()) == k for k, v in traces.items())
    assert report["status_call"] == prior["status_call"] == 5368494
    assert report["caller_return"] == prior["caller_return"] == 5368482

    # The two write counts and the observed HP differ independently. In particular,
    # only_13 has no extra writes but still retains nonzero HP.
    isolated = {"only_12": (0, ()), "only_13": (20, ()),
                "only_14": (7, (8128,)), "only_15": (5, (8132,))}
    for sample in cases:
        key, label, selector = sample["key"], sample["profile"], sample["selector"]
        values = profiles[label]["inputs"]
        row, first = live[key], previous[key, selector]
        body, start = rebuild(row, selector, {int(k): v for k, v in values.items()})

        def read(offset):
            return struct.unpack_from("<i", body, start + offset)[0]

        assert sample["checks_passed"] is True and sample["global_writes"] == 22
        assert sha256(body) == sample["entry_sha256"], (label, key, selector, "entry")
        assert read(44) == sample["hp_in"] == values.get("10", 500)
        assert sample["gold_before"] == row["controlled_gold9"]
        assert sample["gold_entry"] == read(40) == row["gold_record_after"]
        assert sample["pending_exp"] == read(8360) == row["pending_exp77"]
        writes = traces[sample["write_trace"]]
        assert len(writes) == sample["actor_writes"]
        if label in isolated:
            limit, extra = isolated[label]
        else:
            limit = 32 if label.startswith("baseline_") else 45
            extra = (8128, 8132)
        offsets = Counter(w[0] for w in prior["actor_write_traces"][first["write_trace"]])
        assert Counter(w[0] for w in writes) == offsets + Counter(extra)
        for offset, before, after in writes:
            assert 0 <= offset < 9380 and offset % 4 == 0 and read(offset) == before
            struct.pack_into("<i", body, start + offset, after)
        assert sha256(body) == sample["after_sha256"], (label, key, selector, "result")
        assert read(44) == sample["hp_out"] == min(sample["hp_in"], limit)
        assert read(8104) == sample["work13"] == limit
        assert read(40) == sample["gold_after"] == sample["gold_entry"]
        assert read(8360) == sample["pending_exp"] and read(236) == sample["exp"] == 0
        assert read(352) == selector
        for field in ("field87_sites", "return_observed", "return_value", "slots", "boundary"):
            assert sample[field] == first[field], (label, key, selector, field)


class PayoutComplianceArchive(unittest.TestCase):
    def setUp(self):
        if not __debug__:
            self.fail("This evidence replay requires Python assertions")
        self.caller = read_local(BASE + "native-getexpgold-entry-r6.json")
        self.controls = read_local(BASE + "native-player-compliance-r9.json")

    def test_54_handoffs_and_exact_caller_page_delta(self):
        receipt, report = archived("r1")
        self.assertEqual(sha256(self.caller), report["caller_sha256"])
        self.assertEqual(sha256(self.controls), report["control_sha256"])
        caller = json.loads(self.caller)
        self.assertEqual(caller["exe_sha256"], report["source_member_sha256"])
        replay(report, caller, json.loads(self.controls))
        self.check_caller_delta(receipt)

    def check_caller_delta(self, receipt):
        # The acquisition page changed. Retain only that delta and prove
        # the entire second report can be reconstructed byte for byte.
        delta = receipt["caller_archive_delta"]
        self.assertTrue(delta["all_other_fields_identical"])
        caller = json.loads(self.caller)
        page, = caller["source"]["pages"]
        page.update(bytes=delta["source_pages_0_bytes"], sha256=delta["source_pages_0_sha256"])
        fresh = (json.dumps(caller, sort_keys=True) + "\n").encode()
        self.assertEqual(len(fresh), delta["raw_bytes"])
        self.assertEqual(sha256(fresh), delta["raw_sha256"])
        self.assertEqual(git_blob(fresh), delta["raw_git_blob"])

    def test_reject_missing_case_mutated_record_and_inventory_drift(self):
        for fault in ("missing", "record", "items", "selector", "gold", "pending", "trace"):
            _, report = archived("r1")
            row = report["cases"][0]
            if fault == "missing":
                report["cases"].pop()
            elif fault == "record":
                row["after_sha256"] = row["entry_sha256"]
            elif fault == "items":
                row["battle_and_item_pool_unchanged"] = False
            elif fault == "selector":
                row["selector"] = 4
            elif fault == "gold":
                row["gold_after"] += 1
            elif fault == "pending":
                row["pending_exp"] += 1
            else:
                report["actor_write_traces"][row["write_trace"]][0][2] += 1
            with self.subTest(fault=fault), self.assertRaises(AssertionError):
                replay(report, json.loads(self.caller), json.loads(self.controls))

    def test_288_paired_numeric_controls(self):
        receipt, report = archived("r2")
        prior_receipt, prior = archived("r1")
        self.assertEqual(report["caller_sha256"], sha256(self.caller))
        self.assertEqual(report["control_sha256"], sha256(self.controls))
        self.assertEqual(report["prior_r1_sha256"], prior_receipt["raw_sha256"])
        self.assertEqual(report["source_member_sha256"], prior["source_member_sha256"])
        for field in ("raw_bytes", "raw_sha256", "raw_git_blob"):
            self.assertEqual(receipt["prior_r1_rerun"][field], prior_receipt[field])
        caller = json.loads(self.caller)
        self.check_caller_delta(receipt)
        replay_numeric(report, caller, json.loads(self.controls), prior)
        cases = report["cases"]
        self.assertEqual(len(cases), receipt["whole_actor_arrays_rebuilt"])
        self.assertEqual(len(report["profiles"]), receipt["profiles"])
        self.assertEqual(len({r["key"] for r in cases}), receipt["live_callers"])
        self.assertEqual(sum(r["actor_writes"] for r in cases), receipt["actor_writes_replayed"])
        self.assertEqual(receipt["controls"], {
            "no_selection_returned": sum(r["return_observed"] for r in cases),
            "first_empty_stopped": sum(r["slots"] == [0] for r in cases),
            "last_empty_stopped": sum(r["slots"] == [4] for r in cases),
        })
        observed = receipt["observed_hp"]
        for name in ("baseline", "higher_stats"):
            pairs = {(r["hp_in"], r["hp_out"]) for r in cases if r["profile"].startswith(name + "_")}
            self.assertEqual(observed[name], [list(pair) for pair in sorted(pairs)])
        self.assertEqual(observed["input_500_one_field"], {
            r["profile"][5:]: r["hp_out"] for r in cases if r["profile"].startswith("only_")
        })

    def test_numeric_rejects_incomplete_pairs_and_false_outcomes(self):
        _, prior = archived("r1")
        for fault in ("duplicate", "profile", "hp", "limit", "writes", "boundary", "gold",
                      "pending", "exp", "slot", "entry", "after", "guard"):
            _, report = archived("r2")
            row = report["cases"][0]
            if fault == "duplicate":
                report["cases"][-1] = row
            elif fault == "profile":
                report["profiles"][row["profile"]]["inputs"]["12"] += 1
            elif fault == "writes":
                report["actor_write_traces"][row["write_trace"]][0][2] += 1
            else:
                field, value = {
                    "hp": ("hp_out", 0), "limit": ("work13", 20), "gold": ("gold_after", 1),
                    "boundary": ("boundary", []), "slot": ("slots", []),
                    "pending": ("pending_exp", 1), "exp": ("exp", 1),
                    "entry": ("entry_sha256", ""), "after": ("after_sha256", ""),
                    "guard": ("checks_passed", False),
                }[fault]
                row[field] = value
            with self.subTest(fault=fault), self.assertRaises(AssertionError):
                replay_numeric(report, json.loads(self.caller), json.loads(self.controls), prior)
