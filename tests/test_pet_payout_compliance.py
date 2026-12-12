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
        # The acquisition page changed. Retain only that delta and prove
        # the entire second report can be reconstructed byte for byte.
        delta = receipt["caller_archive_delta"]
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
