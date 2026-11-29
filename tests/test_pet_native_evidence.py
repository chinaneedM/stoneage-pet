"""Negative controls and append-only behavior against actual R25 source records."""
import copy
import json
import unittest
from tools.pet_native_evidence import ROOT, INDEX, compare, read_local, validate, summary, git_blob

class NativeEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.index = json.loads(read_local(INDEX))
    def test_actual_receipts(self):
        rows,_=validate(self.index,read_local)
        pilot=[x for x in rows if x["batch"].startswith("r25-acquisition-")]
        self.assertEqual(summary(pilot)["source_scoped_template_keys"],14)
        self.assertEqual(summary(pilot)["evidence_positions"],38)
        self.assertEqual(len([x for x in pilot if x["template_id"]==115]),3)
        self.assertTrue(all(x["record"]["retain_strict_gap"] for x in pilot))
    def test_duplicate_and_tamper(self):
        bad=copy.deepcopy(self.index)
        bad["entries"].append(copy.deepcopy(bad["entries"][0]))
        with self.assertRaises(ValueError):
            validate(bad,read_local)
        bad["entries"][-1]["id"]="other-id"
        with self.assertRaises(ValueError):
            validate(bad,read_local)
        with self.assertRaises(ValueError):
            validate(self.index,lambda p:read_local(p)+b"\n")
    def test_native_append_and_rollback(self):
        base=copy.deepcopy(self.index)
        candidate=copy.deepcopy(base)
        e=copy.deepcopy(base["entries"][0])
        e["id"]="synthetic-test-only"
        e["operation"]="NEW_SOURCE_CONTEXT"
        e["source"]["path"]="evidence/sources/test-only.json"
        row=copy.deepcopy(json.loads(read_local(base["entries"][0]["source"]["path"]))["rows"][0])
        data={"schema":"stoneage.pet.native_context_source.r1","pc_only":True,"original_assets_published":False,
              "provenance":{"url":"https://example.invalid/synthetic-test","publication_date":"2000-01-01","source_kind":"SYNTHETIC_TEST_NOT_NEW_HISTORICAL_EVIDENCE"},"reopen_reason":"test","rows":[row]}
        raw=json.dumps(data).encode()
        e["source"]["git_blob"]=git_blob(raw)
        e["record_count"]=1
        candidate["entries"].append(e)
        reader=lambda p:raw if p==e["source"]["path"] else read_local(p)
        self.assertEqual(compare(base,candidate,read_local,reader),1)
        rows,_=validate(candidate,reader)
        self.assertEqual(len(rows),len(validate(base,read_local)[0])+1)
        self.assertEqual(summary(rows)["source_scoped_template_keys"],14)
        with self.assertRaises(ValueError):
            compare(candidate,base,reader,read_local)
        row["official_acquisition_verified"]=True
        bad_raw=json.dumps(data).encode()
        e["source"]["git_blob"]=git_blob(bad_raw)
        with self.assertRaises(ValueError):
            validate(candidate,lambda p:bad_raw if p==e["source"]["path"] else read_local(p))
    def test_old_prefix_and_policy(self):
        bad=copy.deepcopy(self.index)
        bad["entries"][0]["role"]="GAP_SNAPSHOT"
        with self.assertRaises(ValueError):
            compare(self.index,bad,read_local,read_local)
        self.assertEqual(compare(self.index,self.index,read_local,read_local),0)

if __name__=="__main__":
    unittest.main()
