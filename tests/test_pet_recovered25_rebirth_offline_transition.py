"""Replay durable native evidence against the offline state adapter."""
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from tools.pet_recovered25_rebirth_npc_caller_replay import (
    fixtures, pack, TARGET_COMPONENTS, HELPER_COMPONENTS, ITEM_IDS,
)
from tools.pet_recovered25_rebirth_offline_transition import ordinary_rebirth

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "evidence/source-screen/recovered25-rebirth-native-chain-replay.json"
SHA = "499a106af27eacb83dcf34c31eb42c0021053baeb3517d523c63a438088705cb"


def setup(f):
    pets = {}
    if f["target_present"]:
        pets["0"] = {"index": 11, "ints": {"53": 100,
            "61": pack(TARGET_COMPONENTS), "65": 0, "8": 130, "79": f["prior"]},
            "chars": {}, "work": {}}
    for i, h in f["helpers"].items():
        pets[str(i)] = {"index": 20+i, "ints": {"53": h["id"], "8": h["level"],
            "61": pack(HELPER_COMPONENTS), "65": 1},
            "chars": {"3": "owner-key" if h["key"] else "other-key",
                      "4": "owner-name" if h["name"] else "other-name"}, "work": {}}
    return {"owner": {"index": 7, "key": "owner-key", "name": "owner-name"},
            "pets": pets, "inventory": {str(i): v for i, v in enumerate(ITEM_IDS)},
            "event_calls": []}


def run(s, f):
    return ordinary_rebirth(s, template_pet_id=100 if f["template_present"] else 101,
        initnum=20, max_hp=321, offsets=(-2, 2, -1, 1),
        destinations=(0, 1, 2, 3, 0, 1, 2, 3, 0, 1),
        reject_delete_slot=f["delete_failure"],
        reject_creation_index=f["creation_failure"])


class TestRebirthOfflineTransition(unittest.TestCase):
    def test_exact_native_receipt_and_persistence_roundtrip(self):
        raw = RAW.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), SHA)
        d = json.loads(raw)
        self.assertTrue(d["native_total_executed"])
        self.assertTrue(d["native_creation_body_executed_in_this_replay"])
        self.assertTrue(d["external_state_callbacks_stubbed"])
        self.assertFalse(d["full_native_rebirth_execution_verified"])
        self.assertFalse(d["outer_dialogue_eligibility_verified"])
        self.assertFalse(d["original_assets_published"])
        self.assertEqual(d["official_closures"], 0)
        cases = fixtures()
        self.assertEqual([f["name"] for f in cases], [r["fixture"] for r in d["reports"]])
        self.assertEqual(len(cases), 15)
        self.assertEqual(sum(r["result"] for r in d["reports"]), 5)
        for f, r in zip(cases, d["reports"]):
            with self.subTest(fixture=f["name"]), TemporaryDirectory() as tmp:
                before = setup(f)
                after, result, trace = run(before, f)
                self.assertEqual(before, setup(f))
                self.assertEqual(result, r["result"])
                self.assertEqual(trace, r["side_effect_calls"])
                self.assertEqual(sorted(int(k) for k in after["pets"] if k != "0"),
                                 r["remaining_helper_slots"])
                self.assertEqual([after["inventory"][k] for k in sorted(after["inventory"], key=int)],
                                 r["remaining_item_ids"])
                self.assertEqual(after["event_calls"], [71] if result else [])
                if "0" in after["pets"]:
                    target = after["pets"]["0"]
                    self.assertEqual(target["ints"]["79"], r["prior_count_after"])
                    if result:
                        self.assertEqual({k: target["ints"][k] for k in r["target_field_writes"]},
                                         r["target_field_writes"])
                        self.assertEqual({**target["chars"], "owner_index": target["work"]["83"]},
                                         r["owner_field_writes"])
                    else:
                        self.assertEqual(target, before["pets"]["0"])
                # Exercise actual disk IO using an explicitly local JSON
                # adapter snapshot, not the original binary's save format.
                path = Path(tmp) / "state.json"
                path.write_text(json.dumps(after, sort_keys=True), encoding="utf-8")
                loaded = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(loaded, after)
                if result:
                    with self.assertRaisesRegex(ValueError, "fixture domain"):
                        run(loaded, f)  # reset level cannot be reused as level 130

    def test_native_rank_matrix_arithmetic_and_outcomes(self):
        from tools.pet_recovered25_rebirth_npc_caller_replay import TARGET_ID
        path=ROOT/"evidence/source-screen/recovered25-rebirth-rank-matrix.json"
        raw=path.read_bytes()
        receipt=json.loads(path.with_name("recovered25-rebirth-rank-matrix-receipt.json").read_bytes())
        self.assertEqual(hashlib.sha256(raw).hexdigest(),receipt["raw_sha256"])
        d=json.loads(raw)
        self.assertEqual(d["counts"],{"cases":540,"successes":180,"rejections":360})
        self.assertEqual(len(d["cells"]),36)
        self.assertEqual({c["rank"] for c in d["cells"]},set(range(6)))
        # Reconstruct every native report field from actual offline output.
        # Native reports use TARGET=11 and helper slots, not object indices.
        for c in d["cells"]:
            reports=[]
            for f in fixtures():
                before=setup(f)
                target=before["pets"].get("0")
                if target:
                    target["ints"].update({"53":TARGET_ID+c["rank"],
                        "61":c["target_allocpoint"],"65":c["rank"]})
                for k,p in before["pets"].items():
                    if k!="0":
                        p["ints"]["61"]=pack(c["helper_components"])
                saved=json.loads(json.dumps(before))
                after,result,trace=ordinary_rebirth(before,
                    template_pet_id=TARGET_ID+c["rank"]+int(not f["template_present"]),
                    initnum=c["initnum"],max_hp=321,offsets=(-2,2,-1,1),
                    destinations=(0,1,2,3,0,1,2,3,0,1),
                    reject_delete_slot=f["delete_failure"],reject_creation_index=f["creation_failure"])
                self.assertEqual(before,saved)
                # Compare successful arithmetic witnesses directly; all
                # 540 side effects checked by the existing native fixtures
                # and the per-case invariants below, rather than inventing
                # native instrumentation fields in an offline report.
                selected=next((h for _,h in sorted(f["helpers"].items())
                    if h["id"] in ((401,) if f["prior"] else (718,401))
                    and h["level"]==79 and h["key"] and h["name"]),None)
                expected=bool(selected and f["target_present"] and f["template_present"]
                    and f["delete_failure"] is None and not f["creation_failure"])
                self.assertEqual(bool(result),expected)
                if result:
                    w=after["pets"]["0"]["ints"]
                    self.assertEqual(after["event_calls"],[71])
                    self.assertEqual(w["79"],f["prior"]+1)
                    native=c["second"] if f["prior"] else c["first"]
                    self.assertEqual({k:w[k] for k in native},native)
                    self.assertFalse(any(p["ints"]["53"]==selected["id"]
                        for k,p in after["pets"].items() if k!="0"))
                else:
                    self.assertEqual(after["event_calls"],[])
                    self.assertEqual(after["pets"].get("0"),saved["pets"].get("0"))
                reports.append(result)
            self.assertEqual(sum(reports),c["successes"])
        self.assertFalse(d["outer_dialogue_eligibility_verified"])
        self.assertFalse(d["full_original_process_started"])

    def test_failures_are_not_rolled_back(self):
        cases = {f["name"]: f for f in fixtures()}
        f = cases["creation_rejected_after_delete"]
        after, result, _ = run(setup(f), f)
        self.assertEqual(result, 0)
        self.assertNotIn("1", after["pets"])
        self.assertEqual(after["inventory"], setup(f)["inventory"])
        f = cases["later_same_id_delete_failure"]
        after, result, _ = run(setup(f), f)
        self.assertEqual(result, 0)
        self.assertNotIn("1", after["pets"])
        self.assertIn("2", after["pets"])

    def test_unsupported_inputs_refused_without_mutation(self):
        f = fixtures()[0]
        s = setup(f)
        s["pets"]["0"]["ints"]["8"] = 129
        before = json.loads(json.dumps(s))
        with self.assertRaisesRegex(ValueError, "fixture domain"):
            run(s, f)
        self.assertEqual(s, before)


if __name__ == "__main__":
    unittest.main()
