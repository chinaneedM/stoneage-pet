"""Compare the reusable offline selection component with accepted native evidence."""
from hashlib import sha256
import json
from pathlib import Path
import unittest

from tools.pet_recovered25_starter_selection import Recovered25StarterSelection

ROOT = Path(__file__).resolve().parents[1] / "evidence/source-screen"


def read(stem):
    payload = (ROOT / (stem+".json")).read_bytes()
    receipt = json.loads((ROOT / (stem+"-receipt.json")).read_bytes())
    assert sha256(payload).hexdigest() == receipt["raw_sha256"]
    return json.loads(payload)


FALLBACK = read("recovered25-starter-default-fallback")
LOOKUP = read("recovered25-starter-lookup-replay")
INDEX = {c["selected_id"]: c["native_lookup_index"] for c in LOOKUP["cases"]}


class StarterSelectionTests(unittest.TestCase):
    def compare(self, runtime, witness):
        self.assertEqual(runtime.cells, tuple(witness["initial"]))
        calls = []
        def lookup(enemy):
            calls.append(enemy)
            return INDEX[enemy]
        plans = runtime.plan(witness["controlled_elder"], lookup)
        expected = [v if v > 0 else -1 for v in witness["final"]]
        self.assertEqual(calls, expected)
        self.assertEqual([(p.slot,p.enemy_id,p.master_index) for p in plans],
                         [(i,v,INDEX[v]) for i,v in enumerate(expected)])
        self.assertEqual(runtime.cells, tuple(witness["final"]))

    def test_native_independent_defaults(self):
        self.assertEqual(len(FALLBACK["cases"]),6)
        for case in FALLBACK["cases"]:
            with self.subTest(elder=case["controlled_elder"]):
                self.compare(Recovered25StarterSelection(),case)

    def test_native_same_process_and_reset(self):
        runtime = Recovered25StarterSelection()
        for case in FALLBACK["same_process_sequence"]:
            self.compare(runtime,case)
        self.assertEqual(runtime.cells,(2,0,0,0,0))
        self.assertEqual(Recovered25StarterSelection().cells,(0,0,0,0,0))

    def test_empty_slot_not_resolved(self):
        with self.assertRaises(ValueError):
            Recovered25StarterSelection().plan(0,lambda _:0)

    def test_verified_domain(self):
        runtime=Recovered25StarterSelection()
        for slot in (-1,5,True):
            with self.assertRaises(ValueError):
                runtime.getter(slot)
        for elder in (1<<31,True):
            with self.assertRaises(ValueError):
                runtime.plan(elder,INDEX.__getitem__)


if __name__ == "__main__":
    unittest.main()
