"""Bounded replay of pinned descendant reward dispatcher; no official RNG inference."""
import json
import unittest
from pathlib import Path
from collections import Counter

RECEIPT=Path(__file__).resolve().parents[1]/"evidence/source-screen/descendant-necklace-reward-dispatch.json"

def field(slots,index):
    if index <= 0 or not slots:
        raise ValueError("nonempty positive-index numeric list required")
    return (slots[index-1],True) if index<=len(slots) else (slots[-1],False)

def pick(slots,raw_rand):
    n=1
    while field(slots,n)[1]:
        n+=1
    i=raw_rand%n or n
    return field(slots,i)

class TestDispatch(unittest.TestCase):
    def test_boundary(self):
        self.assertEqual(field([1,2,3],4),(3,False))
        self.assertEqual(pick([1,2,3],0),(3,False))
        self.assertEqual(pick([1,2,3],3),(3,True))
        self.assertEqual([pick([19629],i)[0] for i in range(2)],[19629,19629])
    def test_routes(self):
        j=json.loads(RECEIPT.read_text())
        self.assertFalse(j["same_deployment_verified"])
        for r in j["conditional_replay"]["routes"]:
            actual=[pick(r["slots"],i)[0] for i in range(1,11)]
            self.assertEqual(actual,r["effective_slots"])
            self.assertEqual(Counter(actual),{x["id"]:x["count"] for x in r["counts"]})
            self.assertEqual(sorted(Counter(actual).values()),[1,1,2,2,4])
        self.assertTrue(j["raw_script"]["exact_bytes_verified"])
        probe=j["raw_script"]["probe_result"]
        self.assertEqual(probe["verified_git_sha1"],j["raw_script"]["expected_blob"])
        self.assertEqual(probe["verified_size"],j["raw_script"]["expected_size"])
        self.assertEqual(len(probe["numeric_lines"]),10)
        self.assertEqual(probe["conclusion"],"success")
    def test_verified_literal_routes(self):
        j=json.loads(RECEIPT.read_text())
        lines={x["line"]:(x["command"],x["operand"]) for x in j["raw_script"]["probe_result"]["numeric_lines"]}
        for r in j["descendant_literal_replay"]["routes"]:
            self.assertEqual(lines[r["reward_line"]],("GetRandItem",str(r["slots"][0])))
            self.assertEqual(lines[r["consumption_line"]],("DelItem",str(r["consumed_item"])+"*1"))
            self.assertEqual([pick(r["slots"],i)[0] for i in range(2)],r["effective_slots"])
            self.assertEqual(len(set(r["effective_slots"])),1)
        self.assertEqual(lines[120],("GetPet","1479"))
        self.assertEqual(lines[122],("EndSetFlg","70"))
        self.assertFalse(j["descendant_literal_replay"]["helper_grant"]["namespace_and_identity_verified"])
        self.assertEqual(j["summary"]["new_official_closures"],0)
if __name__=="__main__":
    unittest.main()
