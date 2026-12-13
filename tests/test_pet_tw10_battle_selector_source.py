"""Public derived receipt integrity and parser regressions; private source is not in CI."""
import hashlib
import json
from pathlib import Path
import struct
import unittest
from tools.pet_tw10_battle_selector_source import parse_spr

ROOT = Path(__file__).resolve().parents[1]
RECEIPT = ROOT / "evidence/source-screen/tw10-battle-selector-source-r1.json"


class SourceSelectorTests(unittest.TestCase):
    def test_receipt(self):
        raw = RECEIPT.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
            "934e2bee5e46a947ac5420ed66d53122047905236424c4d83c53034f7a2635cd")
        r = json.loads(raw)
        self.assertEqual(r["native"]["command_dispatch_va"]["H"], 0x436532)
        self.assertEqual(r["native"]["direct_calls_va"]["0x437469"], 0x43c380)
        self.assertEqual(r["native"]["direct_calls_va"]["0x43c52f"], 0x446390)
        self.assertEqual(len(r["native"]["windows"]), 21)
        s = r["spr"]
        self.assertEqual((s["groups"],s["headers"],s["frames"]), (464,39065,242085))
        h = s["sentinel"]
        self.assertEqual((h["all_headers"],h["mixed_headers"],h["all_positions"],
            h["mixed_positions"],h["headers_with_marker_on_sentinel"]),(1042,1,3491,1,144))
        t = s["target"]
        self.assertEqual((t["headers"],t["frames"]), (56,1032))
        self.assertEqual([x["direction"] for x in t["attack_rows"]], list(range(8)))
        for i, row in enumerate(t["attack_rows"]):
            self.assertEqual((row["sequence"],row["action"],row["frames"],row["countdown"]),(i*7,0,8,6))
            self.assertEqual(row["nonzero_words"],[[3,1],[4,78],[5,10000]])
            self.assertEqual(row["sentinel_positions"],[])
        for k in ("original_instruction_execution","original_game_playback",
                  "recovered25_same_deployment_verified","official_pet_identity_verified",
                  "original_tick_milliseconds_verified","original_sentinel_render_verified"):
            self.assertIs(r[k],False)

    @staticmethod
    def fixture():
        # One all-sentinel header with marker, one mixed header with distinct event.
        p = struct.pack("<HHII",0,0,64,1)+struct.pack("<IhhH",0xffffffff,0,0,10000)
        p += struct.pack("<HHII",1,0,64,2)+struct.pack("<IhhH",123,1,-1,1)
        p += struct.pack("<IhhH",0xffffffff,0,0,10006)
        return struct.pack("<IIH2x",100297,0,2),p

    def test_sentinel_positions_not_dropped(self):
        i,p = self.fixture()
        r = parse_spr(i,p)
        self.assertEqual((r["headers"],r["frames"]),(2,3))
        h = r["sentinel"]
        self.assertEqual((h["all_headers"],h["mixed_headers"],h["headers_with_marker_on_sentinel"]),(1,1,2))
        self.assertEqual(r["target"]["attack_rows"][1]["sentinel_positions"],[1])
        self.assertEqual(r["target"]["attack_rows"][1]["nonzero_words"],[[0,1],[1,10006]])

    def test_reject_truncation_and_trailing_data(self):
        i,p = self.fixture()
        for x in (p[:-1],p+b"x"):
            with self.assertRaises(ValueError):
                parse_spr(i,x)

    def test_reject_duplicate_target_pair(self):
        i,p = self.fixture()
        p = p[:22]+struct.pack("<H",0)+p[24:]
        with self.assertRaisesRegex(ValueError,"duplicate direction/action"):
            parse_spr(i,p)

    def test_reject_duplicate_graphic(self):
        i,p = self.fixture()
        with self.assertRaisesRegex(ValueError,"duplicate graphic"):
            parse_spr(i+i,p)


if __name__ == "__main__":
    unittest.main()
