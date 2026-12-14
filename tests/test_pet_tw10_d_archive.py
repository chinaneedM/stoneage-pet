"""Cross-check the archived TW10 D evidence offline. No emulator or source media."""
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / "evidence/source-screen/tw10-d-audit-r1.zip"
DIGEST = "ce65ce8f94e464660b5b09f41a227aa6493a771135f6cf4b13a74e909d676035"
EXE = "cdab9ea049a98bbc96ce93eeaa8b63c688f0c0f0ad8b3183e79d75e47621441a"
NAMES = ("battle-selector-handoff", "d-object-entry", "d-allocator-join",
         "d-selector-entry", "d-frame-join", "d-audit-first", "d-return-first", "d-terminal-first")


class ArchivedDTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raw = ARCHIVE.read_bytes()
        if sha256(raw).hexdigest() != DIGEST:
            raise ValueError("TW10 archive has changed")
        with zipfile.ZipFile(BytesIO(raw)) as z:
            names = [f"pet-tw10-{k}.json" for k in NAMES]
            if z.namelist() != names or z.testzip() is not None:
                raise ValueError("TW10 member list or CRC")
            cls.raw = {k: z.read(name) for k, name in zip(NAMES, names, strict=True)}
        cls.reports = {k: json.loads(v) for k, v in cls.raw.items()}

    def rows(self, name, *keys):
        cases = self.reports[name]["cases"]
        index = {tuple(row[k] for k in keys): row for row in cases}
        self.assertEqual(len(cases), len(index), f"duplicate identities in {name}")
        return index

    def test_lineage(self):
        self.assertEqual(self.reports[NAMES[0]]["inputs"]["source/sa_3.exe"]["sha256"], EXE)
        for name in NAMES[1:]:
            r = self.reports[name]
            self.assertEqual(r["exe_sha256"], EXE)
            self.assertTrue(r["npc_locked"])
            for key in ("full_client_executed", "native_wall_clock_verified", "wall_clock_verified",
                        "original_packet_schema_verified", "actual_audio_output", "rendered_pixels_verified"):
                if key in r:
                    self.assertIs(r[key], False)
        for current, previous, field in ((5, 4, "baseline_sha256"), (6, 5, "audit_sha256"),
                                         (7, 6, "return_sha256")):
            self.assertEqual(self.reports[NAMES[current]][field],
                             sha256(self.raw[NAMES[previous]]).hexdigest())

    def test_partial_stops_and_actual_first_frame_are_separate(self):
        objects, allocation, old_stop, first = [
            self.rows(name, "variant", "actor_index") for name in NAMES[1:5]]
        self.assertEqual(set(objects), {(f"d_{a}_{b}_{n}", s) for a in (0, 1) for b in (0, 1)
                                        for n in (0, 16) for s in range(20)})
        self.assertEqual(objects.keys(), allocation.keys())
        self.assertEqual(set(old_stop), {(f"d_0_0_{n}", i) for n in (0, 16) for i in range(20)})
        self.assertEqual(first.keys(), old_stop.keys())
        for key, obj in objects.items():
            variant, slot = key
            actor = 0x290000 + slot * 512
            self.assertEqual(obj["parsed"], list(map(int, variant.split("_")[1:])))
            self.assertEqual(obj["actor_pointer"], actor)
            self.assertEqual(allocation[key]["source_actor"], actor)
            self.assertEqual(obj["helper_kind"], allocation[key]["helper_kind"])
            if key in first:
                stopped, joined = old_stop[key], first[key]
                self.assertEqual((stopped["stop"], stopped["source_actor"]), (0x433af7, actor))
                self.assertFalse(stopped["selector_body_executed"])
                self.assertEqual(joined["actor"], actor)
                self.assertEqual(joined["first_effect"], allocation[key]["allocated_actor"])
                self.assertEqual(joined["value_before_clamp"], allocation[key]["value_64"])
                self.assertTrue(joined["original_selector_executed"])

    def test_reference_and_interruption(self):
        hands = [r for r in self.reports[NAMES[0]]["cases"] if r["root"] == "command:D"]
        self.assertEqual(sorted(r["direction"] for r in hands), list(range(8)))
        refs = {r["direction"]: r for r in hands}
        for name in NAMES[4:6]:
            for r in self.reports[name]["cases"]:
                ref = refs[r["actor_index"] % 8]
                for field in ("direction", "action", "first_frame", "source_segment_sha256"):
                    self.assertEqual(r[field], ref[field])
                self.assertEqual(r["original_selector_return"], ref["return_va"])
        audit = self.rows(NAMES[5], "warm", "amount", "actor_index")
        self.assertEqual(set(audit), {(w, n, i) for w in (False, True) for n in (0, 1, 16)
                                      for i in range(20)})
        for (warm, amount, slot), r in audit.items():
            self.assertEqual(r["position"], [100 + 7 * slot, 120 + slot])
            self.assertEqual(r["actor"], 0x290000 + slot * 512)
            self.assertEqual((r["value_before_clamp"], r["value_after_clamp"], r["counter"]),
                             (1 - amount, max(0, 1 - amount), 5 + int(amount >= 1)))
            self.assertEqual((r["prior_countdown"], r["no_d_countdown"]), (6, 5) if warm else (0, None))
            self.assertEqual((r["first_frame"]["index"], r["first_frame"]["countdown"]), (1, 0))

    def test_d_continuity(self):
        audit = self.rows(NAMES[5], "warm", "amount", "actor_index")
        returned = self.rows(NAMES[6], "warm", "amount", "slot")
        terminal = self.rows(NAMES[7], "warm", "amount", "slot")
        self.assertEqual(self.reports[NAMES[7]]["first_table_index"], 1)
        self.assertEqual(self.reports[NAMES[7]]["outer_stack_offset"], 32)
        self.assertIs(self.reports[NAMES[7]]["outer_entry_executed"], False)
        self.assertEqual(audit.keys(), returned.keys())
        self.assertEqual(returned.keys(), terminal.keys())
        for key, frame in audit.items():
            warm, amount, slot = key
            ret, end = returned[key], terminal[key]
            pos = len(f"BD {slot:X} 0 0 {amount:X}")
            self.assertEqual(ret["actor_changed_bytes"], [])
            self.assertEqual(ret["link_changed_bytes"], [slot * 512])
            self.assertEqual(ret["steps"], [0x436754, 0x436757, 0x43675a, 0x43675d])
            self.assertEqual((ret["cursor_before"], ret["cursor_after"], ret["esp_delta"]), (pos, pos, 0))
            self.assertEqual((ret["stop"], ret["unexecuted_callee"]), (0x436763, 0x4370b0))
            self.assertEqual(ret["counter_after"], frame["counter"])
            self.assertEqual((end["linked_byte_before"], end["linked_byte_at_call"]), (0x4f, 0x4e))
            self.assertEqual((end["stop"], end["esp_delta"]), (0x436d65, 0))
            self.assertNotIn(end["stop"], end["steps"])
            self.assertEqual(end["cursor_at_stop"], pos)
            self.assertEqual(end["steps"], [0x436768, 0x43676b, 0x43676e, 0x436772, 0x4367a6, 0x4367ac])
            self.assertEqual((end["terminal"], end["cursor_after_reader"], end["reader_low_byte"]),
                             (pos, pos + 1, 255))

    def test_independent_link_controls(self):
        controls = self.reports[NAMES[7]]["separate_common_entry_controls"]
        self.assertEqual(len(controls), 147)
        self.assertEqual({(r["controlled_global"], r["first_active"]) for r in controls},
                         {(m, s) for m in (-1, 0, 147, 148, 149, 150, 151) for s in [*range(20), None]})
        for r in controls:
            slot = r["first_active"]
            self.assertFalse(r["actor_graphic_changed"])
            if slot is None or not 148 <= r["controlled_global"] <= 150:
                self.assertEqual((r["stop"], r["writes"], r["linked_record"]), (0x436f3b, [], None))
                continue
            actor = 0x290000 + slot * 512
            link = 0x2a0000 + (7 * slot + 3) % 20 * 512
            self.assertEqual((r["stop"], r["linked_record"]), (0x436f28, link))
            self.assertEqual(r["writes"][1:], [[0x436f19, actor + 28, 4], [0x436f22, link + 0x124, 4]])
