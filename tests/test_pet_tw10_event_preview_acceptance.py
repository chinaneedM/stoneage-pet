"""Public regression probes for the pinned acceptance tool, no game assets or display."""
import ast
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

from tools import pet_tw10_event_preview_acceptance as verifier

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "evidence/source-screen/tw10-event-preview-acceptance-r1.json"


class AcceptanceTests(unittest.TestCase):
    def test_no_strippable_checks(self):
        tree = ast.parse(Path(verifier.__file__).read_text(encoding="utf-8"))
        self.assertFalse(any(isinstance(n, ast.Assert) for n in ast.walk(tree)))

    def test_zip_digest_crc_and_optimized_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test.zip"
            output = Path(tmp) / "report.json"
            with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
                archive.writestr("test", b"test-value")
            data = path.read_bytes()
            verifier.verify_zip(path, sha256(data).hexdigest())
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                verifier.verify_zip(path, "0" * 64)
            for opt in ([], ["-O"], ["-OO"]):
                args = [sys.executable, *opt, verifier.__file__, "--bundle", path,
                        "--original", path, "--native", path, "--r123", path, "--write"]
                for dest, message in ((output, "SHA-256 mismatch"), (path, "aliases an input")):
                    with self.subTest(opt=opt, dest=dest):
                        result = subprocess.run(args + [dest], capture_output=True, text=True, timeout=15)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn(message, result.stderr)
                        self.assertNotIn("_PASS", result.stdout)
                        self.assertFalse(output.exists())
                        self.assertEqual(path.read_bytes(), data)
            changed = data.replace(b"test-value", b"test-fault")
            path.write_bytes(changed)
            with self.assertRaisesRegex(ValueError, "CRC"):
                verifier.verify_zip(path, sha256(changed).hexdigest())

    def test_report_matches_archived_observation_only(self):
        raw = REPORT.read_bytes()
        report = json.loads(raw)
        self.assertEqual(verifier.checked_report(report), raw)
        for group, field in (("actual_ui", "roster_state_and_save_unchanged"),
                             ("native_compare", "positions"), (None, "original_game_playback")):
            edited = deepcopy(report)
            row = edited[group] if group else edited
            row[field] = not row[field]
            with self.assertRaisesRegex(ValueError, "pinned"):
                verifier.checked_report(edited)

    def test_strict_positions_including_invisible_and_terminal(self):
        bitmap = 0xffffffff
        case = dict(selected_positions=1, calls=4, source_countdown=3,
                    trace=[dict(call=1, ret=0, index=1, bitmap=bitmap, sound=[[7]], marker=0),
                           dict(call=4, ret=1)],
                    queue_trace=[dict(call=1, bitmap=bitmap, queued=False, entry=None)])
        events = [dict(kind="frame", call=1, index=0, bitmap=bitmap, sound_id=7, marker=None,
                       draw=False), dict(kind="complete", call=4)]
        verifier.compare_case(events, case)
        for name, change in (
                ("truncated", lambda c: c["queue_trace"].clear()),
                ("surplus", lambda c: c["queue_trace"].append(c["queue_trace"][0])),
                ("early", lambda c: c["trace"][0].update(ret=1)),
                ("missing sound", lambda c: c["trace"][0].update(sound=[])),
                ("extra sound", lambda c: c["trace"][0]["sound"].append([7])),
                ("marker", lambda c: c["trace"][0].update(marker=10000)),
                ("unexpected draw", lambda c: c["queue_trace"][0].update(entry=[0])),
                ("terminal call", lambda c: c["trace"][-1].update(call=3))):
            with self.subTest(name=name), self.assertRaises(ValueError):
                edited = deepcopy(case)
                change(edited)
                verifier.compare_case(events, edited)



class ArchivedTraceTests(unittest.TestCase):
    """Trace consistency and custody only. No binary or private pixel execution."""

    def setUp(self):
        path = REPORT.with_name("tw10-native-replay-r1.zip")
        verifier.verify_zip(path, verifier.PINS["native"])
        with zipfile.ZipFile(path) as z:
            self.assertEqual(z.namelist(), ["pet-tw10-native-replay.json"])
            raw = z.read(z.namelist()[0])
        self.assertEqual(len(raw), 77025)
        self.assertEqual(sha256(raw).hexdigest(),
                         "435756dfe574002f2231ec3a06041e94745b3a411351a9455ac2b3160685f42e")
        self.doc = json.loads(raw)

    def test_pins_boundaries_and_exact_earlier_member(self):
        from tools.pet_tw10_battle_asset_join import MEMBERS, RD
        doc = self.doc
        pins = {**MEMBERS, "source/data/adrn_1.bin": RD["source/data/adrn_1.bin"]}
        self.assertEqual(doc["inputs"], {p: dict(bytes=size, sha256=digest)
                                         for p, (size, digest) in pins.items()})
        for field in ("actual_screen_draw", "actual_sound_playback", "marker_consumer_full_execution",
                      "official_pet_identity_verified", "original_loader_full_execution",
                      "original_tick_milliseconds_verified", "same_deployment_recovered25"):
            self.assertIs(doc[field], False)
        self.assertIs(doc["npc_locked"], True)
        self.assertEqual(doc["actual_actor_queue_replays"], 100)
        self.assertEqual(doc["actual_actor_queue_skips"], 10)
        self.assertEqual([r["queued"] for r in doc["actor_queue_boundaries"]],
                         [False, False, False, True, True, False, False, True])
        # #791 adds exactly three top-level fields, ten-window coverage instead
        # of nine, and one queue trace per case. Preserve #790 without a second ZIP.
        legacy = deepcopy(doc)
        for k in ("actual_actor_queue_replays", "actual_actor_queue_skips", "actor_queue_boundaries"):
            del legacy[k]
        extra = legacy["source_windows"].pop()
        self.assertEqual(extra["sha256"], "734eca39996df3ac0a419b84fb6d160637044beae3e8b32112f773bf7462d545")
        for case in legacy["cases"]:
            del case["queue_trace"]
        earlier = (json.dumps(legacy, sort_keys=True, indent=2) + "\n").encode()
        self.assertEqual(len(earlier), 54248)
        self.assertEqual(sha256(earlier).hexdigest(),
                         "f993446ff5ce6042f5a435408bfafcbae775405d67dbb3e4099b11f3beab4408")

    def test_all_actor_queue_positions_including_loop_and_override(self):
        cases = self.doc["cases"]
        self.assertEqual((len(cases), sum(c["calls"] for c in cases)), (14, 644))
        drawn = skipped = sounds = markers = 0
        for case in cases:
            trace, queue = case["trace"], case["queue_trace"]
            ticks = 1 if case["speed_override"] else case["source_countdown"]
            self.assertEqual(case["selected_positions"], len(queue))
            self.assertEqual(len(trace), len(queue) + case["once"])
            self.assertEqual(trace[-1]["call"], case["calls"])
            self.assertEqual(trace[-1]["ret"], case["once"])
            self.assertEqual(case["final"], {k: v for k, v in trace[-1].items() if k != "call"})
            self.assertEqual(case["sound_calls"], [[f["call"], *s] for f in trace for s in f["sound"]])
            self.assertEqual(case["marker_calls"], [[f["call"], f["marker"]] for f in trace if f["marker"]])
            for i, (frame, item) in enumerate(zip(trace[:len(queue)], queue, strict=True)):
                bitmap = frame["bitmap"]
                self.assertEqual(frame["call"], 1 + i*ticks)
                self.assertEqual(frame["helper"], [[bitmap, frame["marker"]]])
                self.assertEqual((item["call"], item["bitmap"]), (frame["call"], bitmap))
                visible = bitmap != 0xffffffff
                self.assertIs(item["queued"], visible)
                expected = [320+frame["x"], 240+frame["y"], bitmap, 2097152, 0] if visible else None
                self.assertEqual(item["entry"], expected)
                drawn += visible
                skipped += not visible
                sounds += len(frame["sound"])
                markers += bool(frame["marker"])
        self.assertEqual((drawn, skipped, sounds, markers), (90, 10, 23, 12))


if __name__ == "__main__":
    unittest.main()
