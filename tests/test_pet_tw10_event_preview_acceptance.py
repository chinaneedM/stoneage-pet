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


if __name__ == "__main__":
    unittest.main()
