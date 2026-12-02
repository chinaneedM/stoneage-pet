import importlib.util
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import unittest
from zipfile import ZipFile


SPEC = importlib.util.spec_from_file_location(
    "r124_actions", Path(__file__).resolve().parents[1] / "tools/stoneage_pet_r124_actions.py"
)
r124 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(r124)


class ActionPreviewTest(unittest.TestCase):
    def test_selected_role_and_bytes(self):
        raw = b"frame bytes"
        path = "r64-gallery/one.png"
        preview = {"graphic": 5, "spr_sha256": "abc", "action": 0, "direction": 0,
                   "frames": [{"path": path}]}
        evidence = {"graphic": 5, "spr_sha256": "abc", "action": 0, "direction": 0,
                    "ordered_png_sha256": [sha256(raw).hexdigest()]}
        with ZipFile(BytesIO(), "w") as data:
            data.writestr(path, raw)
            excluded = dict(evidence, visual_class="EFFECT_LIKE")
            self.assertIsNone(r124.selected_candidate("CN85:1", {"preview": preview}, excluded, data))
            egg = dict(evidence, visual_class="EGG_OR_CONTAINER_SEQUENCE")
            result = r124.selected_candidate("CN85:1", {"preview": preview}, egg, data)
            self.assertEqual(result["directions"], {"0": [path]})
            with self.assertRaisesRegex(ValueError, "legacy frame mismatch"):
                r124.selected_candidate("CN85:1", {"preview": preview},
                                        dict(egg, ordered_png_sha256=["wrong"]), data)

    def test_alternate_is_linked_to_exact_carrier(self):
        raw = b"indexed bytes"
        old = "old/frame.png"
        selected = {"graphic": 5, "spr_sha256": "abc", "action": 0, "direction": 0,
                    "ordered_png_sha256": [sha256(raw).hexdigest()], "visual_class": "PLANAR_PREVIEW"}
        cn, tw, tw_other = "CN85:1", "TW85:sa.exe:1", "TW85:sb.exe:1"
        receipt = {"rows": [{"group": "test", "selected_sequences": [
            dict(selected, keys=[cn]), dict(selected, keys=[tw, tw_other])]}], "summary": {"positions": 3}}
        native = {"graphic": 5, "spr_sha256": "abc"}
        rows = {cn: {"name": "甲", "preview": dict(native, action=0, direction=0, frames=[{"path": old}])}}
        for key in (tw, tw_other):
            rows[key] = {"name": "甲", "preview": dict(native, sequence={"action": 0, "direction": 0,
                                                                      "output_paths": [old]})}
        groups = {"test": {"carriers": [{"key": cn, "name": "甲", "graphics": [5]},
                                        {"key": tw, "name": "甲", "graphics": [5, 15]},
                                        {"key": tw_other, "name": "甲", "graphics": [5, 15]}]}}
        alternative = {"graphic": 15}
        with ZipFile(BytesIO(), "w") as data:
            data.writestr(old, raw)
            output = r124.preview_rows(receipt, groups, rows, data,
                                       {"test": [({"carrier_keys": [tw]}, alternative)]})
            self.assertEqual(output[cn]["candidates"], [])
            self.assertEqual(output[cn]["taiwan_keys"], [tw])
            self.assertEqual(output[tw]["candidates"], [alternative])
            self.assertEqual(output[tw_other]["candidates"], [])
            with self.assertRaisesRegex(ValueError, "alternate graphic absent"):
                r124.preview_rows(receipt, groups, rows, data,
                                  {"test": [({"carrier_keys": [cn]}, alternative)]})

    def test_alternate_checks_direction_sample(self):
        raw = b"sampled frame"
        path = "tw85-r10/motion-7.png"
        index = {"3": {"graphic": 42, "spr_sha256": "abc", "all_source_sequences": 1,
                       "direct_sequences": [{"action": 0, "direction": 2, "paths": [path], "frames": [7]}]}}
        evidence = {"graphic": 42, "physical_group": 3, "spr_sha256": "abc",
                    "source_sequence_count": 1, "direct_sequence_count": 1, "sampled_action": 0,
                    "sampled_direction_frames": [{"direction": 2, "sample_offset": 0, "archive": "part",
                                                 "member": path, "frame": 7, "sha256": sha256(raw).hexdigest()}],
                    "unsampled_action_0_directions": [1]}
        retained = {}
        with ZipFile(BytesIO(), "w") as data:
            data.writestr(path, raw)
            result = r124.alternate_candidate(evidence, index, {"part": data}, retained)
            self.assertEqual((result["directions"], result["missing_directions"]), ({"2": [path]}, [1]))
            self.assertEqual(retained, {path: raw})
            with self.assertRaisesRegex(ValueError, "direction inventory mismatch"):
                r124.alternate_candidate(dict(evidence, sampled_direction_frames=[]), index, {"part": data}, {})


if __name__ == "__main__":
    unittest.main()
