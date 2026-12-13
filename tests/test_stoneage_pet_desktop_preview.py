"""Real Tk framebuffer and event-loop regression; only synthetic PNG in CI."""
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import tkinter as tk
import unittest
import zipfile
import zlib

from PIL import Image, ImageChops, ImageGrab

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from stoneage_pet_desktop_preview import DesktopPreview
from stoneage_pet_private_assets import R123Assets


def png(color):
    def chunk(kind, raw):
        return struct.pack(">I", len(raw)) + kind + raw + struct.pack(">I", zlib.crc32(kind + raw))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 2, 1, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"\0" + bytes((*color, 255, 0, 0, 0, 0))))
            + chunk(b"IEND", b""))


class DesktopPreviewTest(unittest.TestCase):
    def test_framebuffer_and_event_loop(self):
        h = "a" * 64
        images = {f"images/{i}.png": png(c) for i, c in enumerate(((255, 0, 0), (0, 255, 0), (0, 0, 255)))}
        data = {"rows": [{"id": "fixture", "graphic": 100297, "spr_sha256": h, "sequences": [
            {"action": 0, "direction": 0, "duration_raw": 800, "frames": [0, 1, 0, 2]},
            {"action": 0, "direction": 1, "duration_raw": 800, "frames": [2, 1]}]}],
            "assets": {k: {"sha256": hashlib.sha256(raw).hexdigest(), "size": [2, 1]}
                       for k, raw in images.items()}}
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "synthetic.zip"
            with zipfile.ZipFile(p, "w") as z:
                z.writestr("R66-tw10-all-actions-fields.json", json.dumps(data))
                for k, raw in images.items():
                    z.writestr(k, raw)
            raw = p.read_bytes()
            with R123Assets(p, expected_sha256=hashlib.sha256(raw).hexdigest(), expected_bytes=len(raw)) as assets:
                root = tk.Tk()
                root.geometry("+10+10")
                self.addCleanup(lambda: root.destroy() if root.winfo_exists() else None)
                preview = DesktopPreview(root, assets, preview_ms=50, zoom=2)
                args = dict(source="tw10", source_id="fixture", graphic=100297, spr_sha256=h)

                def compare():
                    root.update()
                    x, y = preview.canvas.winfo_rootx(), preview.canvas.winfo_rooty()
                    shot = ImageGrab.grab(bbox=(x, y, x+640, y+480)).convert("RGB")
                    source = Image.open(io.BytesIO(assets.read_frame(preview.plan, preview.index))).convert("RGBA")
                    source = source.resize((source.width*2, source.height*2), Image.Resampling.NEAREST)
                    expected = Image.new("RGBA", (640, 480), "#243648")
                    expected.alpha_composite(source, (320-source.width//2, 240-source.height//2))
                    self.assertIsNone(ImageChops.difference(shot, expected.convert("RGB")).getbbox())

                preview.load(assets.sequence(**args, sequence_index=0))
                compare()
                preview.step(1)
                compare()
                self.assertEqual(preview.index, 1)
                preview.step(-1)
                preview.step(-1)
                self.assertEqual(preview.index, 3)
                compare()
                preview.sequence_text.set("1")
                preview.select_sequence()
                self.assertEqual(preview.plan["direction"], 1)
                self.assertEqual(preview.index, 0)
                compare()
                preview.play()
                pending = preview._pending
                preview.play()
                self.assertEqual(preview._pending, pending)
                before = preview.displayed
                root.after(450, root.quit)
                root.mainloop()
                preview.pause()
                self.assertGreater(preview.displayed, before)
                compare()
                before = preview.displayed
                root.after(150, root.quit)
                root.mainloop()
                self.assertEqual(preview.displayed, before)
                preview.sequence_text.set("99")
                preview.select_sequence()
                self.assertIn("Selection refused", preview.info.get())
                self.assertEqual(preview.plan["sequence_index"], 1)
                self.assertIsNone(preview._pending)
                self.assertFalse(preview.plan["original_timing_verified"])
                self.assertFalse(preview.plan["original_palette_verified"])
                print("PET_DESKTOP_PREVIEW_PASS synthetic native framebuffer, alpha, direction, wrap, timer and pause")
                preview.pause()


if __name__ == "__main__":
    unittest.main()
