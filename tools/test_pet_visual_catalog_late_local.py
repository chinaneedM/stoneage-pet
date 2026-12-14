"""Private R8 first-sequence and actual X11 preview acceptance."""
import argparse
import json
from pathlib import Path
import time
import tkinter as tk
from PIL import Image, ImageChops, ImageGrab
from pet_visual_catalog_late import R8Catalog, Window


def run(archive, baseline, late):
    c = R8Catalog(archive, baseline, late)
    try:
        s = c.summary()
        assert (s['resources'], s['playable'], s['unavailable'], s['added_r8_resources']) == (1353, 983, 370, 128)
        assert s['r8_action_options'] == 5903 and s['r8_verified_first_sequence_frames'] == 1571
        assert not s['gameplay_fields_required'] and s['official_species_count'] is None
        root = tk.Tk()
        root.geometry('+0+0')
        w = Window(root, c)
        root.update()
        # Use actual different resources with at least three source frames.
        selected = [h for h in sorted(c.added) if len(c.records[h]['options'][0]['paths']) >= 3]
        assert len(selected) >= 3
        seen = 0
        for h in (selected[0], selected[len(selected)//2], selected[-1]):
            w.query.set(h)
            assert w.visible == [h]
            w.select_resource(h)
            w.select_option(0)
            root.update()
            w.toggle()
            for target in range(3):
                deadline = time.monotonic() + 3
                while w.index != target and time.monotonic() < deadline:
                    root.update()
                    time.sleep(.002)
                assert w.index == target and w.error is None
                root.update_idletasks()
                im = c.frame(h, 0, target)
                im.thumbnail((420, 340), Image.Resampling.NEAREST)
                expected = Image.new('RGBA', (420, 340), '#243648')
                expected.alpha_composite(im, (210-im.width//2, 170-im.height//2))
                x, y = w.canvas.winfo_rootx(), w.canvas.winfo_rooty()
                actual = ImageGrab.grab(bbox=(x, y, x+420, y+340)).convert('RGB')
                assert ImageChops.difference(actual, expected.convert('RGB')).getbbox() is None
                seen += 1
            w.stop()
        w.toggle()
        assert w.pending is not None
        missing = next(h for h in c.keys if not c.records[h]['options'])
        w.select_resource(missing)
        assert w.pending is None and w.photo is None and w.option is None
        try:
            c.frame(missing, 0, 0)
        except ValueError:
            pass
        else:
            raise AssertionError('unavailable resource played')
        w.close()
        return dict(**s, r8_x11_exact_frames=seen, r8_window_resources=3,
                    unavailable_refused=True, stale_timer_cancelled=True, private_pixels_published=False)
    finally:
        c.close()


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('r123', type=Path)
    p.add_argument('baseline', type=Path)
    p.add_argument('late_directory', type=Path)
    a = p.parse_args()
    print(json.dumps(run(a.r123, a.baseline, a.late_directory), sort_keys=True))
