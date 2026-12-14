"""Owner-local R9/R10 residual playback; compare actual X11 canvas and reject stale plans."""
import argparse
import json
from pathlib import Path
import time
import tkinter as tk
from PIL import Image, ImageChops, ImageGrab
from pet_visual_catalog_residual import ResidualCatalog, Window


def run(archive, baseline, late, hf74):
    c = ResidualCatalog(archive, baseline, late, hf74)
    try:
        s = c.summary()
        assert (s['resources'], s['playable'], s['unavailable']) == (1353, 1342, 11)
        assert s['residual_admitted'] == {'9': 161, '10': 32}
        assert s['residual_options'] == 4049 and s['residual_frame_occurrences'] == 39333 and s['residual_unique_pngs'] == 31947
        assert s['residual_excluded'] == {'bounded_sequences': 71, 'mixed_sequences': 3, 'strict_missing_direct_frame': 24, 'unresolved_sequences': 2}
        assert not s['gameplay_fields_required'] and s['official_species_count'] is None
        root = tk.Tk()
        root.geometry('+0+0')
        w = Window(root, c)
        root.update()
        seen = 0
        for lane in (9, 10):
            selected = [h for h in sorted(c.residual_new) if c.residual_new[h] == lane and len(c.records[h]['options'][0]['paths']) >= 3]
            assert len(selected) >= 3
            chosen = [selected[0], selected[len(selected)//2], selected[-1]]
            for h in chosen:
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
        return dict(**s, residual_x11_exact_frames=seen, residual_window_resources=6,
                    unavailable_refused=True, stale_timer_cancelled=True, private_pixels_published=False)
    finally:
        c.close()


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('r123', type=Path)
    p.add_argument('baseline', type=Path)
    p.add_argument('late_directory', type=Path)
    p.add_argument('hf74', type=Path)
    a = p.parse_args()
    print(json.dumps(run(a.r123, a.baseline, a.late_directory, a.hf74), sort_keys=True))
