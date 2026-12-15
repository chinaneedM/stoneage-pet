"""Synthetic color, interval, archive and Tk controls for the catalog display."""
from hashlib import file_digest, sha256
from io import BytesIO
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import Mock, patch
from zipfile import ZipFile

from PIL import Image

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import pet_display_source_audit as audit
from pet_visual_catalog_boundary import BOUNDED_SCOPE, BOUNDARY_SOURCE, STRICT_SCOPE, BoundaryCatalog
from pet_visual_catalog_display import DisplayCatalog, DisplayWindow, checked_timing
from pet_visual_catalog_residual import ADDITIONAL, ResidualCatalog
import stoneage_pet_late_motion_assets as late
import stoneage_pet_private_assets as assets


# Arbitrary test indices. None of these bytes comes from an original package.
PALETTE = bytes(i % 256 for i in range(768))
PAL_HASH = sha256(PALETTE).hexdigest()
GRAY = Image.frombytes('L', (2, 2), bytes([0, 1, 2, 3]))


def image_bytes(image):
    output = BytesIO()
    image.save(output, format='PNG')
    return output.getvalue()


def synthetic_packages(directory):
    # Three indices, eight split archives. All 512 samples are small test grids.
    gray = image_bytes(GRAY)
    color = Image.frombytes('P', (2, 2), bytes([2, 3, 0, 1]))
    color.putpalette(PALETTE)
    color.info['transparency'] = 0
    candidate = image_bytes(color)
    for lane, splits, batches in ((8, 2, 4), (9, 4, 7), (10, 2, 4)):
        images, rows = {}, {}
        for split in range(1, splits + 1):
            with ZipFile(directory / f'StoneAge-PET-R{lane}-Assets-{split}.zip', 'w') as z:
                for n in range(64):
                    filename = f'{split}-{n}.png'
                    path = f'tw85-r{lane}/' + filename
                    z.writestr(path, gray)
                    z.writestr('sample/' + path, candidate)
                    rows[filename] = dict(path=filename, png_sha256=sha256(gray).hexdigest(),
                                          indexed_pixel_sha256=sha256(GRAY.tobytes()).hexdigest(),
                                          width=2, height=2)
                    images[path] = dict(path='sample/' + path, sha256=sha256(candidate).hexdigest())
        with ZipFile(directory / f'StoneAge-PET-R{lane}-Index.zip', 'w') as z:
            data = dict(images=images, palette_sha256=late.SOURCE_PALETTE_SHA256,
                        native_runtime_palette_verified=False)
            z.writestr(f'r{lane}-color-preview-receipt.json', json.dumps(data))
            for batch in range(1, batches + 1):
                z.writestr(f'r{lane}-source-batch-{batch}-receipt.json',
                           json.dumps(dict(motion_bitmaps=rows if batch == 1 else {})))
    return {p.name: (p.stat().st_size, sha256(p.read_bytes()).hexdigest())
            for p in directory.glob('*.zip')}


def example(source='tw10', scope='FULL_TW10_SEQUENCE'):
    return dict(source=source, scope=scope, position=1, name='test', graphic=123,
                action=0, direction=1, paths=('one', 'two', 'three'), duration_raw=480)


class DisplayPolicy(unittest.TestCase):
    def test_indices_orientation_transparency_and_rejection(self):
        rgba = GRAY.convert('RGBA')
        with patch.object(audit, 'PREVIEW_PALETTE_SHA256', PAL_HASH):
            im = audit.candidate_image(rgba, PALETTE)
            self.assertEqual(im.tobytes(), bytes([6,7,8,255, 9,10,11,255,
                                                 0,1,2,0, 3,4,5,255]))
            for invalid in (GRAY, Image.new('RGBA', (2,2), (1,0,0,255)),
                            Image.new('RGBA', (2,2), (1,1,1,0))):
                with self.assertRaises(ValueError):
                    audit.candidate_image(invalid, PALETTE)
            with self.assertRaises(ValueError):
                audit.candidate_image(rgba, PALETTE[::-1])
        self.assertEqual(rgba.tobytes(), GRAY.convert('RGBA').tobytes())

    def test_reuse_exact_readers_without_skipping_sample_audit(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp)
            pins = synthetic_packages(path)
            self.assertEqual(len(pins), 11)
            with patch.dict(late.PINS, {k:v for k,v in pins.items() if k in late.PINS}), \
                 patch.dict(ADDITIONAL, {k:v for k,v in pins.items() if k in ADDITIONAL}), \
                 patch.object(late, 'PREVIEW_PALETTE_SHA256', PAL_HASH), \
                 patch.object(audit, 'PREVIEW_PALETTE_SHA256', PAL_HASH), \
                 patch.object(assets, 'file_digest', wraps=file_digest) as digests:
                c = ResidualCatalog.__new__(ResidualCatalog)
                c.residual_dir, c.residual_archives = path, {}
                c.late = late.LateMotionAssets(path)
                c.z = Mock()
                try:
                    readers = {n: c.residual_archive(n) for n in pins}
                    stats, pal = audit.palette_audit(path, return_palette=True, catalog=c)
                    self.assertEqual(digests.call_count, len(pins))
                    self.assertEqual(pal, PALETTE)
                    self.assertEqual(sum(v['vertical_flip_required'] for v in stats.values()), 512)
                    for n, reader in readers.items():
                        self.assertIs(reader, c.residual_archive(n))
                        self.assertFalse(reader._file.closed)
                    self.assertEqual(stats, audit.palette_audit(path))
                    self.assertEqual(digests.call_count, 2 * len(pins))
                    with self.assertRaisesRegex(ValueError, 'directory'):
                        audit.palette_audit(path / 'other', catalog=c)
                    c.late.pins['StoneAge-PET-R8-Index.zip'] = (1, '0'*64)
                    with self.assertRaisesRegex(ValueError, 'archive identity'):
                        c.residual_archive('StoneAge-PET-R8-Index.zip')
                finally:
                    c.close()
                self.assertTrue(all(reader._file.closed for reader in readers.values()))

    def test_tick_scope_and_budget(self):
        plan = example()
        self.assertEqual(checked_timing(plan)['interval_ms'], 100)
        t = checked_timing(plan, 2)
        self.assertEqual((t['source_frame_ticks'], t['source_cycle_ticks'], t['interval_ms']),
                         (10, 30, 20))
        self.assertFalse(t['native_wall_clock_verified'])
        self.assertEqual(plan, example())
        for other in (example('cn85'), example('tw10', 'PRESERVED_PREVIEW'),
                      example('tw85_r8', STRICT_SCOPE), example(BOUNDARY_SOURCE, BOUNDED_SCOPE)):
            info = checked_timing(other, 2)
            self.assertEqual(info['interval_ms'], 100)
            self.assertIsNone(info['source_frame_ticks'])
        for tick in (True, 0, -1, 251, 2.0):
            with self.assertRaises(ValueError):
                checked_timing(plan, tick)
        with self.assertRaises(ValueError):
            checked_timing(dict(plan, duration_raw=0xffffffff), 250)
        with self.assertRaises(ValueError):
            checked_timing(dict(plan, paths=()), 2)

    def test_missing_and_wrong_receipt_block_before_loading(self):
        with self.assertRaisesRegex(ValueError, 'receipt'):
            DisplayCatalog(tick_ms=2)
        bad = Mock()
        bad.read_bytes.return_value = b'{}'
        with self.assertRaisesRegex(ValueError, 'R101 identity'):
            DisplayCatalog(tick_ms=2, r101=bad)

    def test_color_only_for_selected_sources(self):
        c = DisplayCatalog.__new__(DisplayCatalog)
        c.palette = PALETTE
        raw = GRAY.convert('RGBA')
        with patch.object(BoundaryCatalog, 'frame', return_value=raw), \
             patch.object(audit, 'PREVIEW_PALETTE_SHA256', PAL_HASH):
            for lane in ('tw10', 'cn50', 'cn85', 'tw85_grid', 'tw85_r4', 'tw85_r6', 'tw85_r7',
                         'tw85_r8', 'tw85_r9', 'tw85_r10', 'tw85_r9_residual',
                         'tw85_r10_residual', BOUNDARY_SOURCE):
                c.records = {'x': {'options': [example(lane)]}}
                for enabled in (False, True):
                    c.candidate_color = enabled
                    changed = c.frame('x', 0, 0).tobytes() != raw.tobytes()
                    self.assertEqual(changed, enabled and lane.startswith(('tw85_r8', 'tw85_r9', 'tw85_r10')))

    def test_failed_frame_cannot_be_skipped_by_play(self):
        w = DisplayWindow.__new__(DisplayWindow)
        w.root, w.canvas, w.status, w.options = Mock(), Mock(), Mock(), Mock()
        w.catalog = Mock()
        w.catalog.records = {'x': {'options': [example()]}}
        w.catalog.tick_ms, w.catalog.candidate_color = 2, False
        w.h, w.option, w.index, w.pending = 'x', 0, 0, 'first'
        w.catalog.frame.side_effect = ValueError('bad frame')
        with self.assertRaisesRegex(ValueError, 'bad frame'):
            w.tick()
        w.toggle()
        w.root.after.assert_not_called()
        self.assertEqual((w.pending, w.photo, w.option, w.index), (None, None, None, 0))
        w.options.set.assert_called_once_with('')
        w.catalog.frame.side_effect = None
        w.catalog.frame.return_value = GRAY.convert('RGBA')
        with patch('PIL.ImageTk.PhotoImage'):
            w.select_option(0)
            w.catalog.frame.assert_called_with('x', 0, 0)
            self.assertIsNone(w.error)
            w.toggle()
            w.root.after.assert_called_once_with(20, w.tick)


@unittest.skipUnless(os.environ.get('DISPLAY') or os.environ.get('REQUIRE_PET_TK'),
                     'Tk display required (mandatory in catalog CI)')
class WindowIntegration(unittest.TestCase):
    def test_real_window_timer_failure_and_reselection(self):
        import tkinter as tk
        root = tk.Tk()
        self.addCleanup(root.destroy)
        c = DisplayCatalog.__new__(DisplayCatalog)
        c.keys, c.tick_ms, c.candidate_color = ['x'], 2, False
        c.records = {'x': dict(names=('synthetic',), graphics=(1,),
                               options=[example(), example('tw85_r7', STRICT_SCOPE)])}
        calls = []
        def read(h, action, index):
            calls.append((h, action, index))
            if action == 0 and index == 1:
                raise ValueError('synthetic frame rejection')
            return Image.new('RGBA', (6, 6), (20, 80, 140, 255))
        c.frame = read
        errors = []
        root.report_callback_exception = lambda typ, value, tb: errors.append(value)
        w = DisplayWindow(root, c)
        root.update()
        w.list.selection_set(0)
        w.list.event_generate('<<ListboxSelect>>')
        root.update()
        def choose(i):
            w.options.current(i)
            w.options.event_generate('<<ComboboxSelected>>')
            root.update()
        def wait_for(condition):
            deadline = time.monotonic() + 3
            while not condition() and time.monotonic() < deadline:
                root.update()
                time.sleep(.002)
            self.assertTrue(condition())
        choose(0)
        self.assertEqual(w.INTERVAL, 20)
        self.assertEqual(root.tk.call(str(w.photo), 'get', 1, 1), (20, 80, 140))
        w.play_button.invoke()
        wait_for(lambda: bool(errors))
        self.assertEqual([str(e) for e in errors], ['synthetic frame rejection'])
        w.play_button.invoke()
        self.assertIsNone(w.pending)
        self.assertEqual(w.canvas.find_all(), ())
        self.assertEqual(calls, [('x', 0, 0), ('x', 0, 1)])
        choose(1)
        self.assertEqual(w.INTERVAL, 100)
        self.assertIsNone(w.error)
        w.play_button.invoke()
        wait_for(lambda: w.index == 1)
        self.assertIsNotNone(w.pending)
        w.query.set('no-match')
        root.update()
        self.assertEqual((w.pending, w.option, w.photo, w.visible), (None, None, None, []))
        self.assertEqual(len(errors), 1)


if __name__ == '__main__':
    unittest.main()
