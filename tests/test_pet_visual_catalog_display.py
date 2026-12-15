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
from pet_visual_catalog_pairs import PAIR_SOURCES, checked_pair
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

    def test_pc_carrier_exact_allowlist_before_frame_read(self):
        from pet_visual_catalog_display import PC_CARRIER_LANES, require_pc_carrier
        self.assertEqual(len(PC_CARRIER_LANES), 13)
        for lane in PC_CARRIER_LANES:
            self.assertEqual(require_pc_carrier(example(lane)), lane)
        c=DisplayCatalog.__new__(DisplayCatalog)
        for lane in ('mobile', 'tw85_mobile', 'cn50_web', 'unknown', '', None, []):
            c.records={'x': {'options': [example(lane)]}}
            with patch.object(BoundaryCatalog, 'frame') as read:
                with self.assertRaisesRegex(ValueError, 'unadmitted PC carrier lane'):
                    c.frame('x',0,0)
                read.assert_not_called()
        with self.assertRaisesRegex(ValueError, 'unadmitted PC carrier lane'):
            require_pc_carrier({})

    def test_late_option_binding_rejects_valid_lane_wrong_identity_before_read(self):
        from pet_visual_catalog_late import R8Catalog, require_late_option
        gid=15
        route, graphic, digest=late.GROUPS[gid]
        plan=dict(source='hf74', source_id=str(gid), graphic=graphic,
                  spr_sha256=digest, action=0, direction=1, duration_raw=3,
                  scope=STRICT_SCOPE, paths=['one.png'])
        option=dict(source='tw85_r4', position=gid, graphic=graphic, action=0,
                    direction=1, duration_raw=3, scope=STRICT_SCOPE,
                    paths=('one.png',), late_plan=plan)
        self.assertIs(require_late_option(digest,option),plan)
        c=R8Catalog.__new__(R8Catalog)
        c.late=Mock()
        for bad_h,bad_option in [
            ('0'*64,option),
            (digest,dict(option,source='tw85_r8')),
            (digest,dict(option,position=999999)),
            (digest,dict(option,graphic=graphic+1)),
            (digest,dict(option,action=99)),
            (digest,dict(option,paths=('other.png',))),
            (digest,dict(option,late_plan=dict(plan,source_id='16'))),
            (digest,dict(option,late_plan=dict(plan,spr_sha256='0'*64))),
        ]:
            with self.assertRaisesRegex(ValueError,'late catalog'):
                c._late_frame(bad_h,bad_option,0)
            c.late.read_frame.assert_not_called()

    def test_color_only_for_selected_sources(self):
        c = DisplayCatalog.__new__(DisplayCatalog)
        c.palette = PALETTE
        raw = GRAY.convert('RGBA')
        with patch.object(BoundaryCatalog, 'frame', return_value=raw), \
             patch.object(audit, 'PREVIEW_PALETTE_SHA256', PAL_HASH):
            for lane in ('tw10', 'cn50', 'cn85', 'tw85_grid',
                         'tw85_r8', 'tw85_r9', 'tw85_r10', 'tw85_r9_residual',
                         'tw85_r10_residual', BOUNDARY_SOURCE):
                c.records = {'x': {'options': [example(lane)]}}
                for enabled in (False, True):
                    c.candidate_color = enabled
                    changed = c.frame('x', 0, 0).tobytes() != raw.tobytes()
                    self.assertEqual(changed, enabled and lane.startswith(('tw85_r8', 'tw85_r9', 'tw85_r10')))

    def test_paired_sources_require_exact_prior_delivery(self):
        gray = GRAY.convert('RGBA')
        image = Image.frombytes('P', GRAY.size, bytes([2, 3, 0, 1]))
        image.putpalette(PALETTE)
        image.info['transparency'] = 0
        raw = image_bytes(image)
        meta = dict(width=2, height=2, indexed_pixel_sha256=sha256(GRAY.tobytes()).hexdigest(),
                    bitmap=1, path='motion-1.png')
        c = DisplayCatalog.__new__(DisplayCatalog)
        c.late = Mock()
        c.late._receipt.return_value = {'motion_bitmaps': {'1': meta}}
        archive = c.late._frame_archive.return_value
        archive._read.return_value = raw
        self.assertEqual(PAIR_SOURCES, {'tw85_r4', 'tw85_r6', 'tw85_r7'})
        with patch.object(BoundaryCatalog, 'frame', return_value=gray), \
             patch.object(late, 'PREVIEW_PALETTE_SHA256', PAL_HASH):
            for lane, route, prefix in (('tw85_r4', 'r4', 'tw85-r4'),
                                        ('tw85_r6', 'r6b1a1', 'tw85-r6'),
                                        ('tw85_r7', 'r7reuse2', 'tw85-r6')):
                path = prefix + '/motion-1.png'
                color = dict(path=prefix+'-color/motion-1.png', sha256=sha256(raw).hexdigest())
                c.late._frame_source.return_value = ('split', prefix, 'actual-route')
                c.late._color_receipt.return_value = {path: color}
                plan = dict(source='hf74', source_id='1', graphic=123, spr_sha256='x',
                            scope=STRICT_SCOPE, paths=[path], bitmaps=[1], frame_grades=[late.STRICT])
                option = dict(example(lane, STRICT_SCOPE), paths=(path,), late_plan=plan)
                c.records = {'x': {'options': [option]}}
                with patch.dict(late.GROUPS, {1: (route, 123, 'x')}):
                    c.candidate_color = False
                    self.assertIs(c.frame('x', 0, 0), gray)
                    c.candidate_color = True
                    self.assertEqual(c.frame('x', 0, 0).tobytes(), image.convert('RGBA').tobytes())
                    c.late._color_receipt.assert_called_with('actual-route')
                    c.late._color_receipt.return_value = {}
                    with self.assertRaisesRegex(ValueError, 'member mismatch'):
                        c.frame('x', 0, 0)
                    plan['spr_sha256'] = 'wrong'
                    with self.assertRaisesRegex(ValueError, 'source mismatch'):
                        c.frame('x', 0, 0)
            with self.assertRaisesRegex(ValueError, 'file hash'):
                checked_pair(gray, meta, raw + b'!', color)
            with self.assertRaisesRegex(ValueError, 'gray frame identity'):
                checked_pair(gray, dict(meta, indexed_pixel_sha256='0'*64), raw, color)
            wrong = image_bytes(image.transpose(Image.Transpose.FLIP_TOP_BOTTOM))
            with self.assertRaisesRegex(ValueError, 'orientation'):
                checked_pair(gray, meta, wrong, dict(color, sha256=sha256(wrong).hexdigest()))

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
    def test_real_window_paired_color_transparency_and_refusal(self):
        import tkinter as tk
        root = tk.Tk()
        self.addCleanup(root.destroy)
        c = DisplayCatalog.__new__(DisplayCatalog)
        c.keys, c.tick_ms, c.candidate_color = ['x'], None, True
        c.late = Mock()
        c.records = {'x': dict(names=('paired',), graphics=(1,),
                               options=[example('tw85_r7', STRICT_SCOPE)])}
        image = Image.frombytes('P', GRAY.size, bytes([2, 3, 0, 1]))
        image.putpalette(PALETTE)
        image.info['transparency'] = 0
        raw = image_bytes(image)
        meta = dict(width=2, height=2, indexed_pixel_sha256=sha256(GRAY.tobytes()).hexdigest())
        ref = ('split', 'test', meta, dict(path='sample.png', sha256=sha256(raw).hexdigest()))
        archive = c.late._frame_archive.return_value
        archive._read.return_value = raw
        with patch.object(BoundaryCatalog, 'frame', return_value=GRAY.convert('RGBA')), \
             patch('pet_visual_catalog_display.pair_reference', return_value=ref), \
             patch.object(late, 'PREVIEW_PALETTE_SHA256', PAL_HASH):
            w = DisplayWindow(root, c)
            w.select_resource('x')
            w.select_option(0)
            root.update()
            photo = str(w.photo)
            self.assertEqual(root.tk.call(photo, 'get', 0, 0), (6, 7, 8))
            self.assertTrue(root.tk.getboolean(root.tk.call(photo, 'transparency', 'get', 0, 1)))
            self.assertEqual(w.INTERVAL, 100)
            w.toggle()
            archive._read.return_value = raw + b'!'
            with self.assertRaisesRegex(ValueError, 'file hash'):
                w.select_option(0)
            w.toggle()
            self.assertEqual((w.pending, w.photo, w.canvas.find_all()), (None, None, ()))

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
