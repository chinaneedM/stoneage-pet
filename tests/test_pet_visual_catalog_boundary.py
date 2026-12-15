"""Exercise the catalog hierarchy without shipping or generating any game data."""
from collections import Counter
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

from pet_visual_catalog_boundary import (
    BoundaryCatalog, BOUNDARY_SOURCE, BOUNDED_SCOPE, STRICT_SCOPE, boundary_summary,
)

EVIDENCE = ROOT / 'evidence' / 'asset-comparison'


def receipt(filename):
    return json.loads((EVIDENCE / (filename + '-local-r1.json')).read_bytes())


def small_catalog(enabled=False):
    # Two distinct resources deliberately share a label and a graphic number.
    c = BoundaryCatalog.__new__(BoundaryCatalog)
    c.allow_bounded = enabled
    c.records = {h: dict(names=('sample',), graphics=(1,), baseline=True, options=[])
                 for h in ('first', 'limited', 'absent')}
    c.added = set()
    c.new, c.r467_new = {}, {}
    c.excluded, c.r467_excluded = Counter(), Counter()
    c.residual_rows = [dict(strict_admitted=1, hf74_status='fixture')]
    c.residual_new = {'first': 10}
    c.residual_excluded = Counter(strict_missing_direct_frame=1, bounded_sequences=1,
                                  mixed_sequences=1)
    c.residual_frames = c.residual_unique_frames = 1
    c.boundary_rows = []
    c.boundary_added = c.boundary_frames = Counter(strict_reused=1, bounded_preview=1)
    c.boundary_unique = c.shared_bitmaps = c.bounded_bitmaps = set()
    c.verified_boundary = {(7, 1): ('first', 'strict_reused'),
                           (8, 0): ('limited', 'bounded_preview')}
    c.records['first']['options'] = [
        dict(source='tw85_r10_residual', scope=STRICT_SCOPE, position=7, sequence_index=0),
        dict(source=BOUNDARY_SOURCE, scope=STRICT_SCOPE, position=7, sequence_index=1),
    ]
    if enabled:
        c.records['limited']['options'].append(
            dict(source=BOUNDARY_SOURCE, scope=BOUNDED_SCOPE, position=8, sequence_index=0))
    return c


class BoundaryTests(unittest.TestCase):
    def test_boolean_opt_in_only(self):
        for value in ('false', 'true', 0, 1, None, []):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, 'boolean'):
                BoundaryCatalog(None, None, None, None, allow_bounded=value)

    def test_derived_counts_and_disjoint_actions(self):
        for enabled in (False, True):
            c = small_catalog(enabled)
            s = c.summary()
            self.assertEqual((s['resources'], s['strict_playable'],
                              s['bounded_only_preview_resources'], s['unresolved_resources']),
                             (3, 1, 1, 1))
            self.assertEqual((s['playable'], s['unavailable']), (1 + enabled, 2 - enabled))
            self.assertEqual(s['residual_options'], 1)
            self.assertEqual(s['boundary_open_options'], 1 + enabled)
            self.assertEqual(s['options'], s['residual_options'] + s['boundary_open_options'])
            self.assertEqual(s['residual_excluded']['strict_missing_direct_frame'], 1)
            remaining = {'mixed_sequences': 1}
            if not enabled:
                remaining['bounded_sequences'] = 1
            self.assertEqual(s['residual_remaining_excluded'], remaining)
            self.assertIsNone(s['official_species_count'])
            self.assertFalse(s['gameplay_fields_required'])
            self.assertEqual(c.summary(), s)

    def test_shared_resource_with_both_grades_counts_once(self):
        c = small_catalog(True)
        c.verified_boundary[(8, 0)] = ('first', 'bounded_preview')
        c.records['first']['options'].append(c.records['limited']['options'].pop())
        s = c.summary()
        self.assertEqual((s['playable'], s['bounded_only_preview_resources'],
                          s['unresolved_resources']), (1, 0, 2))

    def test_reject_duplicate_missing_relabelled_and_disallowed_actions(self):
        for fault in ('duplicate', 'missing', 'grade', 'source', 'policy', 'gap', 'resource'):
            c = small_catalog(True)
            actions = c.records['limited']['options']
            if fault == 'duplicate':
                actions.append(actions[0].copy())
            if fault == 'missing':
                actions.clear()
            if fault == 'grade':
                actions[0]['scope'] = STRICT_SCOPE
            if fault == 'source':
                actions[0]['source'] = 'tw85_r9_residual'
            if fault == 'policy':
                c.allow_bounded = False
            if fault == 'gap':
                c.residual_excluded.clear()
            if fault == 'resource':
                c.verified_boundary[(8, 0)] = ('absent', 'bounded_preview')
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                boundary_summary(c.records, c.verified_boundary, c.allow_bounded,
                                 c.residual_excluded)

    def test_row_count_must_agree_with_source_options(self):
        c = small_catalog()
        c.residual_rows[0]['strict_admitted'] += 1
        with self.assertRaisesRegex(ValueError, 'residual option total'):
            c.summary()


class PublishedTotals(unittest.TestCase):
    """Consistency of existing receipts, never a rerun of private decoding."""
    def test_r467_delivered_pairs(self):
        pairs = receipt('pet-visual-catalog-pairs')
        catalog = receipt('pet-visual-catalog-r467')
        lanes = pairs['lanes']
        self.assertEqual({k.removeprefix('tw85_'): s['resources'] for k, s in lanes.items()},
                         catalog['added_r467_resources'])
        for lane, counts in lanes.items():
            self.assertEqual(counts['options'], catalog['source_options'][lane])
            self.assertLessEqual(counts['distinct_paths'], counts['frame_occurrences'])
        self.assertEqual(sum(s['options'] for s in lanes.values()), catalog['r467_action_options'])
        self.assertEqual(sum(s['frame_occurrences'] for s in lanes.values()), pairs['frame_occurrences'])
        self.assertEqual(sum(pairs['orientation'].values()), pairs['distinct_paths'])
        self.assertEqual((pairs['distinct_paths'], pairs['frame_occurrences']), (24208, 38427))
        self.assertEqual(lanes['tw85_r7']['prior_r6_occurrences'], 8773)
        self.assertFalse(pairs['original_renderer_verified'])
        self.assertFalse(pairs['original_tick_ms_verified'])
        self.assertFalse(pairs['private_pixels_published'])
        self.assertIsNone(pairs['official_species_count'])

    def test_catalog_stages_and_window(self):
        prefix = 'pet-visual-catalog'
        base, r8, r910, r467, residual, boundary, window = [
            receipt(prefix + suffix) for suffix in
            ('', '-r8', '-r910', '-r467', '-residual', '-boundary', '-boundary-window')]
        for s in (base, r8, r910, r467, residual):
            self.assertEqual(s['resources'], s['playable'] + s['unavailable'])
            self.assertEqual(sum(s['source_options'].values()), s['options'])
            self.assertIsNone(s['official_species_count'])
            self.assertFalse(s['gameplay_fields_required'])
        previous = base
        for stage, field in ((r8, 'r8_action_options'), (r910, 'r910_action_options'),
                             (r467, 'r467_action_options'), (residual, 'residual_options')):
            self.assertEqual(stage['options'] - previous['options'], stage[field])
            for source, count in previous['source_options'].items():
                self.assertEqual(stage['source_options'][source], count)
            previous = stage
        strict, opt = boundary['strict'], boundary['opt_in']
        self.assertEqual(residual['residual_excluded']['strict_missing_direct_frame'],
                         boundary['strict_reused_actions'])
        self.assertEqual(residual['options'] + boundary['strict_reused_actions'], strict['options'])
        self.assertEqual(strict['options'] + boundary['bounded_actions'], opt['options'])
        self.assertEqual(strict['playable'], residual['playable'])
        self.assertEqual(window['strict_playable'], strict['playable'])
        self.assertEqual(window['opt_in_playable'], opt['playable'])
        self.assertEqual(window['boundary_actions'], opt['options'] - residual['options'])
        self.assertEqual(window['incomplete_resources_refused'], opt['unavailable'])
        for s in (strict, opt):
            self.assertEqual(s['resources'], s['playable'] + s['unavailable'])
            self.assertEqual(s['resources'], base['resources'])
        self.assertEqual((strict['options'], opt['options']), (31017, 31024))

    def test_candidate_sample_and_timing_scope(self):
        audit = receipt('pet-display-source-audit')
        window = receipt('pet-display-window')
        base = receipt('pet-visual-catalog')
        self.assertEqual(window['strict_playable'], receipt('pet-visual-catalog-boundary')['strict']['playable'])
        samples = audit['palette_samples']
        self.assertEqual(len(samples), 8)
        for s in samples.values():
            self.assertEqual(s['sample'], 64)
            self.assertGreaterEqual(s['population'], s['sample'])
            self.assertEqual(s['vertical_flip_required'] + s.get('symmetric_or_direct', 0), s['sample'])
        t = audit['timing']
        self.assertEqual(sum(t['frame_tick_histogram'].values()), base['source_options']['tw10'])
        self.assertEqual(t['countdown_sequences'], base['source_options']['tw10'])
        self.assertEqual(sum(t['preview_modes'].values()), base['options'])
        self.assertEqual(t['user_selected_tick_ms'], window['user_selected_tick_ms'])
        self.assertEqual(set(window['frame_checks']), set(window['timer_intervals_ms']))
        for lane, ms in window['timer_intervals_ms'].items():
            if lane == 'tw10':
                self.assertIn(ms, {int(q) * t['user_selected_tick_ms'] for q in t['frame_tick_histogram']})
            else:
                self.assertEqual(ms, 100)
        for s in (audit, window):
            self.assertFalse(s['original_renderer_verified'])
            self.assertFalse(s['private_pixels_published'])
        self.assertFalse(t['original_tick_ms_verified'])
        self.assertFalse(window['original_tick_ms_verified'])


if __name__ == '__main__':
    unittest.main()
