"""Small counterexamples plus independent checks of the public totals."""
from collections import Counter
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from pet_visual_catalog_relations import (
    EXCEPTION, FULL, SINGLE, SCHEMA, Table, candidates, compare_fields,
    prior_pairs, relations, table,
)


def fixture():
    meta = {str(k): dict(bitmap=k, width=10, height=12, path=f'motion-{k}.png',
                         indexed_pixel_sha256=sha256(str(k).encode()).hexdigest())
            for k in range(3)}
    group = dict(graphic=42, spr_sha256='c'*64, all_source_sequences=3,
                 sequences=[dict(action=k, direction=0, index=k, duration=160,
                                 count=1, frames=[[k, 0, 0, 0]]) for k in range(3)])
    return group, meta


class RelationTests(unittest.TestCase):
    def test_visual_match_keeps_word_and_duration_separate(self):
        g, m = fixture()
        a = table(g, m)
        g['spr_sha256'] = 'd'*64
        g['graphic'] += 1
        g['sequences'][0]['frames'][0][3] = 10006
        g['sequences'][1]['duration'] += 1
        b = table(g, m)
        self.assertEqual(compare_fields(a, b), [1, 1, 1, 0])
        self.assertEqual(list(candidates({1:a, 2:b})), [(FULL, [1,2], [])])
        self.assertEqual(relations({1:a, 2:b}, set())[0]['fields'], [[1,2,1,1,1,0]])

    def test_no_transitive_near_merge(self):
        g, m = fixture()
        a = table(g, m)
        g['sequences'][0]['frames'][0][1] += 1
        b = table(g, m)
        m['2']['width'] += 1
        c = table(g, m)
        self.assertEqual(list(candidates({1:a,2:b,3:c})),
                         [(EXCEPTION,[1,2],[0]), (EXCEPTION,[2,3],[2])])

    def test_one_sequence_and_wrong_direction(self):
        a = Table(1,'x',((1,1),),('A',),(20,),((0,),))
        b = Table(2,'y',((1,1),),('A',),(20,),((0,),))
        c = Table(3,'z',((1,2),),('A',),(20,),((0,),))
        self.assertEqual(list(candidates({1:a,2:b,3:c})), [(SINGLE, [1,2], [])])
        with self.assertRaisesRegex(ValueError, 'unexplained'):
            relations({1:a,2:b,3:c}, {('x','z')})
        with self.assertRaisesRegex(ValueError, 'duplicate fingerprint'):
            relations({1:a,2:a}, set())

    def test_tables_reject_incomplete_and_bounded_records(self):
        for change in ('empty', 'duplicate', 'limited', 'missing', 'boolean', 'count', 'direction'):
            g, m = fixture()
            seq = g['sequences'][0]
            if change == 'empty':
                g['sequences'].clear()
            if change == 'duplicate':
                seq['index'] = 1
            if change == 'limited':
                m['0']['grade'] = 'BOUNDED_CANVAS_RECEIPT'
            if change == 'missing':
                seq['frames'][0][0] = None
            if change == 'boolean':
                seq['index'] = False
            if change == 'count':
                seq['count'] = 2
            if change == 'direction':
                seq['action'] = 2
            with self.subTest(case=change), self.assertRaises(ValueError):
                table(g, m)

    def test_prior_source_cannot_be_substituted(self):
        with self.assertRaisesRegex(ValueError, 'fingerprint'):
            prior_pairs(Path(__file__))


class PublishedRelations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = ROOT/'evidence'/'asset-comparison'/'pet-visual-catalog-relations-local-r1.json'
        cls.q = json.loads(path.read_bytes())
        cls.rows = cls.q['relations']

    def test_different_units_and_complete_partition(self):
        q, s = self.q, self.q['summary']
        self.assertEqual(q['schema'], SCHEMA)
        self.assertEqual(s['named_groups'], s['strict_tables']+s['no_direct_table']+sum(s['excluded'].values()))
        self.assertEqual((s['named_groups'],s['dossier_resources'],s['strict_tables']), (1317,1313,1088))
        self.assertEqual(sum(s['lengths'].values()), s['strict_tables'])
        self.assertEqual(Counter(r['kind'] for r in self.rows), {FULL:85, SINGLE:1, EXCEPTION:12})
        self.assertEqual(s['relation_counts'], Counter(r['kind'] for r in self.rows))
        refs = [m for r in self.rows for m in r['members']]
        self.assertEqual(len(refs), s['compared_members'])
        self.assertEqual(len({m[0] for m in refs}), 197)
        self.assertEqual(len({m[2] for m in refs}), 197)
        self.assertEqual(sum(s['frame_occurrences'][k] for k in ('6','7','9')), 85622)
        self.assertEqual(s['compared_unique_files'], 37344)
        self.assertEqual(q['canonical_pet_merges'], 0)
        self.assertIsNone(q['unified_game_fields'])
        self.assertIsNone(q['official_species_count'])
        self.assertFalse(q['private_pixels_published'])
        self.assertFalse(q['original_renderer_verified'])

    def test_all_preview_edges_accounted_for(self):
        prior = Counter()
        words = 0
        for r in self.rows:
            keys = [m[0] for m in r['members']]
            self.assertEqual([v[:2] for v in r['fields']], [list(p) for p in combinations(keys, 2)])
            for p in r['prior_preview_pairs']:
                self.assertIn(p, [v[:2] for v in r['fields']])
                prior[r['kind']] += 1
            if r['kind'] == EXCEPTION:
                self.assertEqual(r['differences'], [[102,4,7]])
                self.assertEqual(r['different_frames'], r['different_sizes'])
                self.assertEqual(len(r['different_sizes']), 4)
            else:
                self.assertFalse(r['differences'])
            if r['sequences'] == 104:
                self.assertTrue(all(v[3] > 0 for v in r['fields']))
            words += sum(v[4] for v in r['fields'])
        self.assertEqual(prior, {FULL:43, EXCEPTION:6})
        self.assertEqual(words, 1728)
        self.assertEqual([r['sequences'] for r in self.rows if len(r['members'])==3], [56])

    def test_cross_controls_exclude_non_strict_rows(self):
        checks = self.q['tw10_r10']
        self.assertEqual({r['graphic'] for r in checks}, {100266,100298,100329,100352})
        self.assertEqual(sum(r['checked_frames'] for r in checks), 2682)
        self.assertEqual(sum(r['withheld'] for r in checks), 6)
        self.assertEqual(sum(r['strict'] for r in checks), 218)


if __name__ == '__main__':
    unittest.main()
