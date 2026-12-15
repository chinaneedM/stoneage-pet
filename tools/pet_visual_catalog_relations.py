"""Compare delivered TW85 motion tables, preserving every source identity.

The public output contains references and aggregate evidence only. Equal layouts
do not imply equal gameplay, native palette, anchor, timing or species.
"""
import argparse
from collections import Counter, defaultdict
from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha1, sha256, file_digest
from io import BytesIO
from itertools import combinations
import json
from pathlib import Path
from zipfile import ZipFile

from PIL import Image
from pet_r123_visual_equivalence import PIN, INDEXES, BASELINE, digest, read_baseline, require
from pet_visual_catalog_residual import ADDITIONAL, HF74_BLOB
from stoneage_pet_late_motion_assets import GROUPS, LateMotionAssets, STRICT
from stoneage_pet_private_assets import MAX_FRAME_BYTES, MAX_INDEX_BYTES, R123Assets

R892 = '5f6a5d7cb318506fa6ab6b4178a8b514e2d2c7b143c252c82be3cb4caa976a37'
SCHEMA = 'stoneage.pet.visual-relations.r1'
FULL = 'all_recorded_sequences'
SINGLE = 'single_recorded_sequence'
EXCEPTION = 'one_sequence_differs'


@dataclass(frozen=True)
class Table:
    graphic: int
    resource: str
    layout: tuple
    visual: tuple
    duration: tuple
    words: tuple


def table(group, bitmaps):
    """Source index is significant. Keep the fourth word and duration independent."""
    rows = sorted(group['sequences'], key=lambda s: s['index'])
    require(rows and [s['index'] for s in rows] == list(range(group['all_source_sequences'])),
            'incomplete sequence indices')
    layout, visual, duration, words = [], [], [], []
    for s in rows:
        require(all(type(s[k]) is int for k in ('index', 'action', 'direction', 'count', 'duration'))
                and len(s['frames']) == s['count'] > 0, 'invalid sequence header')
        pixels, events = [], []
        for frame in s['frames']:
            require(len(frame) == 4 and all(type(v) is int for v in frame), 'frame fields')
            b, x, y, word = frame
            m = bitmaps[str(b)]
            require(0 <= b < 0xffffffff and m['bitmap'] == b and m['path'] == f'motion-{b}.png'
                    and m.get('grade', STRICT) == STRICT and min(m['width'], m['height']) > 0,
                    'non-strict bitmap')
            pixels.append((m['width'], m['height'], x, y, m['indexed_pixel_sha256']))
            events.append(word)
        layout.append((s['action'], s['direction']))
        visual.append(digest(pixels))
        duration.append(s['duration'])
        words.append(tuple(events))
    require(len(set(layout)) == len(layout), 'ambiguous action and direction')
    return Table(group['graphic'], group['spr_sha256'], tuple(layout), tuple(visual),
                 tuple(duration), tuple(words))


def candidates(tables):
    """Exact classes and *direct* exceptions. Never join partial matches transitively."""
    equal, layouts = defaultdict(list), defaultdict(list)
    for k, t in sorted(tables.items()):
        equal[t.layout, t.visual].append(k)
        if len(t.layout) > 1:
            layouts[t.layout].append(k)
    for (_, seq), ids in equal.items():
        if len(ids) > 1:
            yield FULL if len(seq) > 1 else SINGLE, ids, []
    for ids in layouts.values():
        for i, j in combinations(ids, 2):
            a, b = tables[i], tables[j]
            differences = []
            for index, (x, y) in enumerate(zip(a.visual, b.visual)):
                if x != y:
                    differences.append(index)
                    if len(differences) > 1:
                        break
            if len(differences) == 1:
                yield EXCEPTION, [i, j], differences


def compare_fields(left, right):
    require(left.layout == right.layout, 'unaligned headers')
    timing = sum(x != y for x, y in zip(left.duration, right.duration))
    changed, positions, lengths = 0, 0, 0
    for a, b in zip(left.words, right.words):
        changed += a != b
        if len(a) != len(b):
            lengths += 1
        else:
            positions += sum(x != y for x, y in zip(a, b))
    return [timing, changed, positions, lengths]


def relations(tables, seeds):
    rows, found = [], set()
    for kind, ids, differences in candidates(tables):
        members = [[k, tables[k].graphic, tables[k].resource] for k in ids]
        require(len({r[2] for r in members}) == len(ids), 'duplicate fingerprint in class')
        comparisons, previews = [], []
        for i, j in combinations(ids, 2):
            pair = tuple(sorted((tables[i].resource, tables[j].resource)))
            if pair in seeds:
                previews.append([i, j])
                found.add(pair)
            comparisons.append([i, j, *compare_fields(tables[i], tables[j])])
        first = tables[ids[0]]
        rows.append(dict(kind=kind, members=members, sequences=len(first.layout),
                         differences=[[n, *first.layout[n]] for n in differences],
                         prior_preview_pairs=previews, fields=comparisons))
    require(seeds == found, 'preview pair left unexplained')
    return sorted(rows, key=lambda r: r['members'][0][0])


def prior_pairs(path):
    raw = path.read_bytes()
    require(sha256(raw).hexdigest() == R892, 'prior preview evidence fingerprint')
    groups = defaultdict(set)
    for m in json.loads(raw)['sequence_matches']:
        key = tuple(sorted({r['spr_sha256'] for r in m['resources']}))
        require(len(key) == 2, 'ambiguous preview group')
        groups[m['lane']].add(key)
    require(groups['index'] == groups['rgba'] and len(groups['index']) == 49,
            'preview lanes disagree')
    return groups['index']


class Packages:
    def __init__(self, stack, directory):
        self.root = directory
        self.stack = stack
        self.late = stack.enter_context(LateMotionAssets(directory))
        self.extra = {}
        self.checked = {}
        self.frames = Counter()

    def archive(self, name):
        if name not in ADDITIONAL:
            return self.late._archive(name)
        if name not in self.extra:
            length, fingerprint = ADDITIONAL[name]
            self.extra[name] = self.stack.enter_context(R123Assets(
                self.root / name, expected_bytes=length, expected_sha256=fingerprint))
        return self.extra[name]

    def batches(self):
        for lane, n in ((4, 1), (5, 3), (6, 4), (7, 4), (8, 4), (9, 7), (10, 4)):
            index = self.archive('StoneAge-PET-R5-Part-1.zip' if lane in (4, 5)
                                 else f'StoneAge-PET-R{lane}-Index.zip')
            for b in range(1, n+1):
                member = ('r4-private-source-receipt.json' if lane == 4
                          else f'r{lane}-source-batch-{b}-receipt.json')
                yield lane, member, json.loads(index._read(member, MAX_INDEX_BYTES))

    def check(self, lane, gid, group, meta):
        """Verify each physical delivery once; prove the path on every reuse."""
        if lane in (6, 7):
            route, graphic, resource = GROUPS[gid]
            require(route.startswith(f'r{lane}') and graphic == group['graphic']
                    and resource == group['spr_sha256'], 'late route binding')
            spec, prefix, _ = self.late._frame_source(route, meta)
            path = prefix + '/' + meta['path']
            archive = self.late._frame_archive(spec, path)
        else:
            require(lane in (9, 10), 'unqualified comparison route')
            path = f'tw85-r{lane}/' + meta['path']
            archives = [self.archive(f'StoneAge-PET-R{lane}-Assets-{n}.zip')
                        for n in range(1, 5 if lane == 9 else 3)]
            matches = [a for a in archives if path in a._members]
            require(len(matches) == 1, 'missing or ambiguous direct frame')
            archive = matches[0]
        self.frames[lane] += 1
        expected = (meta['png_sha256'], meta['indexed_pixel_sha256'], meta['width'], meta['height'])
        identity = archive, path
        if identity in self.checked:
            require(self.checked[identity] == expected, 'inconsistent repeated bitmap')
            return
        raw = archive._read(path, MAX_FRAME_BYTES)
        require(sha256(raw).hexdigest() == expected[0], 'original grayscale member fingerprint')
        with Image.open(BytesIO(raw)) as im:
            require(im.mode == 'L' and im.size == expected[2:] and
                    sha256(im.tobytes()).hexdigest() == expected[1], 'decoded indexed pixels')
        self.checked[identity] = expected


def read_tables(packages, named):
    tables, sources, rejected, seen = {}, set(), Counter(), set()
    for lane, _, doc in packages.batches():
        sources.add(digest(doc['source_files']))
        for key, g in doc['motion_groups'].items():
            gid = int(key)
            if gid not in named:
                continue
            ref = named[gid]
            require(gid not in seen and (g['graphic'], g['spr_sha256'], g['all_source_sequences']) ==
                    (ref['graphic'], ref['spr_sha256'], ref['animation_headers']), 'HF74 binding')
            seen.add(gid)
            if ref['status'] != 'STRICT_COMPLETE':
                require(ref['status'] in ('BOUNDED_COMPLETE', 'NO_COMPLETE_SEQUENCE'),
                        'unclassified HF74 status')
                rejected[ref['status']] += 1
                continue
            if len(g['sequences']) < ref['animation_headers']:
                # HF74 accepts the drawable positions of two mixed R9 rows.
                # Neither is a complete, fully drawable sequence.
                if g.get('mixed_sequences'):
                    mixed = g['mixed_sequences']
                    require(lane == 9 and not g['sequences'] and len(mixed) == ref['animation_headers']
                            and sum(len(s['frames']) for s in mixed) == ref['frame_occurrences']
                            and sum(f[0] is None for s in mixed for f in s['frames'])
                            == ref['sentinel_frames'] > 0, 'mixed source evidence')
                    rejected['mixed_headers'] += 1
                    continue
                require(len(g['sequences']) == ref['sequence_status']['STRICT_COMPLETE']
                        and ref['sentinel_frames'] > 0 and len(g['sequences'])
                        + ref['sequence_status']['SENTINEL_ONLY'] == ref['animation_headers'],
                        'unexpected table gap')
                rejected['sentinel_headers'] += 1
                continue
            require(ref['sequence_status'] == {'STRICT_COMPLETE': ref['animation_headers']}
                    and sum(s['count'] for s in g['sequences']) == ref['frame_occurrences'],
                    'HF74 frame count')
            tables[gid] = table(g, doc['motion_bitmaps'])
    require(len(sources) == 1, 'multiple carriers in TW85 comparison')
    return tables, named.keys() - seen, rejected, sources.pop()


def verify_members(packages, tables, rows):
    selected = {m[0] for r in rows for m in r['members']}
    requested = {(m[0], d[0]) for r in rows for m in r['members'] for d in r['differences']}
    checked, details = set(), {}
    for lane, _, doc in packages.batches():
        if lane not in (6, 7, 9):
            continue
        for key, g in doc['motion_groups'].items():
            gid = int(key)
            if gid not in selected:
                continue
            require(gid not in checked and table(g, doc['motion_bitmaps']) == tables[gid],
                    'candidate table drift')
            for s in g['sequences']:
                line = []
                for b, *_ in s['frames']:
                    meta = doc['motion_bitmaps'][str(b)]
                    packages.check(lane, gid, g, meta)
                    if (gid, s['index']) in requested:
                        line.append((meta['width'], meta['height'], meta['indexed_pixel_sha256']))
                if line:
                    details[gid, s['index']] = line
            checked.add(gid)
    require(checked == selected, 'comparison not replayed')
    for r in rows:
        if r['kind'] != EXCEPTION:
            continue
        left, right = (m[0] for m in r['members'])
        index = r['differences'][0][0]
        a, b = details[left, index], details[right, index]
        require(len(a) == len(b), 'different lengths need an explicit alignment')
        r['different_frames'] = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
        r['different_sizes'] = [i for i, (x, y) in enumerate(zip(a, b)) if x[:2] != y[:2]]
    return len(checked)


def cross_check(packages, named, missing, archive):
    """Compare actual TW10 display-order index bytes with strict R10 rows only."""
    with archive.open('rb') as f:
        require(file_digest(f, 'sha256').hexdigest() == PIN, 'R123 archive')
    with ZipFile(archive) as z:
        doc = json.loads(z.read(INDEXES['tw10']))
        source = {r['spr_sha256']: r for r in doc['rows']}
        require(len(source) == len(doc['rows']) == 124 and
                all(named[k]['spr_sha256'] in source for k in missing), 'uncovered carrier')
        index = packages.archive('StoneAge-PET-R10-Index.zip')
        data = json.loads(index._read('r10-source-batch-1-receipt.json', MAX_INDEX_BYTES))
        compared = []
        for k in sorted(named.keys() - missing):
            h = named[k]['spr_sha256']
            if h not in source:
                continue
            row, g = source[h], data['motion_groups'][str(k)]
            require(g['spr_sha256'] == h and g['graphic'] == row['graphic'] and
                    sorted(s['index'] for s in g['sequences'] + g['bounded_sequences'])
                    == list(range(len(row['sequences']))) and
                    len(g['sequences']) + len(g['bounded_sequences']) ==
                    g['all_source_sequences'] == len(row['sequences']), 'cross-carrier group')
            frames = 0
            for seq in g['sequences']:
                s = row['sequences'][seq['index']]
                require((s['action'], s['direction'], s['duration_raw']) ==
                        (seq['action'], seq['direction'], seq['duration']) and
                        s['frames'] == [f[0] for f in seq['frames']] and
                        s['source_fields'] == [f[1:] for f in seq['frames']], 'cross-carrier sequence')
                for b in s['frames']:
                    m = data['motion_bitmaps'][str(b)]
                    require(m['grade'] == STRICT and m['bitmap'] == b and
                            m['path'] == f'motion-{b}.png', 'non-strict R10 frame')
                    packages.check(10, k, g, m)
                    path = f'images/{b}.png'
                    asset, raw = doc['assets'][path], z.read(path)
                    require(sha256(raw).hexdigest() == asset['sha256'], 'TW10 PNG')
                    with Image.open(BytesIO(raw)) as im:
                        require(im.mode == 'P' and im.size == (m['width'], m['height'])
                                and sha256(im.tobytes()).hexdigest() == asset['pixel_sha256']
                                and sha256(im.transpose(Image.Transpose.FLIP_TOP_BOTTOM).tobytes()).hexdigest()
                                == m['indexed_pixel_sha256'], 'TW10 to TW85 index mismatch')
                    frames += 1
            compared.append(dict(group=k, graphic=row['graphic'], strict=len(g['sequences']),
                                 withheld=len(g['bounded_sequences']), checked_frames=frames))
    require(len(compared) + len(missing) == len(source), 'TW10 source coverage')
    return compared


def audit(root, hf74, baseline, archive, prior):
    groups = read_baseline(baseline)
    raw = hf74.read_bytes()
    require(sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest() == HF74_BLOB, 'HF74 fingerprint')
    named = {int(k):v for k,v in json.loads(raw)['groups'].items()
             if v['scope'] == 'PET71_NAMED_FULL_MOTION'}
    require({v['spr_sha256'] for v in named.values()} == groups.keys() and
            all(v['graphic'] in groups[v['spr_sha256']]['graphic_numbers'] for v in named.values()),
            'dossier coverage')
    with ExitStack() as stack:
        packages = Packages(stack, root)
        tables, missing, rejected, source = read_tables(packages, named)
        rows = relations(tables, prior_pairs(prior))
        member_count = verify_members(packages, tables, rows)
        member_files = len(packages.checked)
        control = cross_check(packages, named, missing, archive)
        counts = dict(named_groups=len(named), dossier_resources=len(groups),
                      strict_tables=len(tables), excluded=dict(rejected), no_direct_table=len(missing),
                      lengths=dict(Counter(len(t.layout) for t in tables.values())),
                      relation_counts=dict(Counter(r['kind'] for r in rows)),
                      compared_members=member_count, compared_unique_files=member_files,
                      frame_occurrences=dict(packages.frames))
    return dict(schema=SCHEMA, hf74_blob=HF74_BLOB, baseline_sha256=BASELINE, r123_sha256=PIN,
                preview_report_sha256=R892, carrier_files_hash=source, summary=counts,
                tw10_r10=control, relations=rows, canonical_pet_merges=0, official_species_count=None,
                unified_game_fields=None, private_pixels_published=False, original_renderer_verified=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('directory', 'hf74', 'baseline', 'r123', 'report892'):
        parser.add_argument(name, type=Path)
    a = parser.parse_args()
    print(json.dumps(audit(a.directory, a.hf74, a.baseline, a.r123, a.report892),
                     sort_keys=True, separators=(',', ':')))
