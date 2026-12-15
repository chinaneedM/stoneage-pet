"""Check existing R4/R6/R7 candidate images against their exact grayscale inputs.

Owner-local only. The command emits aggregate counts and hashes, never pixels.
"""
import argparse
from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path

from PIL import Image, ImageChops
from pet_visual_catalog_r467 import R467Catalog, require
from stoneage_pet_late_motion_assets import (
    GROUPS, PREVIEW_PALETTE_SHA256, SOURCE_PALETTE_SHA256, STRICT, _verify_preview_palette,
)
from stoneage_pet_private_assets import MAX_FRAME_BYTES

PAIR_SOURCES = frozenset({'tw85_r4', 'tw85_r6', 'tw85_r7'})


def pair_reference(reader, h, option, index):
    """Follow the existing route, including the verified R7-to-R6 prior delivery."""
    plan = option['late_plan']
    group = option['position']
    route, graphic, digest = GROUPS[group]
    require(option['source'] in PAIR_SOURCES and option['source'] == 'tw85_' + route[:2]
            and h == digest == plan['spr_sha256'] and graphic == option['graphic'] == plan['graphic']
            and plan['source'] == 'hf74' and plan['source_id'] == str(group)
            and option['scope'] == plan['scope'] == 'TW85_STRICT_GRAYSCALE_SEQUENCE'
            and type(index) is int and 0 <= index < len(plan['paths']),
            'candidate source mismatch')
    bitmap = plan['bitmaps'][index]
    meta = reader._receipt(route)['motion_bitmaps'][str(bitmap)]
    spec, prefix, color_route = reader._frame_source(route, meta)
    path = prefix + '/' + meta['path']
    require(meta['bitmap'] == bitmap and meta['path'] == f'motion-{bitmap}.png'
            and meta.get('grade', STRICT) == plan['frame_grades'][index] == STRICT
            and path == plan['paths'][index] == option['paths'][index],
            'candidate frame mismatch')
    color = reader._color_receipt(color_route).get(path)
    require(color is not None and color['path'] == prefix + '-color/' + meta['path']
            and color.get('grade', STRICT) == STRICT, 'candidate member mismatch')
    return spec, path, meta, color


def checked_pair(gray, meta, raw, color):
    """Return only the already delivered candidate after checking every index."""
    require(sha256(raw).hexdigest() == color['sha256'], 'candidate file hash')
    _verify_preview_palette(raw)
    require(gray.mode == 'RGBA' and gray.size == (meta['width'], meta['height']), 'gray frame format')
    r, g, b, alpha = gray.split()
    direct = r.tobytes()
    require(sha256(direct).hexdigest() == meta['indexed_pixel_sha256']
            and ImageChops.difference(r, g).getbbox() is None
            and ImageChops.difference(r, b).getbbox() is None
            and alpha.getextrema() == (255, 255), 'gray frame identity')
    with Image.open(BytesIO(raw)) as im:
        require(im.format == 'PNG' and im.mode == 'P' and im.size == gray.size,
                'candidate frame format')
        im.load()
        indices = im.tobytes()
        require(indices == r.transpose(Image.Transpose.FLIP_TOP_BOTTOM).tobytes(),
                'candidate orientation mismatch')
        return im.convert('RGBA'), indices == direct


def read_pair(reader, ref, gray):
    spec, _, meta, color = ref
    archive = reader._frame_archive(spec, color['path'])
    raw = archive._read(color['path'], MAX_FRAME_BYTES)
    return checked_pair(gray, meta, raw, color)


def audit(catalog):
    """Validate every occurrence's reference, decoding once per delivered path."""
    seen, totals, order = {}, Counter(), sha256()
    lanes = {lane: Counter() for lane in sorted(PAIR_SOURCES)}
    by_lane = {lane: set() for lane in lanes}
    carriers = set()
    for h, lane in sorted(catalog.r467_new.items()):
        name = 'tw85_' + lane
        counts = lanes[name]
        counts['resources'] += 1
        for i, o in enumerate(catalog.records[h]['options']):
            require(o['source'] == name, 'catalog lane mismatch')
            counts['options'] += 1
            route = GROUPS[o['position']][0]
            files = catalog.late._receipt(route)['source_files']
            carriers.add(sha256(json.dumps(files, sort_keys=True).encode()).hexdigest())
            for j in range(len(o['paths'])):
                ref = pair_reference(catalog.late, h, o, j)
                spec, path, meta, color = ref
                counts['frame_occurrences'] += 1
                if name == 'tw85_r7' and path.startswith('tw85-r6/'):
                    counts['prior_r6_occurrences'] += 1
                by_lane[name].add(path)
                identity = (meta['png_sha256'], meta['indexed_pixel_sha256'],
                            meta['width'], meta['height'], color['path'], color['sha256'])
                row = (h, o['position'], o['late_plan']['sequence_index'], j, path, identity)
                order.update((json.dumps(row, separators=(',', ':')) + '\n').encode())
                # A shared path is reusable only when both actual deliveries
                # are the same pinned open packages, also across R6 / R7.
                delivery = (catalog.late._frame_archive(spec, path),
                            catalog.late._frame_archive(spec, color['path']))
                if path in seen:
                    require(seen[path] == (identity, delivery), 'inconsistent repeated frame evidence')
                    continue
                gray = catalog.frame(h, i, j)
                _, symmetric = read_pair(catalog.late, ref, gray)
                totals['symmetric' if symmetric else 'vertical_flip_required'] += 1
                seen[path] = identity, delivery
    for lane in lanes:
        lanes[lane]['distinct_paths'] = len(by_lane[lane])
    summary = catalog.summary()
    require(len(carriers) == 1 and all(lanes.values())
            and sum(s['options'] for s in lanes.values()) == summary['r467_action_options']
            and sum(s['resources'] for s in lanes.values()) == len(catalog.r467_new),
            'incomplete catalog pair coverage')
    return dict(schema='stoneage.pet.catalog-pairs.r1', lanes=lanes,
                distinct_paths=len(seen), frame_occurrences=sum(s['frame_occurrences'] for s in lanes.values()),
                orientation=totals, ordered_references_sha256=order.hexdigest(),
                source_receipt_palette_sha256=SOURCE_PALETTE_SHA256,
                candidate_palette_sha256=PREVIEW_PALETTE_SHA256,
                original_renderer_verified=False, original_tick_ms_verified=False,
                private_pixels_published=False, official_species_count=None)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('r123', 'baseline', 'late_directory'):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    catalog = R467Catalog(args.r123, args.baseline, args.late_directory)
    try:
        print(json.dumps(audit(catalog), sort_keys=True))
    finally:
        catalog.close()
