"""Owner-local R123 exact decoded frame comparison; never export pixels."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256, file_digest
from io import BytesIO
import json
from pathlib import Path
import zipfile
from PIL import Image

PIN = '0ef83c9b85ca009aa7624492060c26ef33c948d1858cb8dd839a2929e84ea7d5'
BASELINE = '1bbd51101a5136c9918b3a1865ce162760f43245bc0522557bebb0ce3d55905f'
INDEXES = {'tw10':'R66-tw10-all-actions-fields.json', 'cn50':'R65-cn50-visual-gallery.json',
           'tw85_grid':'R67-tw85-gallery.json', 'cn85':'R64-cn85-visual-gallery.json'}


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def frame_signature(im):
    # Keep indexed-byte evidence separate from decoded preview RGBA; neither
    # establishes the original runtime palette. Offsets are checked upstream.
    im.load()
    raw = im.tobytes()
    index = (im.size, sha256(raw).hexdigest()) if im.mode in ('P', 'L') else None
    rgba = (im.size, sha256(im.convert('RGBA').tobytes()).hexdigest())
    return raw, index, rgba


def sequence_signature(action, direction, offsets, pixels):
    require(len(offsets) == len(pixels) > 0, 'frame cardinality')
    return digest([action,direction,[[list(o),p] for o,p in zip(offsets,pixels)]])


def read_baseline(path):
    raw = path.read_bytes()
    require(sha256(raw).hexdigest() == BASELINE, 'accepted #890 baseline fingerprint')
    return json.loads(raw)['resource_dossiers']


def replay(path, groups):
    with path.open('rb') as stream:
        require(path.stat().st_size == 194908192 and file_digest(stream,'sha256').hexdigest()==PIN,'archive identity')
    samples = defaultdict(set)
    full = defaultdict(dict)
    source_groups = defaultdict(set)
    source_counts = Counter()
    cache = {}
    manifests = {}
    outside = defaultdict(set)
    with zipfile.ZipFile(path) as z:
        require(len(z.infolist()) == 49414 and len(set(z.namelist())) == 49414,'archive inventory')
        for source, filename in INDEXES.items():
            raw = z.read(filename)
            manifests[source] = sha256(raw).hexdigest()
            doc = json.loads(raw)
            assets = {}
            for key, a in doc['assets'].items():
                key = a.get('output',key)
                meta = (a['sha256'],a.get('pixel_sha256',a.get('decoded_pixel_sha256')),tuple(a['size']),a['mode'])
                require(key not in assets or assets[key] == meta,'duplicate asset metadata')
                assets[key] = meta
            def frame(key):
                expected = assets[key]
                if key not in cache:
                    raw = z.read(key)
                    with Image.open(BytesIO(raw)) as im:
                        px, idx, rgba = frame_signature(im)
                        actual = (sha256(raw).hexdigest(),sha256(px).hexdigest(),im.size,im.mode)
                    cache[key] = (actual,idx,rgba)
                actual,idx,rgba = cache[key]
                require(actual == expected,'asset fingerprint '+key)
                return idx,rgba
            for row in doc['rows']:
                if source=='tw10':
                    graphic, h = row['graphic'],row['spr_sha256']
                    seqs = [(s['action'],s['direction'],s['source_fields'],[f'images/{b}.png' for b in s['frames']]) for s in row['sequences']]
                else:
                    p = row.get('preview')
                    if not p:
                        continue
                    graphic,h = p['graphic'],p['spr_sha256']
                    if source=='tw85_grid':
                        s=p['sequence']; seqs=[(s['action'],s['direction'],s['source_fields'],s['output_paths'])]
                    else:
                        seqs=[(p['action'],p['direction'],[f['source_frame_fields'] for f in p['frames']],[f['path'] for f in p['frames']])]
                require(len(h)==64 and all(c in '0123456789abcdef' for c in h),'resource fingerprint')
                if h in groups:
                    require(graphic in groups[h]['graphic_numbers'],'baseline resource graphic mismatch')
                else:
                    outside[source].add(h)
                source_groups[source].add(h)
                source_counts[source]+=1
                for a,d,fields,paths in seqs:
                    require(len(fields)==len(paths)>0 and all(len(f)==3 for f in fields),'source frame fields')
                    offsets=[f[:2] for f in fields]
                    pixels=[frame(p) for p in paths]
                    for lane,k in [('index',0),('rgba',1)]:
                        values=[p[k] for p in pixels]
                        if any(v is None for v in values):
                            continue
                        sig=sequence_signature(a,d,offsets,values)
                        samples[(lane,a,d,sig)].add((h,graphic,source))
                        if source=='tw10':
                            key=(a,d)
                            require(key not in full[(lane,h)],'duplicate TW10 direction/action')
                            full[(lane,h)][key]=sig
    # Report matches only between distinct SPR hashes; no connected-component
    # merging. Same decoded sequence is not whole-model equality.
    matches=[]
    for (lane,a,d,sig), refs in sorted(samples.items()):
        if len({h for h,_,_ in refs})>1:
            matches.append(dict(lane=lane,action=a,direction=d,sequence_sha256=sig,
                                resources=[dict(spr_sha256=h,graphic=g,source=s) for h,g,s in sorted(refs)]))
    allseq=defaultdict(list)
    for (lane,h),seq in full.items():
        # No full-model equality from partially indexed groups.
        if len(seq)==56:
            allseq[(lane,digest([[a,d,s] for (a,d),s in sorted(seq.items())]))].append(h)
    full_matches=[dict(lane=l,signature=s,resources=sorted(hs)) for (l,s),hs in sorted(allseq.items()) if len(hs)>1]
    union=set().union(*source_groups.values())
    return dict(schema='stoneage.pet.r123-exact-visual-evidence.r1',archive_sha256=PIN,
                baseline_sha256=BASELINE,index_sha256=manifests,
                summary=dict(source_positions=dict(source_counts),source_resource_counts={k:len(v) for k,v in source_groups.items()},
                             checked_unique_png_paths=len(cache),distinct_preview_or_full_resources=len(union),
                             baseline_resources_observed=len(union & set(groups)),baseline_resources_not_observed=len(set(groups)-union),
                             outside_baseline_resources=len(union-set(groups)),
                             sequence_match_groups=dict(Counter(m['lane'] for m in matches)),
                             full_tw10_complete_resources=dict(Counter(l for (l,h),s in full.items() if len(s)==56)),
                             full_tw10_match_groups=len(full_matches)),
                outside_baseline_by_source={k:sorted(v) for k,v in outside.items()},
                sequence_matches=matches,full_tw10_matches=full_matches,
                official_species_count=None,canonical_pet_merges=0,original_palette_verified=False,
                full_cross_carrier_visual_equivalence_verified=False,private_pixels_published=False)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('r123',type=Path);p.add_argument('baseline',type=Path);p.add_argument('--write',type=Path,required=True)
    a=p.parse_args();r=replay(a.r123,read_baseline(a.baseline))
    a.write.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n')
    print(json.dumps(r['summary'],sort_keys=True))
