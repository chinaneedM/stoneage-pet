import collections, hashlib, json, re, sys, urllib.parse, zipfile
from pathlib import PurePosixPath
from io import BytesIO
from PIL import Image

def embedded(z, path):
    h = z.read(path).decode('utf-8')
    m = re.search(r'<script\s+type="application/json"\s+id="[^"]+">(.*?)</script>', h, re.S)
    assert m, path
    return json.loads(m.group(1))

def audit(path):
    with open(path, 'rb') as f:
        sha = hashlib.file_digest(f, 'sha256').hexdigest()
    with zipfile.ZipFile(path) as z:
        names = set(z.namelist())
        assert len(names) == len(z.infolist())
        assert z.testzip() is None
        d = embedded(z, 'START-R121.html')
        rows = d['rows']; by = {x['key']: x for x in rows}; fields = d['fields']
        assert len(rows) == len(by) == 3616 and len(fields) == 467
        assert d['official_species_count'] is None and d['official_closures'] == 0
        expected = {'TW10':124, 'CN50':305, 'TW75':467, 'TW85':1889, 'CN85':548, 'JPWEB':124, 'KRWEB':159}
        assert dict(collections.Counter(x['lane'] for x in rows)) == expected
        edges = [(x['key'], t) for x in rows for t in x.get('refs', [])]
        assert len({(k,t['id']) for k,t in edges}) == len(edges) == 2583
        for k,t in edges:
            assert t['row_sha256'] == fields[t['id']]['row_sha256']
            assert k in by['TW75:'+t['id']]['reverse']
        reverse = [(y,x['id']) for x in rows for y in x.get('reverse', [])]
        assert len(reverse) == len(set(reverse)) == len(edges)
        assert set(reverse) == {(k,t['id']) for k,t in edges}
        targets = {}
        keys = {'gallery-r64-cn85.html':'ordinal','r94-cn50.html':'source_record_id','START-R95.html':'key','r94-tw10.html':'id','r94-tw85.html':'id','r94-tw75.html':'id'}
        for page,key in keys.items():
            targets[page] = collections.Counter(str(x[key]) for x in embedded(z,page)['rows'])
        for row in rows:
            u = urllib.parse.urlsplit(row['detail']); fragment = urllib.parse.unquote(u.fragment)
            assert not u.scheme and not u.netloc and u.path in targets
            k = fragment.removeprefix('ordinal-') if fragment.startswith('ordinal-') else fragment.removeprefix('id=')
            assert targets[u.path][k] == 1, (row['key'],row['detail'])
        refs = {f:[x[f] for x in rows if x.get(f)] for f in ('portrait','pose')}
        assets = set(refs['portrait'] + refs['pose'])
        formats = collections.Counter(); frames = 0
        for name in sorted(assets):
            assert name in names and not PurePosixPath(name).is_absolute() and '..' not in PurePosixPath(name).parts
            with Image.open(BytesIO(z.read(name))) as im:
                formats[im.format] += 1
                for i in range(getattr(im,'n_frames',1)):
                    im.seek(i); im.load(); frames += 1
        display = collections.Counter()
        for page in keys:
            if page == 'START-R95.html':
                continue
            obj = embedded(z, page)
            def walk(x, trail=()):
                if isinstance(x, dict):
                    for k,v in x.items(): walk(v, trail+(k,))
                elif isinstance(x, list):
                    for v in x: walk(v, trail+('[]',))
                elif isinstance(x, str) and x.lower().endswith(('.png','.gif','.webp','.jpg')) and not x.startswith(('http:','https:')):
                    if 'source_path' in trail or 'original_path' in trail or (page=='r94-tw85.html' and trail[-2:]==('paths','[]')) or (page=='r94-tw75.html' and trail[-1]=='member' and 'assets' in trail and trail[0] in ('r73','r92','r93')):
                        return
                    assert x in names, (page,trail,x)
                    display[page] += 1
            walk(obj)
        tw10 = embedded(z,'r94-tw10.html')['rows']
        seqs = [a for row in tw10 for a in row['sequences']]
        action_frames = [f'images/{v}.png' for a in seqs for v in a['frames']]
        assert all(x in names for x in action_frames)
        hub = z.read('START-R121.html').decode('utf-8')
        nav = re.search(r'<nav>(.*?)</nav>',hub,re.S).group(1)
        links = re.findall(r'href="([^"]+)"',nav)
        assert all(urllib.parse.urlsplit(x).path in names for x in links)
        return {'sha256':sha,'zip_members':len(names),'crc':'PASS','source_positions':expected,'unique_detail_targets_verified':len(rows),'detail_pages':len(targets),'template_rows':len(fields),'bidirectional_edges_hash_equal':len(edges),'portrait_references':len(refs['portrait']),'pose_references':len(refs['pose']),'unique_decoded_assets':len(assets),'formats':dict(formats),'decoded_frames':frames,'nav_links_verified':len(links),'detail_display_asset_refs':dict(display),'tw10_sequences':len(seqs),'tw10_frame_refs':len(action_frames),'tw10_unique_frame_files':len(set(action_frames)),'official_closures':0,'official_species_count':None}

if __name__ == '__main__':
    print(json.dumps(audit(sys.argv[1]),ensure_ascii=False,indent=2))
