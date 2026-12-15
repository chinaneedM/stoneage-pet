"""Use pinned HF74 and private R9/R10 receipts for remaining visual-only entries."""
import argparse
from collections import Counter
from hashlib import sha1, sha256
from io import BytesIO
import json
from pathlib import Path
from PIL import Image
from pet_visual_catalog_r467 import R467Catalog, Window, require
from pet_visual_catalog import option_seal
from stoneage_pet_late_motion_assets import PINS, STRICT
from stoneage_pet_private_assets import R123Assets, MAX_FRAME_BYTES, MAX_INDEX_BYTES

HF74_BLOB = '8c69875806d9dff353c60bc3834ec98197d1059d'
# These two previously unadmitted splits were retrieved from owner custody;
# their observed full-package fingerprints are now pinned. Each used PNG must
# also match the earlier pinned index's raw and decoded-pixel fingerprints.
ADDITIONAL = {
    'StoneAge-PET-R9-Assets-3.zip': (111926111, 'b94357083f2480bd44b192f3b7733c2e03a0ba068a58be3671461df394d6dba2'),
    'StoneAge-PET-R10-Assets-2.zip': (86849258, 'fe3e9a7963324ce3ea9a5caeebb44cd0010cb074e668d0ca358d68b563c39f7d'),
}
SEQ_KEYS = ('sequences', 'bounded_sequences', 'mixed_sequences', 'unresolved_sequences', 'sentinel_sequences')


def validate_inventory(group, reference):
    require((group['graphic'], group['spr_sha256'], group['all_source_sequences']) ==
            (reference['graphic'], reference['spr_sha256'], reference['animation_headers']), 'HF74 group identity')
    rows = [(key, s) for key in SEQ_KEYS for s in group.get(key, [])]
    require(sorted(s['index'] for _, s in rows) == list(range(group['all_source_sequences'])), 'source header inventory')
    require(all(s['count'] == len(s['frames']) for _, s in rows), 'source frame cardinality')
    require(sum(s['count'] for _, s in rows) == reference['frame_occurrences'], 'HF74 frame inventory')
    return rows


class ResidualCatalog(R467Catalog):
    def __init__(self, archive, baseline, late_directory, hf74):
        self.residual_dir = Path(late_directory)
        raw = Path(hf74).read_bytes()
        require(sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest() == HF74_BLOB, 'HF74 blob identity')
        self.hf74 = json.loads(raw)['groups']
        self.residual_archives = {}
        self._residual_admissions=set()
        super().__init__(archive, baseline, late_directory)

    def close(self):
        for z in self.residual_archives.values():
            z.close()
        self.residual_archives.clear()
        super().close()

    def residual_archive(self, name):
        # Full catalogs already own the verified late-package readers. Audit-only
        # readers and the two additional splits keep their own lifetime.
        if name in PINS and hasattr(self, 'late'):
            require(self.late.directory == self.residual_dir and self.late.pins[name] == PINS[name],
                    'late archive identity mismatch')
            return self.late._archive(name)
        if name not in self.residual_archives:
            length, digest = (PINS | ADDITIONAL)[name]
            self.residual_archives[name] = R123Assets(self.residual_dir/name, expected_bytes=length, expected_sha256=digest)
        return self.residual_archives[name]

    def decode_residual(self, meta, name, path):
        raw = self.residual_archive(name)._read(path, MAX_FRAME_BYTES)
        require(sha256(raw).hexdigest() == meta['png_sha256'], 'residual PNG fingerprint')
        with Image.open(BytesIO(raw)) as im:
            im.load()
            require(im.mode == 'L' and im.size == (meta['width'],meta['height']) and
                    sha256(im.tobytes()).hexdigest() == meta['indexed_pixel_sha256'], 'residual decoded pixel fingerprint')
            return im.convert('RGBA')

    def admit_residual(self,h,option):
        self._residual_admissions.add(option_seal(h,option))
        return option

    def _extend(self):
        super()._extend()
        missing = {h for h, r in self.records.items() if not r['options']}
        require(len(missing) == 204, 'accepted residual baseline')
        self.residual_new = {}
        self.residual_rows = []
        self.residual_excluded = Counter()
        self.residual_frames = 0
        verified = {}
        seen = set()
        for lane, splits, batches in ((9,4,7),(10,2,4)):
            prefix = f'tw85-r{lane}/'
            archives = [f'StoneAge-PET-R{lane}-Assets-{i}.zip' for i in range(1,splits+1)]
            for name in archives:
                self.residual_archive(name)
            idx = self.residual_archive(f'StoneAge-PET-R{lane}-Index.zip')
            for batch in range(1,batches+1):
                member = f'r{lane}-source-batch-{batch}-receipt.json'
                doc = json.loads(idx._read(member, MAX_INDEX_BYTES))
                for gid, group in sorted(doc['motion_groups'].items(), key=lambda row:int(row[0])):
                    h = group['spr_sha256']
                    if h not in missing:
                        continue
                    require(h not in seen and group['graphic'] in self.records[h]['graphics'], 'residual resource identity')
                    seen.add(h)
                    ref = self.hf74[gid]
                    rows = validate_inventory(group,ref)
                    exclusions = Counter()
                    options = []
                    for key,s in rows:
                        if key != 'sequences':
                            exclusions[key] += 1
                            continue
                        require(s['count'] > 0, 'empty strict sequence')
                        refs = []
                        unavailable = False
                        for f in s['frames']:
                            require(len(f)==4 and all(type(v) is int for v in f) and f[0]>=0, 'residual source frame')
                            meta = doc['motion_bitmaps'][str(f[0])]
                            require(meta['bitmap']==f[0] and meta['path']==f'motion-{f[0]}.png' and meta.get('grade',STRICT)==STRICT, 'strict frame identity')
                            path=prefix+meta['path']
                            matches = [name for name in archives if path in self.residual_archive(name)._members]
                            require(len(matches)<=1, 'ambiguous direct split')
                            if not matches:
                                unavailable = True
                            else:
                                refs.append((matches[0],path,meta))
                        if unavailable:
                            exclusions['strict_missing_direct_frame']+=1
                            continue
                        for name,path,meta in refs:
                            k=(name,path)
                            if k not in verified:
                                self.decode_residual(meta,name,path)
                                verified[k]=(meta['png_sha256'],meta['indexed_pixel_sha256'],meta['width'],meta['height'])
                            require(verified[k]==(meta['png_sha256'],meta['indexed_pixel_sha256'],meta['width'],meta['height']), 'conflicting repeated frame metadata')
                        self.residual_frames+=len(refs)
                        options.append(self.admit_residual(h,dict(source=f'tw85_r{lane}_residual', position=int(gid), name=' / '.join(self.records[h]['names']),
                            graphic=group['graphic'], action=s['action'],direction=s['direction'],duration_raw=s['duration'],
                            sequence_index=s['index'],source_fields=[f[1:] for f in s['frames']],
                            paths=tuple(path for _,path,_ in refs), scope='TW85_STRICT_GRAYSCALE_SEQUENCE', residual_refs=refs)))
                    self.residual_excluded.update(exclusions)
                    self.residual_rows.append(dict(spr_sha256=h,group_id=int(gid),graphic=group['graphic'],lane=lane,batch=batch,
                        hf74_status=ref['status'],source_headers=group['all_source_sequences'],strict_admitted=len(options),excluded=dict(exclusions)))
                    if options:
                        self.records[h]['options'].extend(options)
                        self.residual_new[h]=lane
        require(seen==missing, 'residual receipt coverage')
        self.residual_unique_frames=len(verified)
        self.keys.sort(key=lambda h: (not bool(self.records[h]['options']), self.records[h]['names'], h))

    def frame(self,h,option,index):
        require(h in self.records,'unknown resource')
        choices=self.records[h]['options']
        require(type(option) is int and 0<=option<len(choices),'option unavailable')
        o=choices[option]
        if o['source'] not in ('tw85_r9_residual','tw85_r10_residual','tw85_r10_boundary_residual'):
            return super().frame(h,option,index)
        require(type(index) is int and 0<=index<len(o['paths']),'frame range')
        require(option_seal(h,o) in self._residual_admissions,'residual option receipt binding')
        name,path,meta=o['residual_refs'][index]
        return self.decode_residual(meta,name,path)

    def summary(self):
        base = super().summary()
        # Children append new actions to some of the same fingerprints. Keep
        # this stage's count aligned with its original frame census.
        admitted = sum(row['strict_admitted'] for row in self.residual_rows)
        require(admitted == sum(base['source_options'].get(f'tw85_r{n}_residual', 0) for n in (9, 10)),
                'residual option total')
        return dict(**base, residual_admitted=dict(Counter(str(v) for v in self.residual_new.values())),
            residual_options=admitted,
            residual_frame_occurrences=self.residual_frames,residual_unique_pngs=self.residual_unique_frames,
            residual_excluded=dict(self.residual_excluded),residual_hf74_grades=dict(Counter(r['hf74_status'] for r in self.residual_rows)))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('r123','baseline','late_directory','hf74'):
        p.add_argument(name,type=Path)
    p.add_argument('--audit',action='store_true')
    p.add_argument('--write-rows',type=Path)
    a=p.parse_args()
    c=ResidualCatalog(a.r123,a.baseline,a.late_directory,a.hf74)
    try:
        if a.write_rows:
            a.write_rows.write_text(json.dumps(c.residual_rows,sort_keys=True,indent=2)+'\n')
        if a.audit:
            print(json.dumps(c.summary(),sort_keys=True))
        else:
            import tkinter as tk
            root=tk.Tk();Window(root,c);root.mainloop()
    finally:
        c.close()


if __name__=='__main__':
    main()
