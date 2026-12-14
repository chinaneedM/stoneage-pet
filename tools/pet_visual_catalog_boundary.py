"""Recover exact same-carrier cross-split frames; bounded preview opt-in only."""
import argparse
from collections import Counter
import json
from pathlib import Path
from pet_visual_catalog_residual import ResidualCatalog, Window, require, validate_inventory, STRICT, MAX_INDEX_BYTES

REUSE = {'536', '538', '540'}
BOUNDED = {'819', '1329', '1465', '1479', '1482', '1495', '1586'}
COMPARE = ('adrn_sha256', 'rd_sha256', 'bitmap', 'index', 'alias', 'size', 'width', 'height', 'path', 'png_sha256', 'indexed_pixel_sha256')
R5 = 'StoneAge-PET-R5-Part-1.zip'
R10 = 'StoneAge-PET-R10-Index.zip'
SPLITS = ('StoneAge-PET-R10-Assets-1.zip', 'StoneAge-PET-R10-Assets-2.zip')


def same_frame(a,b):
    return all(k in a and k in b and a[k] == b[k] for k in COMPARE)


def verify_bounded(m):
    b=m['boundary']; t=b['terminal_command']; n=m['width']*m['height']
    require(n>0 and m['grade']=='BOUNDED_CANVAS_RECEIPT' and
            m['strict']['status']=='STRICT_DECODE_REJECTED' and
            b['status']=='TERMINAL_C2_ZERO_OUTSIDE_CANVAS' and b['flag']==1 and
            b['strict_status_retained']=='STRICT_DECODE_REJECTED' and b['excess_all_zero'] is True and
            b['expected_canvas_pixels']==n and b['stream_length']==n+1 and b['excess_count']==1 and
            b['canvas_prefix_sha256']==m['indexed_pixel_sha256'] and t['control']==194 and t['count']==2 and
            t['output_start']==n-1 and t['output_end']==n+1 and
            t['command_end']==b['encoded_payload_bytes'] and t['command_offset']==t['command_end']-1,
            'unsupported bounded canvas evidence')


class BoundaryCatalog(ResidualCatalog):
    def __init__(self, archive, baseline, late_directory, hf74, *, allow_bounded=False):
        self.allow_bounded=allow_bounded
        super().__init__(archive,baseline,late_directory,hf74)

    def _extend(self):
        super()._extend()
        self.boundary_added=Counter(); self.boundary_frames=Counter(); self.boundary_unique=set()
        self.boundary_rows=[]; self.shared_bitmaps=set(); self.bounded_bitmaps=set()
        old=self.residual_archive(R5)
        earlier=[json.loads(old._read(f'r5-source-batch-{b}-receipt.json',MAX_INDEX_BYTES)) for b in range(1,4)]
        idx=self.residual_archive(R10)
        for batch in range(1,5):
            doc=json.loads(idx._read(f'r10-source-batch-{batch}-receipt.json',MAX_INDEX_BYTES))
            require(all(d['source_files']==doc['source_files'] for d in earlier),'cross-split source carrier mismatch')
            for gid,g in sorted(doc['motion_groups'].items(),key=lambda x:int(x[0])):
                if gid not in REUSE | BOUNDED: continue
                h=g['spr_sha256']; rec=self.records[h]
                require(g['graphic'] in rec['graphics'],'catalog graphic mismatch')
                rows=validate_inventory(g,self.hf74[gid])
                existing={o.get('sequence_index') for o in rec['options'] if o['source']=='tw85_r10_residual'}
                for key,s in rows:
                    reuse=gid in REUSE and key=='sequences' and s['index'] not in existing
                    bounded=gid in BOUNDED and key=='bounded_sequences'
                    if not (reuse or bounded): continue
                    refs=[]; shared=0; bounds=0
                    for f in s['frames']:
                        require(len(f)==4 and all(type(v) is int for v in f) and f[0]>=0,'invalid source frame')
                        m=doc['motion_bitmaps'][str(f[0])]
                        require(m['bitmap']==f[0] and m['path']==f'motion-{f[0]}.png','source bitmap mismatch')
                        if m.get('grade')=='BOUNDED_CANVAS_RECEIPT':
                            require(bounded,'bounded frame in strict action');verify_bounded(m);bounds+=1;self.bounded_bitmaps.add(f[0])
                        else: require(m.get('grade')==STRICT,'unqualified source bitmap')
                        path='tw85-r10/'+m['path']
                        matches=[n for n in SPLITS if path in self.residual_archive(n)._members]
                        require(len(matches)<=1,'ambiguous direct member')
                        if matches: name=matches[0]
                        else:
                            require(reuse,'bounded source member absent')
                            proofs=[d['motion_bitmaps'][str(f[0])] for d in earlier if str(f[0]) in d['motion_bitmaps']]
                            require(proofs and all(same_frame(p,m) for p in proofs),'cross-split frame proof mismatch')
                            name=R5;path='tw85-r5/'+m['path'];require(path in old._members,'prior frame absent')
                            shared+=1;self.shared_bitmaps.add(f[0])
                        self.decode_residual(m,name,path)
                        self.boundary_unique.add((name,path));refs.append((name,path,m))
                    require(bool(refs) and ((shared>0 and bounds==0) if reuse else (bounds>0 and shared==0)),'action class mismatch')
                    grade='strict_reused' if reuse else 'bounded_preview'
                    self.boundary_added[grade]+=1;self.boundary_frames[grade]+=len(refs)
                    self.boundary_rows.append(dict(group=int(gid),index=s['index'],grade=grade,frames=len(refs),shared_frames=shared,bounded_frames=bounds))
                    if reuse or self.allow_bounded:
                        rec['options'].append(dict(source='tw85_r10_boundary_residual',position=int(gid),name=' / '.join(rec['names']),graphic=g['graphic'],action=s['action'],direction=s['direction'],duration_raw=s['duration'],sequence_index=s['index'],source_fields=[f[1:] for f in s['frames']],paths=tuple(p for _,p,_ in refs),scope='TW85_STRICT_GRAYSCALE_SEQUENCE' if reuse else 'BOUNDED_CANVAS_OPT_IN_NOT_ORIGINAL_RENDERER',residual_refs=refs))
        require(self.boundary_added=={'strict_reused':24,'bounded_preview':7},'boundary action census')
        self.keys.sort(key=lambda h: (not bool(self.records[h]['options']),self.records[h]['names'],h))

    def summary(self):
        return dict(**super().summary(),allow_bounded=self.allow_bounded,
                    boundary_verified_actions=dict(self.boundary_added),boundary_verified_frames=dict(self.boundary_frames),
                    boundary_unique_pngs=len(self.boundary_unique),shared_bitmap_count=len(self.shared_bitmaps),
                    bounded_bitmap_count=len(self.bounded_bitmaps),strict_playable=1342,
                    bounded_only_preview_resources=7,unresolved_resources=4,
                    boundary_rows=self.boundary_rows,original_renderer_verified=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('r123','baseline','late_directory','hf74'): p.add_argument(name,type=Path)
    p.add_argument('--audit',action='store_true');p.add_argument('--allow-bounded',action='store_true')
    a=p.parse_args();c=BoundaryCatalog(a.r123,a.baseline,a.late_directory,a.hf74,allow_bounded=a.allow_bounded)
    try:
        if a.audit: print(json.dumps(c.summary(),sort_keys=True))
        else:
            import tkinter as tk
            root=tk.Tk();Window(root,c);root.mainloop()
    finally:c.close()


if __name__=='__main__':main()
