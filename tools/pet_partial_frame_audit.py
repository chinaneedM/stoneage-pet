"""Inspect four incomplete sequences; never replace missing frames or count playback."""
import argparse
from collections import Counter
from hashlib import sha1, sha256
import json
from pathlib import Path
from pet_visual_catalog_residual import ResidualCatalog, require, validate_inventory, HF74_BLOB, STRICT, MAX_INDEX_BYTES
from pet_r123_visual_equivalence import BASELINE

TARGETS={'1369':(10,2,'unresolved_sequences'),'1536':(9,5,'mixed_sequences'),
         '1541':(10,3,'unresolved_sequences'),'1544':(9,5,'mixed_sequences')}


def audit(directory,hf74,baseline):
    raw=hf74.read_bytes();require(sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==HF74_BLOB,'HF74 identity')
    groups=json.loads(raw)['groups'];raw=baseline.read_bytes();require(sha256(raw).hexdigest()==BASELINE,'baseline identity')
    catalog=json.loads(raw)['resource_dossiers']
    # Reuse only the accepted private archive/PNG reader, not the full catalog initialization.
    c=ResidualCatalog.__new__(ResidualCatalog);c.residual_dir=directory;c.residual_archives={}
    out=[]
    try:
        for gid,(lane,batch,kind) in sorted(TARGETS.items()):
            idx=c.residual_archive(f'StoneAge-PET-R{lane}-Index.zip')
            d=json.loads(idx._read(f'r{lane}-source-batch-{batch}-receipt.json',MAX_INDEX_BYTES))
            g=d['motion_groups'][gid];h=g['spr_sha256'];require(g['graphic'] in catalog[h]['graphic_numbers'],'catalog identity')
            rows=validate_inventory(g,groups[gid]);require(len(rows)==1 and rows[0][0]==kind,'source scope')
            s=rows[0][1];frames=[]
            for i,f in enumerate(s['frames']):
                require(len(f)==4 and all(type(v) is int for v in f[1:]),'source frame fields')
                row=dict(index=i,source_fields=f)
                if f[0] is None:
                    require(kind=='mixed_sequences','missing number scope');row['status']='MISSING_BITMAP_NUMBER'
                else:
                    m=d['motion_bitmaps'][str(f[0])];require(m['bitmap']==f[0],'bitmap identity')
                    if m.get('grade')=='SOURCE_READ_UNRESOLVED':
                        require(kind=='unresolved_sequences' and m['geometry']=='NONPOSITIVE_GEOMETRY' and (m['width']<=0 or m['height']<=0) and m['size']==16 and m['path'] is None and m['indexed_pixel_sha256'] is None and m['png_sha256'] is None and m['runtime_verified'] is False,'geometry exception')
                        row.update(status='NONPOSITIVE_GEOMETRY_NO_PIXELS',geometry=[m['width'],m['height']],rd_sha256=m['rd_sha256'])
                    else:
                        require(m.get('grade',STRICT)==STRICT and m['width']>0 and m['height']>0 and m['path']==f'motion-{f[0]}.png','frame qualification')
                        path=f'tw85-r{lane}/'+m['path'];names=[f'StoneAge-PET-R{lane}-Assets-{n}.zip' for n in range(1,5 if lane==9 else 3)]
                        matches=[n for n in names if path in c.residual_archive(n)._members];require(len(matches)==1,'direct frame member')
                        c.decode_residual(m,matches[0],path)
                        row.update(status='VERIFIED_INDIVIDUAL_FRAME',indexed_pixel_sha256=m['indexed_pixel_sha256'],png_sha256=m['png_sha256'])
                frames.append(row)
            out.append(dict(group=int(gid),graphic=g['graphic'],resource_sha256=h,sequence_index=s['index'],action=s['action'],direction=s['direction'],duration_raw=s['duration'],frames=frames,playable=False))
        counts=Counter(f['status'] for r in out for f in r['frames']);require(counts=={'VERIFIED_INDIVIDUAL_FRAME':60,'MISSING_BITMAP_NUMBER':17,'NONPOSITIVE_GEOMETRY_NO_PIXELS':2},'partial frame census')
        return dict(schema='stoneage.pet.partial-frame-audit.r1',rows=out,counts=dict(counts),full_sequence_restored=False,original_renderer_verified=False,gameplay_fields_required=False,private_pixels_published=False)
    finally:
        for z in c.residual_archives.values():z.close()


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('directory','hf74','baseline'):p.add_argument(name,type=Path)
    a=p.parse_args();print(json.dumps(audit(a.directory,a.hf74,a.baseline),sort_keys=True))
