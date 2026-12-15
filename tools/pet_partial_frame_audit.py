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
VALID='VERIFIED_INDIVIDUAL_FRAME'
MISSING='MISSING_BITMAP_NUMBER'
GEOMETRY='NONPOSITIVE_GEOMETRY_NO_PIXELS'


def partial_plan(c, gid, reference, graphics):
    """Resolve one exact source sequence. Frame bytes are checked on each read."""
    lane,batch,kind=TARGETS[gid]
    idx=c.residual_archive(f'StoneAge-PET-R{lane}-Index.zip')
    d=json.loads(idx._read(f'r{lane}-source-batch-{batch}-receipt.json',MAX_INDEX_BYTES))
    g=d['motion_groups'][gid];h=g['spr_sha256']
    require(g['graphic'] in graphics,'catalog identity')
    rows=validate_inventory(g,reference)
    require(len(rows)==1 and rows[0][0]==kind,'source scope')
    s=rows[0][1];frames=[];refs=[]
    for i,f in enumerate(s['frames']):
        require(len(f)==4 and all(type(v) is int for v in f[1:]),'source frame fields')
        row=dict(index=i,source_fields=f)
        ref=None
        if f[0] is None:
            require(kind=='mixed_sequences','missing number scope')
            row['status']=MISSING
        else:
            require(type(f[0]) is int and f[0]>=0,'source bitmap number')
            m=d['motion_bitmaps'][str(f[0])]
            require(m['bitmap']==f[0],'bitmap identity')
            if m.get('grade')=='SOURCE_READ_UNRESOLVED':
                require(kind=='unresolved_sequences' and m['geometry']=='NONPOSITIVE_GEOMETRY' and
                        (m['width']<=0 or m['height']<=0) and m['size']==16 and m['path'] is None and
                        m['indexed_pixel_sha256'] is None and m['png_sha256'] is None and
                        m['runtime_verified'] is False,'geometry exception')
                row.update(status=GEOMETRY,geometry=[m['width'],m['height']],rd_sha256=m['rd_sha256'])
            else:
                require(m.get('grade',STRICT)==STRICT and m['width']>0 and m['height']>0 and
                        m['path']==f'motion-{f[0]}.png','frame qualification')
                path=f'tw85-r{lane}/'+m['path']
                names=[f'StoneAge-PET-R{lane}-Assets-{n}.zip' for n in range(1,5 if lane==9 else 3)]
                matches=[n for n in names if path in c.residual_archive(n)._members]
                require(len(matches)==1,'direct frame member')
                ref=(m,matches[0],path)
                row.update(status=VALID,indexed_pixel_sha256=m['indexed_pixel_sha256'],png_sha256=m['png_sha256'])
        frames.append(row);refs.append(ref)
    require(sum(f['status']==MISSING for f in frames)==reference['sentinel_frames'] and
            sum(f['status']==GEOMETRY for f in frames)==len(reference['geometry_indices']),
            'source missing/geometry inventory')
    return (dict(group=int(gid),graphic=g['graphic'],resource_sha256=h,sequence_index=s['index'],
                 action=s['action'],direction=s['direction'],duration_raw=s['duration'],frames=frames,playable=False),refs)


def read_position(c, plan, index):
    row,refs=plan
    require(type(index) is int and 0<=index<len(row['frames'])==len(refs),'partial frame position')
    f=row['frames'][index];ref=refs[index]
    require(f['index']==index and row['playable'] is False,'partial frame scope')
    if f['status']!=VALID:
        require(f['status'] in (MISSING,GEOMETRY) and ref is None,'partial unavailable frame binding')
        return None
    require(ref is not None,'partial frame binding')
    m,name,path=ref
    require(m['bitmap']==f['source_fields'][0] and
            m['indexed_pixel_sha256']==f['indexed_pixel_sha256'] and m['png_sha256']==f['png_sha256'],
            'partial frame fingerprint binding')
    return c.decode_residual(m,name,path)


def audit(directory,hf74,baseline):
    raw=hf74.read_bytes();require(sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==HF74_BLOB,'HF74 identity')
    groups=json.loads(raw)['groups'];raw=baseline.read_bytes();require(sha256(raw).hexdigest()==BASELINE,'baseline identity')
    catalog=json.loads(raw)['resource_dossiers']
    c=ResidualCatalog.__new__(ResidualCatalog);c.residual_dir=directory;c.residual_archives={}
    out=[]
    try:
        for gid in sorted(TARGETS):
            reference=groups[gid]
            plan=partial_plan(c,gid,reference,catalog[reference['spr_sha256']]['graphic_numbers'])
            for i in range(len(plan[0]['frames'])):read_position(c,plan,i)
            out.append(plan[0])
        counts=Counter(f['status'] for r in out for f in r['frames'])
        require(counts=={VALID:60,MISSING:17,GEOMETRY:2},'partial frame census')
        return dict(schema='stoneage.pet.partial-frame-audit.r1',rows=out,counts=dict(counts),full_sequence_restored=False,original_renderer_verified=False,gameplay_fields_required=False,private_pixels_published=False)
    finally:
        for z in c.residual_archives.values():z.close()


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('directory','hf74','baseline'):p.add_argument(name,type=Path)
    a=p.parse_args();print(json.dumps(audit(a.directory,a.hf74,a.baseline),sort_keys=True))
