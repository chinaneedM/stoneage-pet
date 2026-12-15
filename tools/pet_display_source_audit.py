"""Audit historical candidate orientation and TW10 countdown; not native runtime."""
import argparse
from collections import Counter
from hashlib import sha1, sha256
from io import BytesIO
import json
from pathlib import Path
from PIL import Image, ImageChops
from pet_visual_catalog_residual import ResidualCatalog, require, MAX_INDEX_BYTES, MAX_FRAME_BYTES
from pet_visual_catalog import Catalog
from stoneage_pet_late_motion_assets import SOURCE_PALETTE_SHA256, PREVIEW_PALETTE_SHA256, _verify_preview_palette
from stoneage_pet_preview_timing import preview_timing, R101_RECEIPT_BLOB


def candidate_image(gray,palette):
    require(sha256(palette).hexdigest()==PREVIEW_PALETTE_SHA256,'candidate palette identity')
    require(gray.mode=='RGBA','decoded grayscale contract')
    r,g,b,a=gray.split()
    require(ImageChops.difference(r,g).getbbox() is None and ImageChops.difference(r,b).getbbox() is None and a.getextrema()==(255,255),'non-grayscale frame')
    p=Image.frombytes('P',gray.size,r.tobytes()).transpose(Image.Transpose.FLIP_TOP_BOTTOM)
    p.putpalette(palette);p.info['transparency']=0
    return p.convert('RGBA')


def palette_audit(directory, *, return_palette=False, catalog=None):
    c = catalog
    if c is None:
        c=ResidualCatalog.__new__(ResidualCatalog);c.residual_dir=Path(directory);c.residual_archives={}
    else:
        require(c.residual_dir == Path(directory), 'palette archive directory mismatch')
    stats={};palette=None
    try:
        for lane,splits,batches in ((8,2,4),(9,4,7),(10,2,4)):
            idx=c.residual_archive(f'StoneAge-PET-R{lane}-Index.zip')
            doc=json.loads(idx._read(f'r{lane}-color-preview-receipt.json',MAX_INDEX_BYTES))
            require(doc['palette_sha256']==SOURCE_PALETTE_SHA256 and doc['native_runtime_palette_verified'] is False,'candidate source')
            metas={}
            for batch in range(1,batches+1):
                d=json.loads(idx._read(f'r{lane}-source-batch-{batch}-receipt.json',MAX_INDEX_BYTES))
                for m in d['motion_bitmaps'].values():
                    if m.get('path') and m.get('png_sha256'):
                        key=f'tw85-r{lane}/'+m['path']
                        require(key not in metas or metas[key]==m,'duplicate frame receipt drift')
                        metas[key]=m
            for i in range(1,splits+1):
                name=f'StoneAge-PET-R{lane}-Assets-{i}.zip';z=c.residual_archive(name)
                keys=sorted(k for k,v in doc['images'].items() if k in metas and k in z._members and v['path'] in z._members)
                require(len(keys)>=64,'sample population')
                selected=[keys[j*(len(keys)-1)//63] for j in range(64)];counts=Counter()
                for k in selected:
                    m=metas[k];v=doc['images'][k]
                    gray=c.decode_residual(m,name,k)
                    raw=z._read(v['path'],MAX_FRAME_BYTES)
                    require(sha256(raw).hexdigest()==v['sha256'],'color PNG identity');_verify_preview_palette(raw)
                    with Image.open(BytesIO(raw)) as im:
                        im.load();require(im.mode=='P' and im.size==gray.size,'color format')
                        pal=bytes(im.getpalette());require(palette is None or pal==palette,'palette drift');palette=pal
                        actual=im.tobytes();direct=gray.getchannel('R').tobytes()
                        flipped=gray.getchannel('R').transpose(Image.Transpose.FLIP_TOP_BOTTOM).tobytes()
                        require(actual==flipped,'old candidate orientation mismatch')
                        counts['symmetric_or_direct' if actual==direct else 'vertical_flip_required']+=1
                        require(candidate_image(gray,palette).tobytes()==im.convert('RGBA').tobytes(),'RGBA reconstruction mismatch')
                stats[name]=dict(population=len(keys),sample=len(selected),**counts)
        require(palette is not None,'no palette evidence')
        return (stats,palette) if return_palette else stats
    finally:
        if catalog is None:
            for z in c.residual_archives.values():z.close()


def verify_r101(r101):
    raw=r101.read_bytes()
    require(sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==R101_RECEIPT_BLOB,'R101 identity')
    d=json.loads(raw)['compiled_contract']
    require(d['positive_frame_count_ticks']=='max(1, floor(duration / (16 * frame_count)))' and d['tick_milliseconds_proven'] is False,'R101 contract')


def timing_audit(archive,baseline,r101):
    verify_r101(r101)
    c=Catalog(archive,baseline);counts=Counter();ticks=Counter();resources=set()
    try:
        for h,r in c.records.items():
            for o in r['options']:
                plan=dict(o)
                if o['source']=='tw10':
                    require(o['scope']=='FULL_TW10_SEQUENCE','TW10 scope')
                    plan['scope']='FULL_TW10_SOURCE_SEQUENCE'
                t=preview_timing(plan,fixed_ms=100,tw10_tick_ms=2)
                counts[t['mode']]+=1
                require(t['native_wall_clock_verified'] is False,'clock promotion')
                if o['source']=='tw10':
                    n=len(o['paths']);v=o['duration_raw'];q=t['source_frame_ticks']
                    require(q>=1 and (q==1 and v<32*n or q>1 and 16*n*q<=v<16*n*(q+1)),'integer countdown invariant')
                    require(t['interval_ms']==2*q and t['source_cycle_ticks']==n*q,'preview scaling')
                    ticks[q]+=1;resources.add(h)
                else:
                    require(t['source_frame_ticks'] is None and t['interval_ms']==100,'cross-carrier timing leakage')
        require(len(resources)==124 and sum(ticks.values())==6944,'TW10 source coverage')
        return dict(tw10_resources=len(resources),countdown_sequences=sum(ticks.values()),frame_tick_histogram=dict(sorted(ticks.items())),preview_modes=dict(counts),user_selected_tick_ms=2,original_tick_ms_verified=False)
    finally:c.close()


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('late_directory','r123','baseline','r101'):p.add_argument(n,type=Path)
    a=p.parse_args();print(json.dumps(dict(schema='stoneage.pet.display-source-audit.r1',palette_samples=palette_audit(a.late_directory),timing=timing_audit(a.r123,a.baseline,a.r101),original_renderer_verified=False,private_pixels_published=False),sort_keys=True))
