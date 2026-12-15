"""Replay the four unavailable catalog groups from pinned public source tables.

No original client bytes, no rendering inference, and no replacement frames.
"""
import argparse
from collections import Counter
from hashlib import sha1
import json
from pathlib import Path
import sys
from verify_pet_cross_carrier_geometry import load as geometry_receipt

EXPECTED={1369:(101685,28,(),(0,)),1536:(101852,5,(2,3,4),()),
          1541:(101857,20,(),(19,)),1544:(101860,26,tuple(range(12,26)),())}


def require(ok,message):
    if not ok:
        raise ValueError(message)


def classify(gid, ref, sequence, raw_rows, geometry):
    graphic,count,sentinel_positions,geometry_positions=EXPECTED[gid]
    require(ref['graphic']==graphic and ref['animation_headers']==1
            and ref['frame_occurrences']==count and sequence['count']==count
            and len(raw_rows)==len(sequence['frames'])==count,'group inventory')
    out=[]
    for i,(raw,frame) in enumerate(zip(raw_rows,sequence['frames'],strict=True)):
        require(int(raw['group_index'])==gid and int(raw['anim_index'])==0
                and int(raw['frame_index'])==i and raw['sentinel'] in ('0','1'),
                'source frame position')
        n=None if raw['sentinel']=='1' else int(raw['bmp_no'])
        require(frame==[n,int(raw['pos_x']),int(raw['pos_y']),int(raw['sound_no'])],
                'source fields mismatch')
        status='MAPPED_POSITION_NOT_NEW_PIXEL_VERIFICATION'
        if i in sentinel_positions:
            require(n is None and raw['bmp_no']=='4294967295','expected uint32 max sentinel')
            status='SOURCE_TABLE_SENTINEL'
        elif i in geometry_positions:
            require(n is not None and geometry is not None
                    and geometry['bitmap']==n and geometry['size']==16
                    and geometry['height']<0,'geometry binding')
            status='NONPOSITIVE_GEOMETRY_NO_PIXELS'
        else:
            require(n is not None,'unexpected sentinel')
        out.append(dict(index=i,bitmap_token=raw['bmp_no'],sentinel_flag=raw['sentinel'],
                        fields=frame,status=status))
    require(ref['sentinel_frames']==len(sentinel_positions)
            and len(ref['geometry_indices'])==len(geometry_positions),'HF74 exception inventory')
    return dict(group=gid,graphic=graphic,spr_sha256=ref['spr_sha256'],
                action=sequence['action'],direction=sequence['direction'],
                duration_raw=sequence['duration'],frames=out,
                hf74_mapped_motion_status=ref['status'],playable=False,
                renderer_semantics_verified=False)


def sentinel_census(rows):
    """Compare all positions in the pinned TW85 frame table, not just four groups."""
    sequences={}
    for raw in rows:
        key=(int(raw['group_index']),int(raw['anim_index']))
        items=sequences.setdefault(key,[])
        require(int(raw['frame_index'])==len(items),'frame order')
        flag=raw['sentinel']
        require(flag in ('0','1') and (flag=='1')==(raw['bmp_no']=='4294967295'),
                'uint32 max sentinel marker consistency')
        items.append((flag=='1',int(raw['pos_x']),int(raw['pos_y']),int(raw['sound_no'])))
    positions=Counter();sequence_kinds=Counter();words=Counter();groups=set()
    sentinel_nonzero_offset=0
    for key,items in sequences.items():
        marked=[i for i,f in enumerate(items) if f[0]]
        if not marked:continue
        groups.add(key[0])
        mapped=[i for i,f in enumerate(items) if not f[0]]
        if not mapped:kind='all_sentinel'
        elif min(marked)>max(mapped):kind='tail_only'
        elif max(marked)<min(mapped):kind='head_only'
        else:kind='mixed_placement'
        sequence_kinds[kind]+=1
        for i in marked:
            _,x,y,w=items[i]
            pos='all_sentinel' if not mapped else 'before_first_mapped' if i<min(mapped) else 'after_last_mapped' if i>max(mapped) else 'between_mapped'
            positions[pos]+=1;words[w]+=1
            sentinel_nonzero_offset+=bool(x or y)
    return dict(nonempty_sequences=len(sequences),groups_with_sentinels=len(groups),
                sequences_with_sentinels=sum(sequence_kinds.values()),
                sentinel_positions=sum(positions.values()),
                sequence_placement_counts=dict(sequence_kinds),
                position_placement_counts=dict(positions),
                sentinel_sound_word_counts={str(k):v for k,v in sorted(words.items())},
                sentinel_nonzero_offset_positions=sentinel_nonzero_offset,
                renderer_semantics_verified=False)


def replay(archive):
    sys.path.insert(0,str(archive.resolve()))
    from tools.stoneage_pet_high_first_57_coverage import PINS,blob,gzrows
    from tools import stoneage_pet_high_first_66_motion_inheritance as prev
    p=archive/'research/pets/PET-HIGH-FIRST-74-UNIFIED-VISUAL-R1.json'
    raw=p.read_bytes()
    require(blob(raw)=='8c69875806d9dff353c60bc3834ec98197d1059d','HF74 pin')
    hf=json.loads(raw)['groups']
    for path,pin in (PINS['frames'],prev.EXTRA['tw85_animation'],PINS['groups']):
        require(blob(path.read_bytes())==pin,'source table pin')
    selected={gid:hf[str(gid)] for gid in EXPECTED}
    for r in gzrows(PINS['groups'][0]):
        gid=int(r['index'])
        if gid in selected:
            g=selected[gid]
            require(int(r['spr_no'])==g['graphic'] and r['segment_sha256']==g['spr_sha256'],
                    'source SPR identity')
    seq=prev.sequence_tables(selected,prev.EXTRA['tw85_animation'][0],PINS['frames'][0])
    source={gid:[] for gid in EXPECTED}
    for r in gzrows(PINS['frames'][0]):
        gid=int(r['group_index'])
        if gid in source:source[gid].append(r)
    geos={r['group_id']:r['tw85']['geometry'] for r in geometry_receipt()['rows']
          if r['tw85']['geometry']}
    rows=[classify(gid,selected[gid],seq[gid][0],source[gid],geos.get(gid))
          for gid in EXPECTED]
    counts=Counter(f['status'] for r in rows for f in r['frames'])
    require(counts=={'MAPPED_POSITION_NOT_NEW_PIXEL_VERIFICATION':60,
                     'SOURCE_TABLE_SENTINEL':17,'NONPOSITIVE_GEOMETRY_NO_PIXELS':2},
            'four group census')
    return dict(schema='stoneage.pet.four-group-source-position-replay.r2',rows=rows,
                counts=dict(counts),tw85_global_sentinel_census=sentinel_census(gzrows(PINS['frames'][0])),original_bytes_reacquired=False,
                original_renderer_verified=False,new_pixels_recovered=0,
                official_species_count=None,full_sequences_restored=0)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('archive',type=Path);p.add_argument('output',type=Path)
    a=p.parse_args();q=replay(a.archive)
    a.output.write_text(json.dumps(q,sort_keys=True,separators=(',',':'))+'\n',encoding='utf-8')
    print('PARTIAL_SOURCE_COUNTS='+json.dumps(q['counts'],sort_keys=True))
    print('TW85_SENTINEL_CENSUS='+json.dumps(q['tw85_global_sentinel_census'],sort_keys=True))
    for row in q['rows']:
        print('PARTIAL_SOURCE_GROUP='+json.dumps(row,sort_keys=True))


if __name__=='__main__':main()
