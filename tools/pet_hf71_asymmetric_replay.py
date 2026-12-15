"""Replay accepted original-source HF70/71 metadata and compare 49 source candidates.

No new original asset access, no image rendering, no species or gameplay inference.
"""
import argparse
from collections import Counter
import gzip
import json
from pathlib import Path
import sys


def frame_comparison(a,b):
    # shape + SPR offset is a separate observable from index-pixel equality.
    if a['geometry']!=b['geometry'] or a['offset']!=b['offset']:
        return 'different_geometry_or_offset'
    if a['pixel'] is not None and b['pixel'] is not None:
        if a['pixel']!=b['pixel']:return 'different_index_pixels'
        return 'same_index_pixels'
    if a['rd']==b['rd']:return 'same_exact_rd'
    return 'unresolved_pixel_comparison'


def sequence_comparison(a,b):
    if a is None:return 'right_only',{}
    if b is None:return 'left_only',{}
    if not a['strict'] or not b['strict']:return 'non_strict_common',{}
    if len(a['frames'])!=len(b['frames']):return 'different_frame_count',{}
    c=Counter(frame_comparison(x,y) for x,y in zip(a['frames'],b['frames'],strict=True))
    if any(k.startswith('different_') for k in c):status='strict_sequence_differs'
    elif c['unresolved_pixel_comparison']:status='strict_sequence_unresolved'
    else:status='strict_sequence_matches'
    return status,dict(c)


def frame_set(rows):
    """Strict indexed pixel/geometry signatures only, ignore frame order and SPR offsets."""
    sig=set();missing=0;occurrences=0
    for row in rows:
        if not row['strict']:continue
        for f in row['frames']:
            occurrences+=1
            if f['pixel'] is None:missing+=1
            else:sig.add((tuple(f['geometry']),f['pixel']))
    return sig,missing,occurrences


def frame_set_comparison(left,right):
    a,am,an=frame_set(left.values())
    b,bm,bn=frame_set(right.values())
    common_keys=left.keys()&right.keys()
    # Shared action/direction keys can still have unequal frame counts.
    ca,cam,can=frame_set(left[k] for k in common_keys if left[k]['strict'] and right[k]['strict'])
    cb,cbm,cbn=frame_set(right[k] for k in common_keys if left[k]['strict'] and right[k]['strict'])
    def metrics(a,b,am,bm,an,bn):
        return dict(left_distinct=len(a),right_distinct=len(b),shared=len(a&b),
                    left_only=len(a-b),right_only=len(b-a),left_missing_digest=am,right_missing_digest=bm,
                    left_occurrences=an,right_occurrences=bn)
    return dict(all_strict_frames=metrics(a,b,am,bm,an,bn),
                common_strict_actions=metrics(ca,cb,cam,cbm,can,cbn),
                same_appearance_proven=False)

def load_indexes(archive,plan=None):
    archive=archive.resolve()
    sys.path.insert(0,str(archive))
    from tools import stoneage_pet_high_first_71_bulk_named_pixels as m
    from tools import stoneage_pet_high_first_74_unified_visual as u
    from tools.stoneage_pet_high_first_57_coverage import PINS,blob
    hf_path=archive/'research/pets/PET-HIGH-FIRST-74-UNIFIED-VISUAL-R1.json'
    hf_raw=hf_path.read_bytes()
    assert blob(hf_raw)=='8c69875806d9dff353c60bc3834ec98197d1059d'
    hf=json.loads(hf_raw)['groups']
    q=json.loads(plan.read_bytes()) if plan is not None else None
    if q is not None:
        assert q['hf74_blob']==blob(hf_raw) and q['canonical_pet_merges']==0
        assert len(q['pairs'])==49 and len(q['members'])==74
    assert blob(m.RECEIPT.read_bytes())=='157cdf72e74ecb328a15e16771cb36e18735ca08'
    assert blob(m.SUMMARY.read_bytes())=='c55a2c74e03ca8af7d41b5888b290106ffe260c3'
    old,targets=m.plan()
    raw=json.loads(gzip.decompress(m.RECEIPT.read_bytes()))
    assert m.verify(raw,old,targets)==json.loads(m.SUMMARY.read_bytes())
    new={}
    for x in raw['observations'].values():
        k=x['bitmap'];key=(x['rd_sha256'],x['size'],x['width'],x['height'])
        value=(x['grade'],key,x['strict']['index_pixels_sha256'])
        if k in new:assert new[k]==value
        new[k]=value
    del raw,targets
    selected={}
    if q is None:
        selected={int(gid):g for gid,g in hf.items() if g['scope']=='PET71_NAMED_FULL_MOTION'}
        assert len(selected)==1317 and len({g['spr_sha256'] for g in selected.values()})==1313
    else:
        for v in q['members']:
            for entry in v['groups']:
                gid=int(entry['group_id']);g=hf[str(gid)]
                assert (g['graphic'],g['spr_sha256'])==(entry['graphic'],v['sha256'])
                assert gid not in selected and g['scope']=='PET71_NAMED_FULL_MOTION'
                selected[gid]=g
    assert blob(m.prev.EXTRA['tw85_animation'][0].read_bytes())==m.prev.EXTRA['tw85_animation'][1]
    assert blob(PINS['frames'][0].read_bytes())==PINS['frames'][1]
    sequences=m.prev.sequence_tables(selected,m.prev.EXTRA['tw85_animation'][0],PINS['frames'][0])
    old_groups={g['group_index']:g for g in old['groups']}
    wanted={f[0] for seq in sequences.values() for a in seq.values() for f in a['frames'] if f[0] is not None}
    bitmap={}
    for n in wanted:
        base=old['bitmap_evidence'][n]
        if n in new:
            grade,key,pixel=new[n]
            assert key in base['content_keys']
        else:
            grade=base['grade'];r=base['receipt']
            key=base['content_keys'][0] if len(set(base['content_keys']))==1 else None
            pixel=r['pixel_sha256'] if r else None
        bitmap[n]=(grade,key,pixel)
    del old,new
    indexes={};grade_counts=Counter()
    for gid,ref in selected.items():
        g=old_groups[gid]
        assert (g['graphic'],g['spr_sha256'])==(ref['graphic'],ref['spr_sha256'])
        seq=sequences[gid];assert sum(a['count'] for a in seq.values())==ref['frame_occurrences']
        status,counts,states=u.group_motion(seq,lambda n:bitmap[n][0])
        assert status==ref['status'] and dict(states)==ref['sequence_status']
        rows={}
        for i,a in seq.items():
            k=i if q is None else (a['action'],a['direction'])
            assert k not in rows,'ambiguous action/direction'
            strict=bool(a['frames']) and all(f[0] is not None and bitmap[f[0]][0]==m.STRICT for f in a['frames'])
            frames=[]
            if strict:
                for n,x,y,w in a['frames']:
                    grade,rd,pixel=bitmap[n]
                    assert rd is not None
                    frames.append(dict(geometry=rd[2:],offset=(x,y),rd=rd,pixel=pixel))
                    grade_counts['strict_with_pixel_digest' if pixel is not None else 'strict_exact_rd_only']+=1
            rows[k]=dict(index=i,strict=strict,frames=frames,duration=a['duration'],
                         words=tuple(f[3] for f in a['frames']))
        h=ref['spr_sha256']
        if h in indexes:assert indexes[h]==rows,'same SPR different source tables'
        indexes[h]=rows
    return indexes,selected,grade_counts,blob(hf_raw),q


def replay(archive,plan):
    indexes,selected,grade_counts,source_blob,q=load_indexes(archive,plan)
    report=[];totals=Counter();pair_kinds=Counter();frame_set_kinds=Counter()
    for p in q['pairs']:
        a,b=p['hashes'];left,right=indexes[a],indexes[b]
        rows=[];counts=Counter()
        for key in sorted(left.keys()|right.keys()):
            x,y=left.get(key),right.get(key)
            status,frames=sequence_comparison(x,y)
            row=dict(action=key[0],direction=key[1],left_index=x['index'] if x else None,
                     right_index=y['index'] if y else None,status=status,frame_comparison=frames)
            if x and y:
                row.update(duration_equal=x['duration']==y['duration'],fourth_field_equal=x['words']==y['words'])
            rows.append(row);counts[status]+=1
        totals.update(counts)
        if counts['strict_sequence_differs'] or counts['different_frame_count']:kind='known_common_difference'
        elif counts['strict_sequence_matches'] and not (counts['strict_sequence_unresolved'] or counts['non_strict_common']):kind='all_compared_common_strict_match'
        else:kind='insufficient_common_evidence'
        pair_kinds[kind]+=1
        sets=frame_set_comparison(left,right)
        fs=sets['all_strict_frames']
        if fs['left_missing_digest'] or fs['right_missing_digest']:grade='incomplete_digest_coverage'
        elif not fs['left_distinct'] or not fs['right_distinct']:grade='empty_strict_frame_set'
        elif not fs['shared']:grade='no_shared_indexed_frame_signature'
        elif not fs['left_only'] and not fs['right_only']:grade='equal_indexed_frame_sets'
        elif not fs['left_only'] or not fs['right_only']:grade='strict_subset'
        else:grade='partial_overlap'
        frame_set_kinds[grade]+=1
        report.append(dict(hashes=[a,b],slots=p['slots'],kind=kind,counts=dict(counts),keys=rows,
                           frame_sets=sets,frame_set_class=grade))
    return dict(schema='stoneage.pet.hf71-asymmetric-replay.r1',source_blob=source_blob,
                source_receipt_blob='157cdf72e74ecb328a15e16771cb36e18735ca08',
                summary=dict(pairs=len(report),members=len(indexes),groups=len(selected),
                             compared_key_status=dict(totals),pair_classes=dict(pair_kinds),
                             source_frame_evidence=dict(grade_counts),frame_set_classes=dict(frame_set_kinds)),comparisons=report,
                original_bytes_reacquired=False,private_pixels_published=False,
                original_renderer_verified=False,official_species_count=None,canonical_pet_merges=0)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('archive','plan','output'):p.add_argument(n,type=Path)
    a=p.parse_args();q=replay(a.archive,a.plan)
    a.output.write_text(json.dumps(q,sort_keys=True,separators=(',',':'))+'\n',encoding='utf-8')
    print('HF71_ASYMMETRIC_SUMMARY='+json.dumps(q['summary'],sort_keys=True),flush=True)
    for r in q['comparisons']:
        print('PAIR='+json.dumps({k:v for k,v in r.items() if k!='keys'},sort_keys=True),flush=True)


if __name__=='__main__':main()
