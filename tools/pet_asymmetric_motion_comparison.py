"""Compare strictly qualified common action/direction keys across unequal motion tables.

This compares delivered receipt signatures, not freshly decoded images. The
caller must bind the original source receipt and its archive before invoking it.
Non-strict, absent and ambiguous keys are never treated as matching.
"""
from collections import Counter
from pet_visual_catalog_residual import validate_inventory, STRICT, require
from pet_r123_visual_equivalence import digest


def motion_index(group, reference, bitmaps):
    rows=validate_inventory(group,reference)
    keys={}
    for kind,s in rows:
        key=s['action'],s['direction']
        require(all(type(v) is int for v in (*key,s['index'],s['duration'])),'source header')
        require(key not in keys,'ambiguous action direction')
        item=dict(index=s['index'],kind=kind,duration=s['duration'],frames=s['count'])
        if kind=='sequences':
            pixels=[];words=[]
            require(s['count']>0,'empty strict sequence')
            for f in s['frames']:
                require(len(f)==4 and all(type(v) is int for v in f) and f[0]>=0,'strict frame fields')
                b,x,y,w=f;m=bitmaps[str(b)]
                require(m['bitmap']==b and m['path']==f'motion-{b}.png' and
                        m.get('grade',STRICT)==STRICT and min(m['width'],m['height'])>0,'strict bitmap identity')
                pixels.append((m['width'],m['height'],x,y,m['indexed_pixel_sha256']))
                words.append(w)
            item.update(pixel_signature=digest(pixels),words=tuple(words))
        keys[key]=item
    return keys


def compare(left,right):
    rows=[];counts=Counter()
    for key in sorted(left.keys()|right.keys()):
        a,b=left.get(key),right.get(key)
        if a is None:status='right_only'
        elif b is None:status='left_only'
        elif a['kind']!='sequences' or b['kind']!='sequences':status='non_strict_common'
        elif a['pixel_signature']==b['pixel_signature']:status='strict_signature_match'
        else:status='strict_signature_differs'
        row=dict(action=key[0],direction=key[1],left_index=a['index'] if a else None,
                 right_index=b['index'] if b else None,status=status)
        if a and b and a['kind']==b['kind']=='sequences':
            row['duration_equal']=a['duration']==b['duration']
            row['fourth_field_equal']=a['words']==b['words']
            row['frame_count_equal']=a['frames']==b['frames']
        rows.append(row);counts[status]+=1
    return dict(counts=dict(counts),keys=rows,private_pixels_replayed=False,
                original_renderer_verified=False,canonical_pet_merge=False)


def audit(directory,hf74,plan):
    """Read exact pinned archives and source index entries; retain missing groups."""
    from contextlib import ExitStack
    from hashlib import sha1
    import json
    from pet_visual_catalog_relations import Packages, HF74_BLOB
    raw=hf74.read_bytes()
    require(sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==HF74_BLOB,'HF74 identity')
    groups=json.loads(raw)['groups'];q=json.loads(plan.read_bytes())
    require(q['hf74_blob']==HF74_BLOB and q['canonical_pet_merges']==0,'plan evidence boundary')
    target={}
    for m in q['members']:
        for row in m['groups']:
            gid=row['group_id'];ref=groups[gid]
            require(ref['spr_sha256']==m['sha256'] and ref['graphic']==row['graphic'] and
                    ref['scope']=='PET71_NAMED_FULL_MOTION','plan source binding')
            require(gid not in target,'duplicate plan group')
            target[gid]=m['sha256']
    indexes={};carrier=set();seen=set()
    with ExitStack() as stack:
        packages=Packages(stack,directory)
        for lane,member,doc in packages.batches():
            carrier.add(digest(doc['source_files']))
            for gid,g in doc['motion_groups'].items():
                if gid not in target:continue
                require(gid not in seen,'duplicate source group');seen.add(gid)
                ix=motion_index(g,groups[gid],doc['motion_bitmaps'])
                h=target[gid]
                require(h not in indexes or indexes[h]==ix,'same SPR has different receipt tables')
                indexes[h]=ix
    require(len(carrier)==1,'multiple source carriers')
    rows=[]
    for row in q['pairs']:
        a,b=row['hashes']
        require(a!=b and a in set(target.values()) and b in set(target.values()),'plan pair binding')
        result=compare(indexes[a],indexes[b]) if a in indexes and b in indexes else None
        rows.append(dict(hashes=[a,b],slots=row['slots'],comparison=result,
                         missing_source=[h for h in (a,b) if h not in indexes]))
    return dict(schema='stoneage.pet.asymmetric-motion-receipt-comparison.r1',
                source_groups_seen=len(seen),source_groups_expected=len(target),
                comparisons=rows,private_pixels_replayed=False,original_renderer_verified=False,
                official_species_count=None,canonical_pet_merges=0)


if __name__=='__main__':
    import argparse,json
    from pathlib import Path
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('directory','hf74','plan'):p.add_argument(name,type=Path)
    a=p.parse_args();print(json.dumps(audit(a.directory,a.hf74,a.plan),sort_keys=True))
