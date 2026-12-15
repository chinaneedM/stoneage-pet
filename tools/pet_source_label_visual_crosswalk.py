"""Join exact public HF74 label positions to accepted direct visual evidence."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha1, sha256
from itertools import combinations
import json
from pathlib import Path

HF74_BLOB='8c69875806d9dff353c60bc3834ec98197d1059d'
RELATION_SHA256='a8f98d334a444dbbe03592cc8acce8eb9a3eed106fd47f28570ca8b19ee30c15'


def build(hf,relation):
    groups={k:g for k,g in hf['groups'].items() if g['scope']=='PET71_NAMED_FULL_MOTION'}
    by_group=defaultdict(set);by_name=defaultdict(set);by_hash=defaultdict(set)
    cardinality=Counter();programs=Counter()
    for p in hf['positions'].values():
        ids=[k for k in p['group_ids'] if k in groups]
        hashes={groups[k]['spr_sha256'] for k in ids}
        cardinality[str(len(hashes))]+=1;programs[p['program']]+=1
        for k in ids:by_group[k].add(p['name'])
        for h in hashes:
            by_hash[h].add(p['name']);by_name[p['name']].add(h)
    pairs=[];counts=Counter()
    def bind(member):
        gid,graphic,h=member
        g=groups[str(gid)]
        if (g['graphic'],g['spr_sha256'])!=(graphic,h):
            raise ValueError('relation source binding')
        return dict(group=gid,graphic=graphic,sha256=h,labels=sorted(by_group[str(gid)]))
    for r in relation['relations']:
        for a,b in combinations(r['members'],2):
            left,right=bind(a),bind(b)
            na,nb=set(left['labels']),set(right['labels'])
            kind=('unlabeled' if not na or not nb else 'disjoint' if not na&nb
                  else 'same_set' if na==nb else 'overlap')
            counts[r['kind']+'|'+kind]+=1
            pairs.append(dict(kind=r['kind'],sequences=r['sequences'],left=left,right=right,label_relation=kind))
    return dict(schema='stoneage.pet.source-label-visual-crosswalk.r1',hf74_blob=HF74_BLOB,
                relation_receipt_sha256=RELATION_SHA256,
                summary=dict(source_positions=len(hf['positions']),programs=dict(programs),named_groups=len(groups),
                             resource_fingerprints=len(by_hash),distinct_literal_labels=len(by_name),
                             position_fingerprint_cardinality=dict(cardinality),
                             labels_with_multiple_fingerprints=sum(len(v)>1 for v in by_name.values()),
                             fingerprints_with_multiple_labels=sum(len(v)>1 for v in by_hash.values()),
                             direct_pair_counts=dict(counts)),
                direct_pairs=pairs,
                shared_fingerprint_labels=[dict(sha256=h,labels=sorted(v)) for h,v in sorted(by_hash.items()) if len(v)>1],
                label_fingerprint_counts=[dict(label=n,fingerprints=len(v)) for n,v in sorted(by_name.items())],
                canonical_pet_merges=0,official_species_count=None,unified_game_fields=None,
                private_pixels_published=False,original_renderer_verified=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('hf74',type=Path);p.add_argument('relations',type=Path)
    p.add_argument('--verify',type=Path)
    a=p.parse_args()
    h=a.hf74.read_bytes();r=a.relations.read_bytes()
    if sha1(b'blob '+str(len(h)).encode()+b'\0'+h).hexdigest()!=HF74_BLOB:
        raise ValueError('HF74 identity')
    if sha256(r).hexdigest()!=RELATION_SHA256:
        raise ValueError('relation receipt identity')
    out=build(json.loads(h),json.loads(r))
    if a.verify is not None and json.loads(a.verify.read_bytes())!=out:
        raise ValueError('derived receipt differs')
    print(json.dumps(out,ensure_ascii=True,sort_keys=True))


if __name__=='__main__':main()
