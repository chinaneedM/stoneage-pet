"""Supplement pixel-digest census with exact qualified original RD block identities.

A different RD block is not evidence of a different decoded appearance. This
comparison only establishes shared/equal content keys, separately from pixels.
"""
import argparse
from collections import Counter,defaultdict
import json
from pathlib import Path
from pet_hf71_asymmetric_replay import load_indexes


def profile(rows):
    frames=[f for r in rows.values() if r['strict'] for f in r['frames']]
    keys=frozenset(tuple(f['rd']) for f in frames)
    missing=sum(f['pixel'] is None for f in frames)
    return dict(keys=keys,frames=len(frames),missing=missing,
                complete=bool(frames) and all(r['strict'] for r in rows.values()))


def compare(indexes):
    profiles={h:profile(rows) for h,rows in sorted(indexes.items())}
    gaps={h for h,r in profiles.items() if r['missing']}
    eligible={h:r for h,r in profiles.items() if r['complete']}
    inverted=defaultdict(set)
    for h,r in eligible.items():
        for k in r['keys']:inverted[k].add(h)
    rows=[];counts=Counter()
    for h in sorted(gaps):
        a=profiles[h]
        if not a['complete']:continue
        candidates=set()
        for k in a['keys']:candidates.update(inverted[k])
        for other in sorted(candidates-{h}):
            if other in gaps and other<h:continue
            b=profiles[other];x,y=a['keys'],b['keys'];shared=len(x&y)
            kind='equal_exact_rd_sets' if x==y else 'proper_subset_exact_rd' if x<y or y<x else 'partial_exact_rd_overlap'
            rows.append(dict(left=h,right=other,kind=kind,left_distinct=len(x),right_distinct=len(y),
                             shared=shared,left_missing_digest=a['missing'],right_missing_digest=b['missing']))
            counts[kind]+=1
    assessed=gaps & eligible.keys()
    matched={h for r in rows for h in (r['left'],r['right'])}
    details=[dict(sha256=h,strict_frames=profiles[h]['frames'],missing_digest_frames=profiles[h]['missing'],
                  distinct_exact_rd_keys=len(profiles[h]['keys']),full_strict_scope=profiles[h]['complete']) for h in sorted(gaps)]
    return dict(summary=dict(resources=len(profiles),missing_digest_resources=len(gaps),
                            missing_digest_frames=sum(r['missing'] for r in profiles.values()),
                            fully_strict_gap_resources=sum(profiles[h]['complete'] for h in gaps),
                            shared_rd_relation_counts=dict(counts),
                            assessed_gap_resources=len(assessed),
                            unassessed_gap_resources=len(gaps-assessed),
                            assessed_gap_resources_without_shared_rd_relation=len(assessed-matched)),
                missing_digest_profiles=details,exact_rd_relations=rows)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('archive',type=Path);p.add_argument('output',type=Path);a=p.parse_args()
    indexes,groups,grades,source,_=load_indexes(a.archive)
    q=compare(indexes)
    assert len(groups)==1317 and len(indexes)==1313
    assert q['summary']['missing_digest_resources']==124
    q.update(schema='stoneage.pet.hf71-exact-rd-gap-census.r2',hf74_blob=source,
             source_receipt_blob='157cdf72e74ecb328a15e16771cb36e18735ca08',
             original_bytes_reacquired=False,original_renderer_verified=False,
             official_species_count=None,canonical_pet_merges=0)
    a.output.write_text(json.dumps(q,sort_keys=True,separators=(',',':'))+'\n',encoding='utf-8')
    print('RD_GAP_SUMMARY='+json.dumps(q['summary'],sort_keys=True),flush=True)
    for r in q['exact_rd_relations']:print('RD_RELATION='+json.dumps(r,sort_keys=True),flush=True)


if __name__=='__main__':main()
