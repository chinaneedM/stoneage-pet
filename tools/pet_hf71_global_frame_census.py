"""Whole HF74 named-scope strict indexed-frame census using archived source receipts.

No original assets reacquired. Exact frame-set relations are not species identity,
native palette, complete motion equivalence or an instruction to merge.
"""
import argparse
from collections import Counter, defaultdict
from itertools import combinations
import json
from pathlib import Path
from pet_hf71_asymmetric_replay import load_indexes, frame_set


def census(indexes):
    profiles={};eligible={};observed={}
    for h,rows in sorted(indexes.items()):
        sig,missing,n=frame_set(rows.values())
        nonstrict=sum(not r['strict'] for r in rows.values())
        grade=('empty_strict_frames' if not n else 'missing_pixel_digest' if missing else
               'partial_strict_scope' if nonstrict else 'full_strict_scope')
        profiles[h]=dict(strict_sequences=len(rows)-nonstrict,non_strict_sequences=nonstrict,
                         strict_frame_occurrences=n,missing_digest_occurrences=missing,
                         distinct_signatures=len(sig),grade=grade)
        if sig and not missing:
            observed[h]=frozenset(sig)
            if not nonstrict:eligible[h]=frozenset(sig)
    # Exact signatures: grouping by full immutable sets, not lossy similarity scores.
    classes=defaultdict(list)
    for h,sig in observed.items():classes[sig].append(h)
    equal=[]
    for sig,hs in classes.items():
        if len(hs)>1:
            equal.append(dict(members=hs,distinct_signatures=len(sig),
                              full_strict_members=[h for h in hs if h in eligible]))
    # Complete strictly qualified proper subset candidates. Inverted lookup at
    # the rarest frame limits the search; every hit still checked by set inclusion.
    inverted=defaultdict(set)
    for h,sig in eligible.items():
        for f in sig:inverted[f].add(h)
    subset=[]
    for h,sig in eligible.items():
        rare=min(sig,key=lambda f:(len(inverted[f]),f))
        for other in sorted(inverted[rare]):
            s=eligible[other]
            if len(sig)<len(s) and sig<s:
                subset.append(dict(subset=h,superset=other,shared=len(sig),extra=len(s)-len(sig)))
    equal.sort(key=lambda r:r['members'])
    subset.sort(key=lambda r:(r['subset'],r['superset']))
    return profiles,observed,eligible,equal,subset


def audit(archive,prior,controls):
    indexes,groups,grade_counts,source_blob,_=load_indexes(archive)
    assert len(groups)==1317 and len(indexes)==1313
    profiles,observed,eligible,equal,subset=census(indexes)
    direct={}
    for r in json.loads(prior.read_bytes())['relations']:
        for a,b in combinations(r['members'],2):
            k=tuple(sorted((a[2],b[2])))
            assert k not in direct
            direct[k]=r['kind']
    assert len(direct)==100
    def relation(a,b):
        if a not in observed or b not in observed:return 'not_digest_complete'
        x,y=observed[a],observed[b]
        if x==y:return 'equal'
        if not x&y:return 'disjoint'
        if x<y or y<x:return 'proper_subset'
        return 'partial_overlap'
    checks=Counter()
    direct_rows=[]
    for (a,b),kind in sorted(direct.items()):
        r=relation(a,b);checks[kind+'|'+r]+=1
        direct_rows.append(dict(hashes=[a,b],prior_kind=kind,frame_set_relation=r,
                                full_strict_both=a in eligible and b in eligible))
    ctrl=json.loads(controls.read_bytes())
    assert len(ctrl['pairs'])==49 and all(p['frame_set_class']=='no_shared_indexed_frame_signature' for p in ctrl['pairs'])
    assert all(relation(*p['hashes'])=='disjoint' for p in ctrl['pairs'])
    exact_full=sum(len(r['full_strict_members'])*(len(r['full_strict_members'])-1)//2 for r in equal)
    exact_all=sum(len(r['members'])*(len(r['members'])-1)//2 for r in equal)
    full_pairs={tuple(sorted((a,b))) for r in equal for a,b in combinations(r['full_strict_members'],2)}
    out=dict(schema='stoneage.pet.hf71-global-strict-frame-census.r1',source_blob=source_blob,
             source_receipt_blob='157cdf72e74ecb328a15e16771cb36e18735ca08',
             summary=dict(groups=len(groups),resources=len(indexes),profiles=dict(Counter(p['grade'] for p in profiles.values())),
                          source_frame_evidence=dict(grade_counts),equal_observed_classes=len(equal),
                          equal_observed_pairs=exact_all,equal_full_strict_pairs=exact_full,
                          equal_full_strict_pairs_outside_prior=sum(p not in direct for p in full_pairs),
                          full_strict_proper_subset_pairs=len(subset),prior_direct_relation_checks=dict(checks),
                          prior_disjoint_controls_passed=49),
             resource_profiles=profiles,equal_frame_set_classes=equal,full_strict_proper_subset_pairs=subset,
             prior_direct_relations=direct_rows,private_pixels_published=False,original_bytes_reacquired=False,
             original_renderer_verified=False,official_species_count=None,canonical_pet_merges=0)
    return out


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('archive','prior','controls','output'):p.add_argument(n,type=Path)
    a=p.parse_args();q=audit(a.archive,a.prior,a.controls)
    a.output.write_text(json.dumps(q,sort_keys=True,separators=(',',':'))+'\n',encoding='utf-8')
    print('HF71_GLOBAL_SUMMARY='+json.dumps(q['summary'],sort_keys=True),flush=True)
    for r in q['equal_frame_set_classes']:
        print('EQUAL_CLASS='+json.dumps(r,sort_keys=True),flush=True)
    for r in q['full_strict_proper_subset_pairs']:
        print('SUBSET='+json.dumps(r,sort_keys=True),flush=True)


if __name__=='__main__':main()
