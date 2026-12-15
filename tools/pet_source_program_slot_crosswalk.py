"""Rebuild static source-program slot differences, never infer runtime selection."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha1
import json
from pathlib import Path

HF74_BLOB='8c69875806d9dff353c60bc3834ec98197d1059d'


def build(hf):
    by_slot=defaultdict(list);by_name=defaultdict(list);all_rows=[]
    for key,p in sorted(hf['positions'].items()):
        groups=[]
        for gid in p['group_ids']:
            g=hf['groups'][gid]
            if g['scope']!='PET71_NAMED_FULL_MOTION':
                raise ValueError('unexpected source scope')
            groups.append(dict(group_id=gid,graphic=g['graphic'],sha256=g['spr_sha256']))
        if sorted({g['graphic'] for g in groups})!=sorted(p['graphics']):
            raise ValueError('source graphic binding')
        row=dict(position=key,program=p['program'],slot=p['slot'],name=p['name'],
                 portrait_alias=p['portrait_alias'],row_sha256=p['row_sha256'],groups=groups)
        all_rows.append(row);by_slot[p['slot']].append(row);by_name[p['name']].append(row)
    def hashes(row):return frozenset(g['sha256'] for g in row['groups'])
    def sets(rows):return {hashes(r) for r in rows}
    def common(rows):return sorted(set.intersection(*(set(hashes(r)) for r in rows)))
    def union(rows):return sorted(set.union(*(set(hashes(r)) for r in rows)))
    counts=Counter();changes=[]
    for slot,rows in sorted(by_slot.items()):
        names={r['name'] for r in rows};variants=sets(rows);shared=common(rows)
        if len(names)>1:
            kind='name_only' if len(variants)==1 else 'name_and_set_change'
        elif len(variants)==1:kind='same_name_same_set'
        else:kind='same_name_shared_core' if shared else 'same_name_no_shared_core'
        counts[kind]+=1
        if kind!='same_name_same_set':
            changes.append(dict(slot=slot,kind=kind,portrait_aliases=sorted({r['portrait_alias'] for r in rows}),
                row_sha256s=sorted({r['row_sha256'] for r in rows}),common_fingerprints=shared,
                union_fingerprints=union(rows),positions=rows))
    name_counts=Counter();name_changes=[]
    for name,rows in sorted(by_name.items()):
        variants=sets(rows);shared=common(rows)
        kind='identical_sets' if len(variants)==1 else 'different_sets_common' if shared else 'different_sets_no_common'
        name_counts[kind]+=1
        if len(variants)>1:
            within=[p for p in sorted({r['program'] for r in rows})
                    if len(sets([r for r in rows if r['program']==p]))>1]
            name_changes.append(dict(name=name,kind=kind,within_program_different_sets=within,
                common_fingerprints=shared,union_fingerprints=union(rows),positions=[r['position'] for r in rows]))
    cross=[]
    for graphic in range(101961,101990):
        cross.append(dict(graphic=graphic,positions=[
            dict(position=r['position'],name=r['name'],group_ids=[g['group_id'] for g in r['groups'] if g['graphic']==graphic])
            for r in all_rows if any(g['graphic']==graphic for g in r['groups'])]))
    return dict(schema='stoneage.pet.program-slot-crosswalk.r1',hf74_blob=HF74_BLOB,
        summary=dict(source_positions=len(all_rows),distinct_slots=len(by_slot),distinct_names=len(by_name),
            slot_classes=dict(counts),name_classes=dict(name_counts),
            changed_names_within_program=sum(bool(r['within_program_different_sets']) for r in name_changes),
            changed_names_across_program_only=sum(not r['within_program_different_sets'] for r in name_changes),
            changed_slots_alias_difference=sum(len(r['portrait_aliases'])>1 for r in changes),
            changed_slots_row_digest_difference=sum(len(r['row_sha256s'])>1 for r in changes)),
        slot_changes=changes,name_changes=name_changes,graphic_range_101961_101989=cross,
        original_runtime_mapping_verified=False,canonical_pet_merges=0,official_species_count=None,
        unified_game_fields=None,private_pixels_published=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('hf74',type=Path);p.add_argument('--verify',type=Path)
    a=p.parse_args();raw=a.hf74.read_bytes()
    if sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()!=HF74_BLOB:
        raise ValueError('HF74 identity')
    out=build(json.loads(raw))
    if a.verify and json.loads(a.verify.read_bytes())!=out:
        raise ValueError('derived receipt differs')
    print(json.dumps(out,ensure_ascii=True,sort_keys=True))


if __name__=='__main__':main()
