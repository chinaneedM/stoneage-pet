"""Recompute bounded R124 graphic ambiguity audit from a private overlay; no writes."""
import collections, hashlib, json, sys, zipfile

EXPECTED = '2ca47f8715e13da2edc2b88223e490ae0d2d8fc80a0f978d4efce3dfd9b6bcfe'

def audit(path):
    with open(path, 'rb') as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    if digest != EXPECTED:
        raise ValueError('unexpected overlay fingerprint')
    with zipfile.ZipFile(path) as z:
        if z.testzip() is not None:
            raise ValueError('CRC failure')
        raw = z.read('R124-residual-evidence.json')
    data = json.loads(raw)
    cn_reverse, tw_reverse = collections.defaultdict(list), collections.defaultdict(list)
    counts = collections.Counter()
    missing, keys = [], set()
    supported = total = 0
    for gid, group in data['groups'].items():
        carriers = group['carriers']
        cn = [x for x in carriers if x['lane'] == 'CN85']
        tw = [x for x in carriers if x['lane'] == 'TW85']
        assert len(cn) == 1 and len(cn[0]['graphics']) == 1 and len(cn)+len(tw)==len(carriers)
        anchor = cn[0]['graphics'][0]
        cn_reverse[anchor].append(gid)
        candidates = {g for x in tw for g in x['graphics']}
        for g in sorted(candidates):
            tw_reverse[g].append(gid)
        label = ('CN_ONLY' if not tw else 'BOTH_EQUAL' if candidates == {anchor} else 'BOTH_INTERSECT' if anchor in candidates else 'BOTH_DISJOINT')
        counts[label] += 1
        for x in tw:
            total += 1
            supported += anchor in x['graphics']
            if anchor not in x['graphics']:
                missing.append({'group':gid,'key':x['key'],'cn_graphic':anchor,'tw_graphics':x['graphics']})
        for x in carriers:
            assert x['key'] not in keys
            keys.add(x['key'])
    assert len(keys) == 215 and len(data['groups']) == 60 and total == 155
    return {'overlay_sha256':digest,'json_sha256':hashlib.sha256(raw).hexdigest(),'positions':len(keys),'groups':len(data['groups']),'classification':dict(sorted(counts.items())),'cn_unique_graphics':len(cn_reverse),'tw_candidate_graphics':len(tw_reverse),'tw_carriers':total,'tw_carriers_containing_cn_anchor':supported,'cn_cross_group_collisions':{str(k):v for k,v in sorted(cn_reverse.items()) if len(v)>1},'tw_cross_group_collisions':{str(k):v for k,v in sorted(tw_reverse.items()) if len(v)>1},'tw_missing_cn_anchor':missing,'official_identity_closures':0}

if __name__ == '__main__':
    print(json.dumps(audit(sys.argv[1]),ensure_ascii=False,sort_keys=True,indent=2))
