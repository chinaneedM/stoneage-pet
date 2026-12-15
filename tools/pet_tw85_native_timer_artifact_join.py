"""Join exact original-byte timer trace artifact against prior compare candidate RVAs.

Only decoded control-flow intersection, not timer-return data lineage or
proof that a comparison is a pet sentinel. No original payload needed.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
from tools.pet_tw85_native_timer_trace import load_replay, DIGEST
from tools.pet_tw85_native_motion_recon import sha, UNPACKED

ROOT=Path(__file__).resolve().parents[1]
RECEIPT=ROOT/'evidence/asset-comparison/tw85-native-timer-trace-acceptance-r1.json'
TERMINAL={'RETURN','CALL_BOUNDARY','INDIRECT_BRANCH','TERMINAL'}

def require(ok, label):
    if not ok:
        raise ValueError(label)

def decoded_sites(post):
    # Edges are emitted from decoded instructions; certain exits also
    # identify decoded instructions. Out-of-window/undecoded exits do not.
    sites={e['from'] for e in post['edges']}
    sites.update(e['rva'] for e in post['exits'] if e['reason'] in TERMINAL)
    require(len(sites)==post['decoded_count'],'decoded site coverage')
    require(all(post['start_rva']<=a<post['window_end_rva'] for a in sites),'decoded range')
    return sites

def join(report, receipt, prior):
    require(report['source_unpacked_sha256']==UNPACKED==receipt['source_unpacked_sha256'],'source')
    require(report['replay_sha256']==DIGEST,'prior digest')
    require(report['timer_sites']==len(prior['import_sites']),'timer sites')
    for k in ('sentinel_behavior_verified','timer_units_verified','sound_word_semantics_verified','original_executable_executed'):
        require(report[k] is False,k)
    require(report['new_pixels_recovered']==0,'pixels')
    expected=receipt['timer_summary_from_log']
    traces=report['traces']
    require(len(traces)==report['call_candidate_count']==expected['call_candidate_count'],'trace count')
    require(len({t['call_candidate_rva'] for t in traces})==len(traces),'duplicate caller')
    actual={'timer_sites':report['timer_sites'],'call_candidate_count':len(traces),
            'traces':[{'caller':t['call_candidate_rva'],'import':t['import_site']['import'],
                       'decoded':t['post_call']['decoded_count'],'exits':t['post_call']['exits']} for t in traces]}
    require(actual==expected,'exact logged trace summary')
    cmp={x['rva']:x['operand_kind'] for x in prior['compare_sites']}
    all_decoded=set(); matched=set(); joins=[]; observations=Counter()
    for t in traces:
        require(t['import_site'] in prior['import_sites'],'unknown import anchor')
        post=t['post_call']
        require(post['timer_return_data_flow_verified'] is False,'unproven lineage')
        sites=decoded_sites(post)
        all_decoded.update(sites)
        facts={f['rva']:f for f in post['facts']}
        require(set(facts)<=sites,'fact outside trace')
        for a in sorted(sites & cmp.keys()):
            matched.add(a)
            fact=facts.get(a)
            if fact is not None:
                require(fact['operation']=='cmp','decode disagreement at comparison')
            observations[cmp[a]]+=1
            joins.append({'caller_rva':t['call_candidate_rva'],'import':t['import_site']['import'],
                          'compare_rva':a,'operand_kind':cmp[a],
                          'compare_operation_fact_present':fact is not None})
    return {'trace_count':len(traces),'distinct_decoded_sites':len(all_decoded),
            'comparison_candidates_total':len(cmp),'distinct_reached_compare_candidates':len(matched),
            'distinct_unreached_compare_candidates':len(cmp)-len(matched),
            'trace_compare_observations':len(joins),'observation_operand_counts':dict(observations),
            'joins':joins,'semantic_link_verified':False,'timer_return_data_flow_verified':False,
            'original_executable_executed':False}

def main():
    p=argparse.ArgumentParser()
    p.add_argument('artifact_member',type=Path);p.add_argument('output',type=Path)
    a=p.parse_args()
    receipt=json.loads(RECEIPT.read_text(encoding='utf-8'))
    raw=a.artifact_member.read_bytes()
    require(sha(raw)==receipt['derived_json_sha256'],'exact original member digest')
    result=join(json.loads(raw),receipt,load_replay())
    result['source_artifact_member_sha256']=sha(raw)
    a.output.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n',encoding='utf-8')
    print('TIMER_COMPARE_JOIN='+json.dumps(result,sort_keys=True,separators=(',',':')))
    print('DERIVED_SHA256='+sha(a.output.read_bytes()))

if __name__=='__main__':
    main()
