"""Verify original derived artifact; classify candidates without inferring semantics."""
from pathlib import Path
import argparse
import hashlib
import json
from collections import Counter
from tools.pet_tw85_native_motion_recon import SOURCE, PACKED, UNPACKED

ROOT = Path(__file__).resolve().parents[1]
RECEIPT = ROOT / 'evidence/asset-comparison/tw85-native-motion-recon-acceptance-r1.json'

def require(ok, label):
    if not ok:
        raise ValueError(label)

def summarize(report, receipt):
    require(report['source_unpacked_sha256'] == UNPACKED == receipt['source_unpacked_sha256'], 'source unpacked hash')
    require(report['source_packed_sha256'] == PACKED, 'source packed hash')
    require(report['same_carrier_sprite_pair'] == {k:v for k,v in SOURCE.items() if k != 'sa.exe'}, 'source pair')
    require(report['candidate_counts'] == receipt['candidate_counts'], 'log candidate counts')
    for key in ('timer_audio_import_names', 'sprite_filename_candidates'):
        require(report[key] == receipt[key], key)
    for key in ('sentinel_behavior_verified', 'timer_units_verified', 'sound_word_semantics_verified', 'original_executable_executed'):
        require(report[key] is False, key)
    require(report['new_pixels_recovered'] == 0 and report['official_species_count'] is None, 'unsupported promotion')
    sections = report['executable_sections']
    def valid(rva):
        return type(rva) is int and any(s['rva'] <= rva < s['rva']+s['bytes'] for s in sections)
    for key, count in receipt['candidate_counts'].items():
        rows = report[key]
        require(len(rows) == count and all(valid(x['rva']) for x in rows), key)
        require(len({json.dumps(x,sort_keys=True) for x in rows}) == count, 'duplicate '+key)
    sites = report['import_indirect_sites']
    require(all(x['import'] in report['timer_audio_import_names'] and x['kind'] in ('call','jmp') for x in sites), 'import site')
    cmp = report['uint32_max_compare_candidates']
    require(all(x['operand_kind'] in ('memory','register') for x in cmp), 'compare operand')
    # Distance is a work-order heuristic only; section proximity is not data flow.
    shortlist = []
    for site in sorted(sites,key=lambda x:x['rva']):
        near = sorted((c for c in cmp if abs(c['rva']-site['rva']) <= 256),
                      key=lambda c:(abs(c['rva']-site['rva']),c['rva']))
        shortlist.append({'import_site':site, 'within_256_bytes':near})
    return {'compare_operand_counts':dict(Counter(x['operand_kind'] for x in cmp)),
            'import_site_counts':dict(Counter(x['import'] for x in sites)),
            'import_sites':sites, 'compare_sites':cmp,
            'distance_only_triage':shortlist, 'semantic_link_verified':False,
            'original_executable_executed':False}

def main():
    p=argparse.ArgumentParser()
    p.add_argument('artifact_member',type=Path)
    p.add_argument('output',type=Path)
    a=p.parse_args()
    receipt=json.loads(RECEIPT.read_text(encoding='utf-8'))
    raw=a.artifact_member.read_bytes()
    require(hashlib.sha256(raw).hexdigest()==receipt['derived_json_sha256'], 'exact artifact member digest')
    result=summarize(json.loads(raw),receipt)
    result['source_artifact_member_sha256']=receipt['derived_json_sha256']
    a.output.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n',encoding='utf-8')
    print('MOTION_ARTIFACT_REPLAY='+json.dumps(result,sort_keys=True,separators=(',',':')))
    print('MOTION_ARTIFACT_REPLAY_SHA256='+hashlib.sha256(a.output.read_bytes()).hexdigest())

if __name__=='__main__':
    main()
