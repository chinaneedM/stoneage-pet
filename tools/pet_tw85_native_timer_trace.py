"""Same-carrier timer caller and bounded post-call control-flow reconnaissance.

Direct call/xref candidates and reachable instruction facts only; no runtime
execution or assumption that timer returns control pet animation.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
from collections import deque, Counter
from tools.pet_tw85_native_motion_recon import source_files, sha, UNPACKED, inspect

ROOT = Path(__file__).resolve().parents[1]
REPLAY = ROOT / 'evidence/asset-comparison/tw85-native-motion-artifact-replay-r1.json'
DIGEST = '485274e5e96aa01334a733d342c410d408c3beef81a7a1dc48564e6d3ccdfabd'

def load_replay():
    raw = REPLAY.read_bytes()
    if sha(raw) != DIGEST:
        raise ValueError('replay byte mismatch')
    return json.loads(raw)

def direct_calls(body, rva, target):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    md.skipdata = True
    return [i.address for i in md.disasm(body,rva) if i.id and i.mnemonic=='call'
            and i.operands and i.operands[0].type==X86_OP_IMM and i.operands[0].imm==target]

def trace_after(body, section_rva, start, span=256):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_GRP_JUMP, CS_GRP_RET, CS_GRP_CALL
    from capstone.x86_const import X86_OP_IMM, X86_OP_MEM
    md=Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail=True
    end=min(section_rva+len(body), start+span)
    todo=deque([start]); seen={}; edges=[]; exits=[]; facts=[]
    while todo:
        at=todo.popleft()
        if at in seen:
            continue
        if not start <= at < end:
            exits.append({'rva':at,'reason':'OUTSIDE_FORWARD_WINDOW'}); continue
        ins=next(md.disasm(body[at-section_rva:at-section_rva+15],at,count=1),None)
        if ins is None or at+ins.size>end:
            exits.append({'rva':at,'reason':'UNDECODED_OR_WINDOW_END'}); continue
        seen[at]=ins.mnemonic
        nxt=at+ins.size
        # EAX access is a register-access fact, not proven timer-return lineage.
        read,write=ins.regs_access()
        names=lambda ids: sorted({ins.reg_name(x) for x in ids})
        rr,ww=names(read),names(write)
        mem=[{'base':ins.reg_name(o.mem.base),'index':ins.reg_name(o.mem.index),'disp':o.mem.disp,'size':o.size}
             for o in ins.operands if o.type==X86_OP_MEM and (o.mem.base or o.mem.index)]
        if 'eax' in rr or 'eax' in ww or mem:
            facts.append({'rva':at,'operation':ins.mnemonic,'reads_eax':'eax' in rr,'writes_eax':'eax' in ww,'relative_memory_operands':mem})
        if ins.group(CS_GRP_RET):
            exits.append({'rva':at,'reason':'RETURN'}); continue
        if ins.group(CS_GRP_CALL):
            exits.append({'rva':at,'reason':'CALL_BOUNDARY'}); continue
        if ins.mnemonic in ('int3','ud2','hlt','int'):
            exits.append({'rva':at,'reason':'TERMINAL'}); continue
        targets=[]
        if ins.group(CS_GRP_JUMP):
            if ins.operands and ins.operands[0].type==X86_OP_IMM:
                targets.append((ins.operands[0].imm,'DIRECT_BRANCH'))
            else:
                exits.append({'rva':at,'reason':'INDIRECT_BRANCH'})
            if ins.mnemonic!='jmp':
                targets.append((nxt,'FALLTHROUGH'))
        else:
            targets.append((nxt,'FALLTHROUGH'))
        for dest,kind in targets:
            edges.append({'from':at,'to':dest,'kind':kind}); todo.append(dest)
    return {'start_rva':start,'window_end_rva':end,'decoded_count':len(seen),
            'instruction_counts':dict(Counter(seen.values())),'facts':facts,'edges':edges,
            'exits':exits,'timer_return_data_flow_verified':False}

def run(raw, replay):
    import pefile
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    if sha(raw)!=UNPACKED:
        raise ValueError('source unpacked mismatch')
    old=inspect(raw)
    if old['import_indirect_sites']!=replay['import_sites']:
        raise ValueError('original candidate site mismatch')
    pe=pefile.PE(data=raw)
    sections=[(s.VirtualAddress,s.get_data()) for s in pe.sections if s.Characteristics&0x20000000]
    md=Cs(CS_ARCH_X86, CS_MODE_32)
    rows=[]
    for site in replay['import_sites']:
        rva=site['rva']
        candidates=[rva] if site['kind']=='call' else sorted({x for va,body in sections for x in direct_calls(body,va,rva)})
        for caller in candidates:
            va,body=next((v,b) for v,b in sections if v<=caller<v+len(b))
            ins=next(md.disasm(body[caller-va:caller-va+15],caller,count=1),None)
            if ins is None or ins.mnemonic!='call':
                raise ValueError('expected call instruction')
            rows.append({'import_site':site,'call_candidate_rva':caller,'via_direct_thunk':site['kind']=='jmp',
                         'post_call':trace_after(body,va,caller+ins.size)})
    return {'source_unpacked_sha256':sha(raw),'replay_sha256':DIGEST,'timer_sites':len(replay['import_sites']),
            'call_candidate_count':len(rows),'traces':rows,'sentinel_behavior_verified':False,
            'timer_units_verified':False,'sound_word_semantics_verified':False,
            'original_executable_executed':False,'new_pixels_recovered':0}

def main():
    p=argparse.ArgumentParser()
    p.add_argument('source_root',type=Path);p.add_argument('output',type=Path)
    a=p.parse_args()
    replay=load_replay()
    files=source_files(a.source_root)
    plain=a.output.parent/'tw85-timer-static-temp.exe'
    if plain.exists():
        raise ValueError('temporary file exists')
    try:
        subprocess.run(['upx','-d','-q','-o',str(plain),str(files['sa.exe'])],check=True,timeout=120)
        result=run(plain.read_bytes(),replay)
        a.output.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n',encoding='utf-8')
        print('TIMER_TRACE_SUMMARY='+json.dumps({'timer_sites':result['timer_sites'],
              'call_candidate_count':result['call_candidate_count'],
              'traces':[{'caller':t['call_candidate_rva'],'import':t['import_site']['import'],
                         'decoded':t['post_call']['decoded_count'],'exits':t['post_call']['exits']} for t in result['traces']]},sort_keys=True))
        print('DERIVED_SHA256='+sha(a.output.read_bytes()))
    finally:
        plain.unlink(missing_ok=True)

if __name__=='__main__':
    main()
