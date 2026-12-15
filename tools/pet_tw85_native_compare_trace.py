"""Resolve operands and bounded reaching writes at two exact TW85 compare hits.

Static path facts only. No original execution, no inferred sprite-field
identity or timer-return semantics. Reuse prior source-hash pins.
"""
import argparse
from collections import defaultdict, deque
import json
from pathlib import Path
import subprocess
from tools.pet_tw85_native_motion_recon import source_files, sha, UNPACKED
from tools.pet_tw85_native_timer_trace import trace_after

ROOT=Path(__file__).resolve().parents[1]
JOIN=ROOT/'evidence/asset-comparison/tw85-native-timer-compare-join-r1.json'
JOIN_SHA='f8f03fdef9cdf948380f8ff1c60312afb7e09a180a2c5e0b6c63a5cebe94f75d'
HITS={(390006,390016),(518009,518076)}
REG_FAMILY={'eax':{'eax','ax','al','ah'},'ebx':{'ebx','bx','bl','bh'},
            'ecx':{'ecx','cx','cl','ch'},'edx':{'edx','dx','dl','dh'},
            'esi':{'esi','si'},'edi':{'edi','di'},'ebp':{'ebp','bp'},'esp':{'esp','sp'}}

def load_join():
    raw=JOIN.read_bytes()
    if sha(raw)!=JOIN_SHA:
        raise ValueError('join replay byte mismatch')
    q=json.loads(raw)
    if {(x['caller_rva'],x['compare_rva']) for x in q['joins']}!=HITS:
        raise ValueError('join positions drift')
    if q['semantic_link_verified'] or q['original_executable_executed']:
        raise ValueError('unsupported promotion')
    return q

def reaching_writes(start,target,edges,facts,reg):
    pred=defaultdict(set)
    for e in edges:
        pred[e['to']].add(e['from'])
    family=REG_FAMILY.get(reg,{reg})
    todo=deque(pred[target]);seen=set();writes=[];boundary=False
    while todo:
        at=todo.popleft()
        if at in seen:
            continue
        seen.add(at)
        if at not in facts:
            boundary=True;continue
        f=facts[at]
        if family.intersection(f['writes']):
            writes.append({'rva':at,'operation':f['operation'],
                           'writes':sorted(family.intersection(f['writes'])),
                           'operands':f['operands']})
            continue
        if at==start or not pred[at]:
            boundary=True;continue
        todo.extend(pred[at])
    if target==start:
        boundary=True
    return {'compared_register':reg,'nearest_candidate_writes':sorted(writes,key=lambda x:x['rva']),
            'path_reaches_unresolved_start':boundary,'register_lineage_proven':False}

def inspect_hit(body,section_rva,caller,target):
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_REG,X86_OP_IMM,X86_OP_MEM
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    def decode(at):
        i=next(md.disasm(body[at-section_rva:at-section_rva+15],at,count=1),None)
        if i is None:
            raise ValueError('decode failure')
        return i
    c=decode(caller)
    if c.mnemonic!='call':
        raise ValueError('caller changed')
    start=caller+c.size
    trace=trace_after(body,section_rva,start)
    sites={e['from'] for e in trace['edges']}
    sites.update(e['rva'] for e in trace['exits'] if e['reason'] in ('RETURN','CALL_BOUNDARY','INDIRECT_BRANCH','TERMINAL'))
    if target not in sites or len(sites)!=trace['decoded_count']:
        raise ValueError('target not reached')
    facts={}
    for at in sorted(sites):
        i=decode(at);reads,writes=i.regs_access()
        ops=[]
        for o in i.operands:
            if o.type==X86_OP_REG:
                ops.append({'reg':i.reg_name(o.reg),'size':o.size})
            elif o.type==X86_OP_IMM:
                ops.append({'imm':o.imm,'size':o.size})
            elif o.type==X86_OP_MEM:
                ops.append({'base':i.reg_name(o.mem.base),'index':i.reg_name(o.mem.index),
                            'scale':o.mem.scale,'disp':o.mem.disp,'size':o.size})
        facts[at]={'rva':at,'operation':i.mnemonic,'operands':ops,
                   'reads':sorted({i.reg_name(x) for x in reads}),
                   'writes':sorted({i.reg_name(x) for x in writes})}
    ins=decode(target)
    if not(ins.mnemonic=='cmp' and len(ins.operands)==2 and
           ins.operands[0].type==X86_OP_REG and ins.operands[0].size==4 and
           ins.operands[1].type==X86_OP_IMM and ins.operands[1].imm & 0xffffffff==0xffffffff):
        raise ValueError('comparison changed')
    reg=ins.reg_name(ins.operands[0].reg)
    lineage=reaching_writes(start,target,trace['edges'],facts,reg)
    return {'caller_rva':caller,'compare_rva':target,'compare_fact':facts[target],
            'reaching_write_candidates':lineage,'decoded_count':len(sites),
            'post_call_facts':list(facts.values()),'edges':trace['edges'],'exits':trace['exits'],
            'pet_frame_field_verified':False,'timer_return_data_flow_verified':False}

def run(raw):
    import pefile
    if sha(raw)!=UNPACKED:
        raise ValueError('original unpacked hash mismatch')
    join=load_join()
    pe=pefile.PE(data=raw)
    sections=[(s.VirtualAddress,s.get_data()) for s in pe.sections if s.Characteristics&0x20000000]
    rows=[]
    for caller,target in sorted(HITS):
        va,body=next((v,b) for v,b in sections if v<=caller<target<v+len(b))
        rows.append(inspect_hit(body,va,caller,target))
    return {'source_unpacked_sha256':sha(raw),'join_sha256':JOIN_SHA,
            'hits':rows,'original_executable_executed':False,
            'sentinel_behavior_verified':False,'timer_units_verified':False,
            'sound_word_semantics_verified':False,'new_pixels_recovered':0}

def main():
    p=argparse.ArgumentParser()
    p.add_argument('source_root',type=Path);p.add_argument('output',type=Path)
    a=p.parse_args()
    files=source_files(a.source_root)
    plain=a.output.parent/'tw85-compare-static-temp.exe'
    if plain.exists(): raise ValueError('temporary path exists')
    try:
        subprocess.run(['upx','-d','-q','-o',str(plain),str(files['sa.exe'])],check=True,timeout=120)
        result=run(plain.read_bytes())
        a.output.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n',encoding='utf-8')
        print('COMPARE_TRACE_SUMMARY='+json.dumps([{'caller':x['caller_rva'],'compare':x['compare_fact'],
            'writes':x['reaching_write_candidates'],'decoded':x['decoded_count']} for x in result['hits']],sort_keys=True))
        print('DERIVED_SHA256='+sha(a.output.read_bytes()))
    finally:
        plain.unlink(missing_ok=True)

if __name__=='__main__':
    main()
