"""Bounded reverse predecessor analysis at two verified same-carrier timer callers.

Linear executable-section decode supplies candidate instruction boundaries,
not a verified function CFG. Stop at unknown predecessors, other calls,
partial/full ESI writes, or the 512-byte backward boundary. Do not infer
sprite-field semantics from register use or publish original program bytes.
"""
import argparse
from collections import defaultdict, deque
import json
from pathlib import Path
import subprocess
from tools.pet_tw85_native_motion_recon import source_files, sha, UNPACKED
from tools.pet_tw85_native_compare_trace import HITS, inspect_hit

ROOT=Path(__file__).resolve().parents[1]
RECEIPT=ROOT/'evidence/asset-comparison/tw85-native-compare-trace-acceptance-r1.json'
SPAN=512

def predecessor_candidates(body,section_rva,caller,span=SPAN):
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_JUMP,CS_GRP_RET,CS_GRP_CALL
    from capstone.x86_const import X86_OP_REG,X86_OP_IMM,X86_OP_MEM
    md=Cs(CS_ARCH_X86,CS_MODE_32)
    md.detail=True
    md.skipdata=True
    low=max(section_rva,caller-span)
    # Decode from the same section start used for the original call xrefs.
    instructions={}
    for i in md.disasm(body,section_rva):
        if i.address>caller:
            break
        if i.id and i.address>=low:
            instructions[i.address]=i
    if caller not in instructions or instructions[caller].mnemonic!='call':
        raise ValueError('caller is not aligned in section sweep')
    pred=defaultdict(set)
    for at,i in instructions.items():
        if at==caller: continue
        if i.group(CS_GRP_RET) or i.mnemonic in ('int3','int','ud2','hlt','iret','iretd'):
            continue
        dest=[]
        if i.group(CS_GRP_JUMP):
            if i.operands and i.operands[0].type==X86_OP_IMM:
                dest.append(i.operands[0].imm)
            if i.mnemonic!='jmp': dest.append(at+i.size)
        else:
            dest.append(at+i.size)
        for d in dest:
            if d in instructions: pred[d].add(at)
    todo=deque(sorted(pred[caller]));seen=set();stops=[]
    if not todo: stops.append({'rva':caller,'reason':'NO_LOCAL_PREDECESSOR'})
    while todo:
        at=todo.popleft()
        if at in seen:continue
        seen.add(at)
        i=instructions[at]
        read,write=i.regs_access()
        writes=sorted({i.reg_name(x) for x in write})
        hit=set(writes)&{'esi','si'}
        if hit:
            operands=[]
            for o in i.operands:
                if o.type==X86_OP_REG: operands.append({'reg':i.reg_name(o.reg),'size':o.size})
                elif o.type==X86_OP_IMM: operands.append({'imm':o.imm,'size':o.size})
                elif o.type==X86_OP_MEM: operands.append({'base':i.reg_name(o.mem.base),'index':i.reg_name(o.mem.index),'scale':o.mem.scale,'disp':o.mem.disp,'size':o.size})
            stops.append({'rva':at,'reason':'ESI_FAMILY_WRITE_CANDIDATE',
                          'operation':i.mnemonic,'writes':sorted(hit),'operands':operands})
            continue
        if i.group(CS_GRP_CALL):
            stops.append({'rva':at,'reason':'OTHER_CALL_BOUNDARY'})
            continue
        if not pred[at]:
            stops.append({'rva':at,'reason':'NO_LOCAL_PREDECESSOR'})
            continue
        todo.extend(sorted(pred[at]))
    return {'caller_rva':caller,'window_low':low,'visited_count':len(seen),
            'stops':sorted(stops,key=lambda x:(x['rva'],x['reason'])),
            'candidate_only':True,'register_lineage_proven':False,
            'unknown_external_incoming_edges_possible':True}

def run(raw,receipt):
    import pefile
    if sha(raw)!=UNPACKED or receipt['source_unpacked_sha256']!=UNPACKED:
        raise ValueError('source hash mismatch')
    if {(h['caller'],h['compare']['rva']) for h in receipt['logged_hits']}!=HITS:
        raise ValueError('prior logged hits drift')
    pe=pefile.PE(data=raw)
    sections=[(s.VirtualAddress,s.get_data()) for s in pe.sections if s.Characteristics&0x20000000]
    rows=[]
    for prior in receipt['logged_hits']:
        caller,target=prior['caller'],prior['compare']['rva']
        va,body=next((v,b) for v,b in sections if v<=caller<target<v+len(b))
        after=inspect_hit(body,va,caller,target)
        if after['compare_fact']!=prior['compare'] or after['reaching_write_candidates']!=prior['writes']:
            raise ValueError('prior observation mismatch')
        rows.append({'compare_rva':target,'predecessor':predecessor_candidates(body,va,caller)})
    return {'source_unpacked_sha256':sha(raw),'prior_report_sha256':receipt['derived_json_sha256'],
            'hits':rows,'original_executable_executed':False,'sentinel_behavior_verified':False,
            'timer_return_data_flow_verified':False,'timer_units_verified':False,
            'new_pixels_recovered':0}

def main():
    p=argparse.ArgumentParser()
    p.add_argument('source_root',type=Path);p.add_argument('output',type=Path)
    a=p.parse_args()
    q=json.loads(RECEIPT.read_text(encoding='utf-8'))
    files=source_files(a.source_root)
    plain=a.output.parent/'tw85-predecessor-static-temp.exe'
    if plain.exists(): raise ValueError('temporary path exists')
    try:
        subprocess.run(['upx','-d','-q','-o',str(plain),str(files['sa.exe'])],check=True,timeout=120)
        result=run(plain.read_bytes(),q)
        a.output.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n',encoding='utf-8')
        print('COMPARE_PREDECESSOR_SUMMARY='+json.dumps(result,sort_keys=True,separators=(',',':')))
        print('DERIVED_SHA256='+sha(a.output.read_bytes()))
    finally:
        plain.unlink(missing_ok=True)

if __name__=='__main__':
    main()
