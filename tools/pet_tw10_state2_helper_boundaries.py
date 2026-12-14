"""Inspect the three unresolved TW10 state-2 direct callees.

The source image and all three call sites are authenticated. Traverse direct
branches within executable PE sections, not arbitrary linear bytes. Nested
calls, indirect jumps, and exits are explicit boundaries. An apparent
register save/restore is evidence, not an ABI preservation proof.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct

from capstone import CS_GRP_RET
from pet_tw10_battle_object_trace import BASE,walk,describe,require,sha,MEMBERS
from pet_tw10_state2_action_source import effects,replay as state2

CALLS={0x43737e:0x43fe10,0x4373bb:0x433590,0x4373d4:0x43b700}
REGS=("ebp","esi","edi","ebx","eax")


def executable_sections(exe):
    require(exe[:2]==b"MZ","DOS header")
    pe=struct.unpack_from("<I",exe,0x3c)[0]
    require(exe[pe:pe+4]==b"PE\0\0","PE signature")
    machine,count,_,_,_,size,_=struct.unpack_from("<HHIIIHH",exe,pe+4)
    opt=pe+24
    require(machine==0x14c and 0<count<=32 and size>=96
            and struct.unpack_from("<H",exe,opt)[0]==0x10b
            and struct.unpack_from("<I",exe,opt+28)[0]==BASE,"PE32 image identity")
    result=[]
    for i in range(count):
        name,virtual,rva,rawsize,raw,_,_,_,_,flags=struct.unpack_from(
            "<8sIIIIIIHHI",exe,opt+size+40*i)
        if flags&0x20000000 and rawsize:
            # Existing native replay uses an authenticated image in which
            # text RVA equals raw offset. Refuse alternate geometry.
            require(raw==rva and raw+rawsize<=len(exe),"executable section geometry")
            extent=min(virtual or rawsize,rawsize)
            result.append(dict(name=name.rstrip(b"\0").decode("ascii"),
                low=BASE+rva,high=BASE+rva+extent,raw_bytes=rawsize))
    require(bool(result),"no executable section")
    return result


def summarize_helper(nodes,entry,low,high):
    writes={reg:[] for reg in REGS}
    stack_ops=[];calls=[];returns=[];frontiers=[];branches=[]
    for addr,(ins,succ,frontier,callee) in sorted(nodes.items()):
        row=describe(ins)
        for reg in REGS:
            read,write=effects(ins,reg)
            if write:
                writes[reg].append(dict(reads_previous=read,**row))
        if ins.mnemonic in ("push","pop","pusha","popa","pushad","popad","enter","leave") or effects(ins,"esp")[1]:
            stack_ops.append(row)
        if frontier in ("direct_call_not_followed","indirect_call"):
            calls.append(dict(callee=callee,kind=frontier,**row))
        if ins.group(CS_GRP_RET):
            returns.append(row)
        if frontier=="indirect_branch" or any(not low<=s<high for s in succ):
            frontiers.append(dict(kind=frontier or "out_of_section",
                outside=[s for s in succ if not low<=s<high],**row))
        if len(succ)>1:
            branches.append(dict(successors=list(succ),**row))
    return dict(entry=entry,reachable_instructions=len(nodes),
        register_writes=writes,stack_ops=stack_ops,nested_calls=calls,
        returns=returns,branch_conditions=branches,unresolved_frontiers=frontiers,
        direct_graph=[dict(**describe(ins),successors=list(succ),
            frontier=frontier,callee=callee) for _,(ins,succ,frontier,callee) in sorted(nodes.items())],
        register_preservation_proven=False)


def replay(exe):
    n,digest=MEMBERS["source/sa_3.exe"]
    require((len(exe),sha(exe))==(n,digest),"original executable fingerprint")
    prior=state2(exe)
    calls={row["va"]:row["callee"] for row in prior["target_reachable_instruction_graph"]
        if row["frontier"]=="direct_call_not_followed" and row["va"]!=prior["selector_call"]}
    require(calls==CALLS,"three upstream call sites changed")
    sections=executable_sections(exe)
    helpers=[]
    for call,entry in sorted(calls.items()):
        match=[s for s in sections if s["low"]<=entry<s["high"]]
        require(len(match)==1,"callee not uniquely in executable section")
        bounds=match[0]
        nodes=walk(exe,BASE,[entry],low=bounds["low"],high=bounds["high"],budget=12000)
        report=summarize_helper(nodes,entry,bounds["low"],bounds["high"])
        report.update(callsite=call,section=bounds["name"])
        helpers.append(report)
    return dict(schema="stoneage.pet.tw10.state2-helper-boundaries.r1",
        exe_sha256=digest,sections=sections,helpers=helpers,
        nested_call_effects_resolved=False,register_preservation_proven=False,
        original_instruction_execution=False,packet_to_action_mapping_verified=False,
        npc_locked=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--exe",required=True,type=Path)
    p.add_argument("--write",required=True,type=Path)
    a=p.parse_args()
    r=replay(a.exe.read_bytes())
    a.write.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    for helper in r["helpers"]:
        summary={k:helper[k] for k in ("entry","callsite","reachable_instructions","returns","nested_calls","unresolved_frontiers")}
        summary["register_write_counts"]={k:len(v) for k,v in helper["register_writes"].items()}
        print("TW10_STATE2_HELPER",json.dumps(summary,sort_keys=True,separators=(",",":")))
        for reg in ("ebp","esi","edi"):
            for row in helper["register_writes"][reg][:60]:
                print("TW10_HELPER_REGISTER",hex(helper["entry"]),reg,json.dumps(row,sort_keys=True,separators=(",",":")))
        for row in helper["direct_graph"][:100]:
            print("TW10_HELPER_NODE",hex(helper["entry"]),json.dumps(row,sort_keys=True,separators=(",",":")))
