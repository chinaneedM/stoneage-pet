"""Authenticated TW10 battle state -> candidate animation-object writes.

Walk only statically reachable direct control flow from the original command
and state dispatch entries. Never decode jump-table data as a linear sweep.
Call targets and indirect branches are frontiers, not executed transitions.
Matching a displacement is not proof of object identity or semantic action.
"""
import argparse
from collections import deque
import hashlib
import json
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_GRP_JUMP, CS_GRP_RET, CS_GRP_CALL, CS_AC_WRITE
from capstone.x86_const import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
from pet_tw10_battle_selector_source import MEMBERS, native_tables, require, sha

BASE=0x400000
LOW=0x4362f0
HIGH=0x43b4c0
SELECTOR=0x43c380
FIELDS={0x124:"graphic_candidate",0x12c:"action_candidate",0x134:"direction_candidate"}
KNOWN_CALLS=(0x437469,0x437c02,0x43abfa,0x43b48d)


def walk(code,base,entries,*,low,high,budget=18000):
    require(base<=low<high<=base+len(code),"invalid code bounds")
    md=Cs(CS_ARCH_X86,CS_MODE_32)
    md.detail=True
    nodes={}
    owner={}
    pending=deque(entries)
    while pending:
        addr=pending.popleft()
        if not low<=addr<high or addr in nodes:
            continue
        require(len(nodes)<budget,"instruction budget exceeded")
        ins=next(md.disasm(code[addr-base:min(addr-base+15,high-base)],addr,count=1),None)
        require(ins is not None,"undecodable reachable instruction "+hex(addr))
        require(not any(b in owner and owner[b]!=addr for b in range(addr,addr+ins.size)),
                "overlapping decoded instructions "+hex(addr))
        for b in range(addr,addr+ins.size):
            owner[b]=addr
        end=addr+ins.size
        target=(ins.operands[0].imm if len(ins.operands)==1
                and ins.operands[0].type==X86_OP_IMM else None)
        call=ins.group(CS_GRP_CALL)
        jump=ins.group(CS_GRP_JUMP)
        if ins.group(CS_GRP_RET) or ins.mnemonic in ("int3","ud2","hlt","iret","iretd"):
            successors=()
            frontier="return_or_stop"
        elif jump:
            successors=(() if target is None else (target,)) + (() if ins.mnemonic=="jmp" else (end,))
            frontier="indirect_branch" if target is None else None
        elif call:
            successors=(end,)
            frontier="indirect_call" if target is None else "direct_call_not_followed"
        else:
            successors=(end,)
            frontier=None
        nodes[addr]=(ins,successors,frontier,target if call else None)
        pending.extend(x for x in successors if low<=x<high)
    return nodes


def roots_reaching(nodes,entries):
    result={addr:[] for addr in nodes}
    for name,start in sorted(entries.items()):
        seen=set()
        pending=[start]
        while pending:
            addr=pending.pop()
            if addr in seen or addr not in nodes:
                continue
            seen.add(addr)
            result[addr].append(name)
            pending.extend(nodes[addr][1])
    return result


def operand(ins,op):
    if op.type==X86_OP_IMM:
        return {"kind":"immediate","value":op.imm}
    if op.type==X86_OP_REG:
        return {"kind":"register","name":ins.reg_name(op.reg)}
    if op.type==X86_OP_MEM:
        return {"kind":"memory","base":ins.reg_name(op.mem.base) or None,
                "index":ins.reg_name(op.mem.index) or None,"scale":op.mem.scale,
                "displacement":op.mem.disp}
    return {"kind":"other"}


def candidate_writes(ins):
    rows=[]
    for i,op in enumerate(ins.operands):
        if (op.type==X86_OP_MEM and op.mem.base and op.mem.disp in FIELDS
                and op.access & CS_AC_WRITE):
            rows.append({"field":FIELDS[op.mem.disp],"offset":op.mem.disp,
                         "width":op.size,"base":ins.reg_name(op.mem.base),
                         "index":ins.reg_name(op.mem.index) or None,
                         "mnemonic":ins.mnemonic,
                         "other_operands":[operand(ins,p) for j,p in enumerate(ins.operands) if j!=i]})
    return rows


def describe(ins):
    return {"va":ins.address,"mnemonic":ins.mnemonic,
            "operands":[operand(ins,p) for p in ins.operands]}


def trace(exe):
    size,digest=MEMBERS["source/sa_3.exe"]
    require((len(exe),sha(exe))==(size,digest),"original executable fingerprint")
    native=native_tables(exe)
    entries={"command:"+k:v for k,v in native["command_dispatch_va"].items()}
    entries.update({"state:"+k:v for k,v in native["state_dispatch_va"].items()})
    nodes=walk(exe,BASE,entries.values(),low=LOW,high=HIGH)
    writes,calls,frontiers=summarize(nodes,entries,low=LOW,high=HIGH)
    # Independent exact source call pins, even when a bounded direct walk
    # cannot get through an intervening indirect branch. Never promote them
    # to a reached call just because the original call instruction exists.
    for addr in KNOWN_CALLS:
        require(native["direct_calls_va"][hex(addr)]==SELECTOR,"known selector call changed")
    return {"schema":"stoneage.pet.tw10.battle-object-write-trace.r1",
            "exe_sha256":digest,"bounds":[LOW,HIGH],"entry_roots":entries,
            "reachable_instructions":len(nodes),"candidate_field_writes":writes,
            "reached_selector_calls":calls,"known_selector_calls":list(KNOWN_CALLS),
            "unreached_known_calls":[a for a in KNOWN_CALLS if a not in {c["va"] for c in calls}],
            "unresolved_frontiers":frontiers,
            "field_offsets_from_native_selector":{"graphic":0x124,"action":0x12c,"direction":0x134},
            "candidate_displacements_only":True,"object_alias_proven":False,
            "packet_to_action_mapping_verified":False,"original_instruction_execution":False,
            "same_deployment_recovered25":False,"npc_locked":True}


def summarize(nodes,entries,*,low,high):
    reach=roots_reaching(nodes,entries)
    predecessors={a:[] for a in nodes}
    for addr,(_,successors,_,_) in nodes.items():
        for dest in successors:
            if dest in predecessors:
                predecessors[dest].append(addr)
    writes=[]
    calls=[]
    frontiers=[]
    for addr,(ins,successors,frontier,target) in sorted(nodes.items()):
        for row in candidate_writes(ins):
            writes.append({"va":addr,"entry_roots":reach[addr],**row})
        if target==SELECTOR:
            # Only a unique contiguous predecessor chain. Stop at merges,
            # jumps or calls rather than invent an interprocedural data flow.
            context=[]
            cursor=addr
            while len(context)<12 and len(predecessors[cursor])==1:
                prev=predecessors[cursor][0]
                p,s,f,_=nodes[prev]
                if s!=(cursor,) or prev+p.size!=cursor or f is not None:
                    break
                context.append(describe(p));cursor=prev
            calls.append({"va":addr,"entry_roots":reach[addr],
                          "unique_contiguous_predecessors":list(reversed(context))})
        if frontier=="indirect_branch" or any(not low<=s<high for s in successors):
            frontiers.append({"va":addr,"kind":frontier or "out_of_scope_direct",
                              "direct_successors_outside":[s for s in successors if not low<=s<high]})
    return writes,calls,frontiers


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--exe",type=Path,required=True)
    p.add_argument("--write",type=Path,required=True)
    a=p.parse_args()
    report=trace(a.exe.read_bytes())
    a.write.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print("TW10_BATTLE_OBJECT_TRACE",report["reachable_instructions"],
          len(report["candidate_field_writes"]),len(report["reached_selector_calls"]),
          len(report["unresolved_frontiers"]))
    # Numeric/operand facts only, bounded in log; full report is the artifact.
    for row in report["candidate_field_writes"][:80]:
        print("TW10_FIELD_WRITE",json.dumps(row,sort_keys=True,separators=(",",":")))
    for row in report["reached_selector_calls"][:16]:
        print("TW10_SELECTOR_CALL",json.dumps(row,sort_keys=True,separators=(",",":")))
    print("TW10_UNREACHED_SELECTOR_CALLS",report["unreached_known_calls"])
