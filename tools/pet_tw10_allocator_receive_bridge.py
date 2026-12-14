"""Trace authentic TW10 allocation and battle receive-to-parser boundaries.

Static executable-section scans are used only for candidate xrefs. Direct
control-flow walks start at independently established entry points; operand
matches in linear decoding are not proof of instruction reachability.
No original executable bytes, packet contents or resource tables are emitted.
"""
import argparse
import json
from pathlib import Path
import struct

from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_AC_WRITE
from capstone.x86_const import X86_OP_MEM,X86_OP_IMM
from pet_tw10_battle_object_trace import BASE,walk,describe,require,sha,MEMBERS
from pet_tw10_state2_helper_boundaries import replay as helpers,executable_sections,summarize_helper
from pet_tw10_state2_stream_wrapper_replay import PARSER,CURSOR
from pet_tw10_state2_real_stream_parser import BUFFER

ALLOC=0x4010a0
RECEIVE=0x432c70
RECEIVE_RING=0x466214
RECEIVE_WRITE_INDEX=0x46f250
RECEIVE_CONTROL_RING=0x46a21c
RECEIVE_CONTROL_WRITE_INDEX=0x46f270
GLOBALS={"parser_buffer":BUFFER,"parser_cursor":CURSOR,"receive_ring":RECEIVE_RING,
    "receive_write_index":RECEIVE_WRITE_INDEX,"control_ring":RECEIVE_CONTROL_RING,
    "control_write_index":RECEIVE_CONTROL_WRITE_INDEX}


def direct_report(exe,sections,entry):
    match=[s for s in sections if s["low"]<=entry<s["high"]]
    require(len(match)==1,"entry not in authenticated executable section")
    bounds=match[0]
    nodes=walk(exe,BASE,[entry],low=bounds["low"],high=bounds["high"],budget=12000)
    return summarize_helper(nodes,entry,bounds["low"],bounds["high"])


def candidate_xrefs(exe,sections,globals_=None):
    # Search exact little-endian address operands, then decode every possible
    # preceding instruction start up to 15 bytes. This is deliberately
    # conservative: overlapping candidates remain unverified, not discarded
    # by arbitrary alignment. Classify exact decoded operands, never raw hits.
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    out={}
    for name,target in (GLOBALS if globals_ is None else globals_).items():
        rows={}
        needle=struct.pack("<I",target)
        for sec in sections:
            low,high=sec["low"]-BASE,sec["high"]-BASE
            pos=low
            while True:
                hit=exe.find(needle,pos,high)
                if hit<0:break
                pos=hit+1
                for start in range(max(low,hit-11),hit+1):
                    ins=next(md.disasm(exe[start:min(start+15,high)],BASE+start,count=1),None)
                    if ins is None or start+ins.size<hit+4:
                        continue
                    for op in ins.operands:
                        if op.type==X86_OP_MEM and op.mem.disp==target:
                            if ins.disp_size!=4 or start+ins.disp_offset!=hit:continue
                            row=dict(**describe(ins),operand_kind="memory",write=bool(op.access&CS_AC_WRITE))
                        elif op.type==X86_OP_IMM and op.imm==target:
                            if ins.imm_size!=4 or start+ins.imm_offset!=hit:continue
                            row=dict(**describe(ins),operand_kind="immediate_address",write=False)
                        else:continue
                        rows[(ins.address,row["operand_kind"])]=row
        out[name]=[rows[k] for k in sorted(rows)]
    return out


def replay(exe):
    n,digest=MEMBERS["source/sa_3.exe"]
    require((len(exe),sha(exe))==(n,digest),"original executable fingerprint")
    graph=helpers(exe)
    obj=next(x for x in graph["helpers"] if x["entry"]==0x433590)
    require([x["callee"] for x in obj["nested_calls"]]==[ALLOC],"allocation entry differs")
    sections=executable_sections(exe)
    allocator=direct_report(exe,sections,ALLOC)
    receiver=direct_report(exe,sections,RECEIVE)
    candidates=candidate_xrefs(exe,sections)
    # Cross-check known original parser and wrapper absolute references to
    # ensure this scan has not silently omitted the exact admitted sites.
    require(any(r["va"]==0x435f30 for r in candidates["parser_cursor"])
            and any(r["va"]==0x435f36 for r in candidates["parser_buffer"])
            and any(r["va"]==0x43b701 for r in candidates["parser_cursor"]),
            "known parser xref absent")
    reachable={r["va"] for r in receiver["direct_graph"]}
    for rows in candidates.values():
        for row in rows:
            row["receiver_directly_reachable"]=row["va"] in reachable
    return dict(schema="stoneage.pet.tw10.allocator-receive-bridge.r1",
        exe_sha256=digest,allocator=allocator,receive_callback=receiver,
        globals=GLOBALS,candidate_xrefs=candidates,
        candidate_xrefs_are_not_proven_reachable=True,
        allocator_original_execution=False,receiver_original_execution=False,
        ring_to_parser_copy_verified=False,real_packet_schema_verified=False,
        full_client_executed=False,npc_locked=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--exe",type=Path,required=True)
    p.add_argument("--write",type=Path,required=True)
    a=p.parse_args();r=replay(a.exe.read_bytes())
    a.write.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    for name in ("allocator","receive_callback"):
        g=r[name]
        print("TW10_BRIDGE_SUMMARY",name,json.dumps({k:g[k] for k in
            ("entry","reachable_instructions","nested_calls","returns","unresolved_frontiers")},
            sort_keys=True,separators=(",",":")))
        for row in g["direct_graph"][:160]:
            print("TW10_BRIDGE_NODE",name,json.dumps(row,sort_keys=True,separators=(",",":")))
    for name,rows in r["candidate_xrefs"].items():
        print("TW10_BRIDGE_XREF_COUNT",name,len(rows))
        for row in rows[:100]:
            print("TW10_BRIDGE_XREF",name,json.dumps(row,sort_keys=True,separators=(",",":")))
