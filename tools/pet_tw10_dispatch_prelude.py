"""TW10 original battle dispatch prelude and cursor reset candidates.

Trace independently pinned instruction starts, preserving indirect transfer
boundaries and candidate-only predecessor xrefs. The original table targets
are checked against the prior source witness, not used to infer reachability.
"""
import argparse
import json
from pathlib import Path
import struct
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_CALL,CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM
from pet_tw10_battle_object_trace import BASE,walk,describe,require,sha,MEMBERS,native_tables
from pet_tw10_state2_helper_boundaries import executable_sections,summarize_helper
from pet_tw10_allocator_receive_bridge import replay as bridge,candidate_xrefs,BUFFER,CURSOR
from pet_tw10_receive_consumer_parser import READ_INDEX,COPY_COUNT,COPY_FLAG
from pet_tw10_receive_ring_replay import CONSUMER

# The first two are exact operands independently recovered by #866; the
# third is the start of the original command-table preparation window.
ENTRIES=(0x4362cd,0x436303,0x436410)
LOW=0x4362cd
HIGH=0x436fec
MAX_SCAN=100


def transfer_candidates(exe,sections,targets):
    """Exact relative branch/call candidates, not proven instruction starts."""
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    rows={}
    for sec in sections:
        low,high=sec["low"]-BASE,sec["high"]-BASE
        for i in range(low,high):
            b=exe[i]
            if b not in (0xe8,0xe9,0xeb,0x0f) and not 0x70<=b<=0x7f:
                continue
            if b==0x0f and (i+1>=high or not 0x80<=exe[i+1]<=0x8f):
                continue
            ins=next(md.disasm(exe[i:min(i+15,high)],BASE+i,count=1),None)
            if ins is None or not (ins.group(CS_GRP_CALL) or ins.group(CS_GRP_JUMP)):
                continue
            if len(ins.operands)==1 and ins.operands[0].type==X86_OP_IMM:
                dst=ins.operands[0].imm
                if dst in targets:
                    rows[ins.address]=dict(**describe(ins),target=dst)
    return [rows[k] for k in sorted(rows)]


def report(exe):
    size,digest=MEMBERS["source/sa_3.exe"]
    require((len(exe),sha(exe))==(size,digest),"original executable fingerprint")
    prior=bridge(exe)
    require(any(r["va"]==ENTRIES[0] for r in prior["candidate_xrefs"]["parser_buffer"])
        and any(r["va"]==ENTRIES[1] and r["write"] for r in prior["candidate_xrefs"]["parser_cursor"]),
        "prior source anchors absent")
    pins=native_tables(exe)
    sections=executable_sections(exe)
    extra=candidate_xrefs(exe,sections,{"receive_read_index":READ_INDEX,
        "copy_count":COPY_COUNT,"copy_flag":COPY_FLAG})
    graphs=[]
    for entry in ENTRIES:
        nodes=walk(exe,BASE,[entry],low=LOW,high=HIGH,budget=4096)
        g=summarize_helper(nodes,entry,LOW,HIGH)
        g["original_function_entry_verified"]=False
        g["cursor_sites"]=[r for r in prior["candidate_xrefs"]["parser_cursor"] if r["va"] in nodes]
        g["buffer_sites"]=[r for r in prior["candidate_xrefs"]["parser_buffer"] if r["va"] in nodes]
        graphs.append(g)
    # The command lookup uses a byte classifier followed by a dword table.
    # Only the four independently checked values are admitted as exact pins.
    # Other entries and full dispatch semantics are intentionally not inferred.
    transfers=transfer_candidates(exe,sections,set(ENTRIES)|{CONSUMER,0x4362f0,0x4362c0})
    return dict(schema="stoneage.pet.tw10.dispatch-prelude.r1",exe_sha256=digest,
        original_command_table_pins=pins["command_dispatch_va"],
        graphs=graphs,extra_global_xrefs=extra,transfer_candidates=transfers,
        direct_transfer_candidates_not_proven_reachable=True,
        original_instruction_execution=False,full_dispatch_verified=False,
        natural_parser_cursor_initialization_verified=False,real_packet_schema_verified=False,
        npc_locked=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--exe",type=Path,required=True)
    p.add_argument("--write",type=Path,required=True)
    a=p.parse_args()
    r=report(a.exe.read_bytes())
    a.write.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    for g in r["graphs"]:
        print("TW10_DISPATCH_PRELUDE",hex(g["entry"]),json.dumps({k:g[k] for k in
            ("reachable_instructions","nested_calls","returns","unresolved_frontiers","cursor_sites","buffer_sites")},
            sort_keys=True,separators=(",",":")))
        for row in g["direct_graph"][:MAX_SCAN]:
            print("TW10_PRELUDE_NODE",hex(g["entry"]),json.dumps(row,sort_keys=True,separators=(",",":")))
    for name,rows in r["extra_global_xrefs"].items():
        print("TW10_PRELUDE_XREF_COUNT",name,len(rows))
        for row in rows[:MAX_SCAN]:
            print("TW10_PRELUDE_XREF",name,json.dumps(row,sort_keys=True,separators=(",",":")))
    for row in r["transfer_candidates"][:MAX_SCAN]:
        print("TW10_PRELUDE_TRANSFER",json.dumps(row,sort_keys=True,separators=(",",":")))
