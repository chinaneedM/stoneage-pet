"""Actual TW10 battle receive ring copies plus bounded consumer candidate trace.

Original B callback executes on synthetic terminated messages. Both ring
storage areas, write indices, parser buffer, source bytes and register/stack
state are compared. No network connection or original packet capture.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct

from pet_tw10_native_frame_replay import Native,BASE,STACK,HALT,load_inputs,require,sha
from pet_tw10_battle_object_trace import walk,describe
from pet_tw10_state2_helper_boundaries import summarize_helper
from pet_tw10_allocator_receive_bridge import (replay as bridge,RECEIVE,
    RECEIVE_RING,RECEIVE_WRITE_INDEX,RECEIVE_CONTROL_RING,RECEIVE_CONTROL_WRITE_INDEX,BUFFER,CURSOR)

SOURCE=0x280000
SIZE=4096
COUNT=4
CONSUMER=0x404f54
CONSUMER_LIMIT=0x4050d0
U_FLAG=0x46f29c
LENGTHS=(2,3,4,5,6,7,31,255,1023,4095)
REGS={"EBX":0x12345678,"ESI":0x23456789,"EDI":0x3456789a,"EBP":0x456789ab}


def consumer_trace(exe,prior):
    # Start at the exact decoded read of the original write index. The
    # containing routine's true entry and predecessor conditions remain open.
    row=next(r for r in prior["candidate_xrefs"]["receive_write_index"] if r["va"]==CONSUMER)
    require(row["mnemonic"]=="mov" and row["operands"][1]["displacement"]==RECEIVE_WRITE_INDEX,
            "consumer candidate changed")
    nodes=walk(exe,BASE,[CONSUMER],low=CONSUMER,high=CONSUMER_LIMIT,budget=512)
    report=summarize_helper(nodes,CONSUMER,CONSUMER,CONSUMER_LIMIT)
    report["candidate_entry_not_proven_function_entry"]=True
    report["reachable_reference_sites"]={
        name:[r["va"] for r in rows if r["va"] in nodes]
        for name,rows in prior["candidate_xrefs"].items()}
    return report


def replay(data):
    exe=data["source/sa_3.exe"]
    prior=bridge(exe)
    require(prior["receive_callback"]["reachable_instructions"]==95,"receiver graph changed")
    trace=consumer_trace(exe,prior)
    machine=Native(exe,{})
    machine.map(SOURCE,0x2000)
    machine.map(CURSOR,4)
    original_parser=b"\x6d"*SIZE
    originals={
        RECEIVE_RING:bytes((i*13+91)&255 for i in range(COUNT*SIZE)),
        RECEIVE_CONTROL_RING:bytes((i*17+43)&255 for i in range(COUNT*SIZE))}
    machine.put(U_FLAG,0x2468)
    machine.put(CURSOR,0x1357)
    machine.u.mem_write(BUFFER,original_parser)
    cases=[];counts=Counter()
    def reset(ordinary,control):
        for addr,raw in originals.items():
            machine.u.mem_write(addr,raw)
        machine.put(RECEIVE_WRITE_INDEX,ordinary)
        machine.put(RECEIVE_CONTROL_WRITE_INDEX,control)
        machine.put(U_FLAG,0x2468)

    def execute(mode,command,length,sequence):
        # Use exact branch discriminator in byte 1; all other bytes are
        # artificial, non-NUL and do not represent recorded game traffic.
        raw=b"B"+command+bytes(33+(j+sequence)%90 for j in range(length-2))+b"\0"
        require(len(raw)<=SIZE,"test payload exceeds source slot")
        source=raw+b"\x7f"*32
        machine.u.mem_write(SOURCE,source)
        rings={addr:bytearray(machine.u.mem_read(addr,COUNT*SIZE)) for addr in originals}
        idx={RECEIVE_WRITE_INDEX:machine.word(RECEIVE_WRITE_INDEX),
             RECEIVE_CONTROL_WRITE_INDEX:machine.word(RECEIVE_CONTROL_WRITE_INDEX)}
        u=machine.word(U_FLAG)
        slot=None
        if mode=="U":
            u=1
        else:
            ring,index=((RECEIVE_CONTROL_RING,RECEIVE_CONTROL_WRITE_INDEX) if mode=="control"
                       else (RECEIVE_RING,RECEIVE_WRITE_INDEX))
            slot=idx[index]
            require(0<=slot<COUNT,"controlled index")
            rings[ring][slot*SIZE:slot*SIZE+len(raw)]=raw
            idx[index]=(slot+1)&3
        for reg,val in REGS.items():
            machine.reg_write(reg,val)
        machine.reg_write("EFLAGS",2)  # original Win32 convention DF clear
        machine.u.mem_write(STACK,struct.pack("<III",HALT,0x11223344,SOURCE))
        machine.reg_write("ESP",STACK)
        machine.run(RECEIVE,HALT,["battle_receive_copy"],limit=25000)
        require(machine.reg_read("ESP")==STACK+4 and
                all(machine.reg_read(reg)==v for reg,v in REGS.items()),
                "receiver register/stack mismatch")
        require(all(bytes(machine.u.mem_read(addr,len(raw_ring)))==raw_ring
                    for addr,raw_ring in rings.items()),"receiver ring bytes differ")
        require(all(machine.word(addr)==val for addr,val in idx.items())
                and machine.word(U_FLAG)==u,"receiver index/flag mismatch")
        require(bytes(machine.u.mem_read(SOURCE,len(source)))==source and
                bytes(machine.u.mem_read(BUFFER,SIZE))==original_parser and
                machine.word(CURSOR)==0x1357,"unrelated source/parser data changed")
        counts[mode]+=1
        cases.append(dict(mode=mode,length_without_nul=length,selected_slot=slot,
            ordinary_after=idx[RECEIVE_WRITE_INDEX],control_after=idx[RECEIVE_CONTROL_WRITE_INDEX],
            source_unchanged=True,all_ring_bytes_equal=True,parser_unchanged=True,
            sequence=sequence))
    for i in range(COUNT):
        for n,length in enumerate(LENGTHS):
            for mode in ("ordinary","control"):
                reset(i,(i+2)&3)
                execute(mode,b"C" if mode=="control" else (b"H",b"D",b"I",b"B")[n%4],length,n)
    reset(3,2)
    for j in range(16):
        mode="ordinary" if j%2==0 else "control"
        execute(mode,b"H" if mode=="ordinary" else b"C",LENGTHS[j%len(LENGTHS)],j)
    for i in range(COUNT):
        reset(i,(i+2)&3)
        execute("U",b"U",2,i)
    require(len(cases)==100 and counts=={"ordinary":48,"control":48,"U":4},"case coverage")
    return dict(schema="stoneage.pet.tw10.receive-ring-replay.r1",
        exe_sha256=sha(exe),cases=cases,counts=dict(counts),consumer_candidate=trace,
        original_receive_callback_executed=True,ordinary_and_control_rings_separate=True,
        original_packet_bytes_supplied=False,oversize_messages_tested=False,
        P_and_A_branches_executed=False,ring_to_parser_copy_verified=False,
        full_client_executed=False,npc_locked=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--archive",type=Path)
    g.add_argument("--source-dir",type=Path)
    p.add_argument("--write",type=Path,required=True)
    args=p.parse_args()
    r=replay(load_inputs(args))
    args.write.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print("TW10_RECEIVE_RING_REPLAY",len(r["cases"]),json.dumps(r["counts"],sort_keys=True))
    q=r["consumer_candidate"]
    print("TW10_CONSUMER_CANDIDATE",json.dumps({k:q[k] for k in
        ("entry","reachable_instructions","nested_calls","returns","unresolved_frontiers","reachable_reference_sites")},
        sort_keys=True,separators=(",",":")))
    for row in q["direct_graph"][:128]:
        print("TW10_CONSUMER_NODE",json.dumps(row,sort_keys=True,separators=(",",":")))
