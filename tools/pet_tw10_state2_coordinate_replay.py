"""Original TW10 coordinate leaf and state-2 direction-to-selector handoff.

Use original executable lookup tables, without publishing them. Independent
integer reference from the decoded source and exact original x86 replay.
Only the path bypassing the two unresolved optional helpers is admitted.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct

from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86_const import X86_OP_MEM
from pet_tw10_native_frame_replay import (Native,BASE,OBJ,STACK,HALT,load_inputs,
    parse_groups,source_metadata,pair,reference_call,require,sha)
from pet_tw10_state2_helper_boundaries import replay as helper_replay
from pet_tw10_state2_no_helper_replay import LINK,TARGET,TARGET_LINK,ENTRY,CALL

LEAF=0x43fe10
X_PTR=0x240000
Y_PTR=0x240004
ANGLE_TABLE=0x461634
DISTANCE_TABLE=0x462634
DIRECTION_TABLE=0x45c9cc
# Four quadrants, axes, origin and rescaling boundaries. Small differences
# deliberately stay inside the observed lookup table index span.
VECTORS=tuple((x,y) for x in (-511,-128,-64,-63,-1,0,1,63,64,128,511)
              for y in (-511,-128,-64,-63,-1,0,1,63,64,128,511))


def lookup_width(exe,va,base):
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    ins=next(md.disasm(exe[va-BASE:va-BASE+15],va,count=1))
    require(ins.mnemonic=="movsx" and len(ins.operands)==2,"lookup instruction differs")
    mem=ins.operands[1]
    require(mem.type==X86_OP_MEM and mem.mem.disp==base and mem.size in (1,2),
            "lookup geometry differs")
    return mem.size


def reference(exe,dx,dy,aw,dw):
    ax,ay=abs(dx),abs(dy)
    shift=max(ax>>6,ay>>6)
    require(0<=shift<32,"controlled reference shift")
    index=(ax>>shift)+((ay>>shift)<<6)
    require(0<=index<=4095,"controlled lookup bound")
    def signed_at(table,width):
        start=table-BASE+index
        b=exe[start:start+width]
        require(len(b)==width,"lookup bounds")
        return int.from_bytes(b,"little",signed=True)
    a=signed_at(ANGLE_TABLE,aw)
    quadrant=int(dx<0)+2*int(dy<0)
    if quadrant==1:
        a=32-a
    elif quadrant==2:
        a=16-a
    elif quadrant==3:
        a=(a-16)&31
    dist=(signed_at(DISTANCE_TABLE,dw)<<shift)&0xffffffff
    return dict(angle=a,distance_word=dist,index=index,shift=shift,quadrant=quadrant)


def replay(data):
    exe=data["source/sa_3.exe"]
    graph=helper_replay(exe)
    leaf=next(x for x in graph["helpers"] if x["entry"]==LEAF)
    require(leaf["reachable_instructions"]==81 and not leaf["nested_calls"]
            and not leaf["unresolved_frontiers"] and not leaf["register_writes"]["ebp"],
            "leaf graph differs")
    aw=lookup_width(exe,0x43fe74,ANGLE_TABLE)
    dw=lookup_width(exe,0x43fe8b,DISTANCE_TABLE)
    require(dw==lookup_width(exe,0x43fea9,DISTANCE_TABLE)
            ==lookup_width(exe,0x43fec6,DISTANCE_TABLE),"distance lookup width differs")
    groups=parse_groups(data["source/data/spradrn_1.bin"],data["source/data/spr_1.bin"])
    meta=source_metadata(data["source/data/adrn_1.bin"],groups)
    machine=Native(exe,meta)
    records=groups[100297]["records"]
    ticks=[machine.normalize(r["duration"],len(r["frames"])) for r in records]
    machine.install_group(100297,records,ticks)
    for addr in (LINK,TARGET,TARGET_LINK,X_PTR):
        machine.map(addr,0x1000)
    cases=[];quadrants=Counter();shifts=Counter();directions=Counter();excluded=[]
    base_x,base_y=320,240
    saved={"EBP":0x12345678,"ESI":0x34567890,"EDI":0x45678901,"EBX":0x56789012}
    entries=[]
    def at_selector(u,address,size,_):
        if address==0x43c380:
            ret,obj,speed,once=struct.unpack("<IIII",u.mem_read(machine.reg_read("ESP"),16))
            entries.append(dict(return_va=ret,object=obj,speed=speed,once=once,
                action=machine.word(obj+0x12c),direction=machine.word(obj+0x134),
                graphic=machine.word(obj+0x124)))
    machine.u.hook_add(machine.uni.UC_HOOK_CODE,at_selector)
    for dx,dy in VECTORS:
        want=reference(exe,dx,dy,aw,dw)
        machine.reset(100297,0,99)
        machine.put(X_PTR,base_x+dx);machine.put(Y_PTR,base_y+dy)
        for reg,value in saved.items():
            machine.reg_write(reg,value)
        machine.u.mem_write(STACK,struct.pack("<IIII",HALT,OBJ,X_PTR,Y_PTR))
        machine.reg_write("ESP",STACK)
        machine.run(LEAF,HALT,["state2_coordinate_helper"],limit=1000)
        require(machine.reg_read("ESP")==STACK+4 and
            all(machine.reg_read(reg)==value for reg,value in saved.items()),
            "leaf stack or controlled callee-save mismatch")
        require((machine.word(X_PTR),machine.word(Y_PTR))==
            (want["angle"]&0xffffffff,want["distance_word"]),
            "coordinate reference mismatch "+str((dx,dy,want,machine.word(X_PTR),machine.word(Y_PTR))))
        quadrants[want["quadrant"]]+=1;shifts[want["shift"]]+=1
        case=dict(dx=dx,dy=dy,**want,leaf_preserved_registers=True)
        # The prior evidence authenticates only 32 direction entries. Do
        # not assume an out-of-range lookup is an admitted direction.
        if not 0<=want["angle"]<32:
            excluded.append(dict(dx=dx,dy=dy,angle=want["angle"]))
            cases.append(case);continue
        direction=exe[DIRECTION_TABLE-BASE+want["angle"]]
        require(0<=direction<8,"source direction table value")
        machine.reset(100297,(direction+4)&7,99)
        for addr in (LINK,TARGET,TARGET_LINK):
            machine.u.mem_write(addr,bytes(0x1000))
        machine.put(OBJ+12,LINK);machine.put(LINK+4,TARGET)
        machine.put(TARGET+12,TARGET_LINK)
        machine.put(TARGET+24,base_x+dx);machine.put(TARGET+28,base_y+dy)
        machine.put(TARGET_LINK,0)
        machine.u.mem_write(LINK+92,b"\x01")
        # +96 bit 8 clear bypasses object creation; +287 nonzero bypasses
        # the stream helper. +282 initially zero enters coordinate branch.
        machine.u.mem_write(LINK+287,b"\x01")
        machine.put(OBJ+0x130,0x12345678)
        for reg,value in (("EAX",LINK),("ESI",OBJ),("EDI",0),("EBP",0x12345678),
                          ("ECX",0),("ESP",STACK)):
            machine.reg_write(reg,value)
        machine.sound=[];machine.helper=[];entries.clear()
        machine.run(ENTRY,CALL+5,["state2_coordinate_path","state2_coordinate_helper","selector"],limit=4000)
        require(entries==[dict(return_va=CALL+5,object=OBJ,speed=0,once=1,
            action=0,direction=direction,graphic=100297)],"original state coordinate handoff differs")
        require(machine.word(OBJ+280)==want["angle"] and machine.u.mem_read(LINK+286,1)[0]==want["angle"]
            and machine.u.mem_read(LINK+92,1)[0]==0 and machine.u.mem_read(LINK+282,1)[0]==1
            and machine.u.mem_read(LINK+1,1)[0]==20
            and machine.word(LINK+268)==machine.word(TARGET_LINK+268)==0,
            "original state coordinate side effects differ")
        index=pair(records,direction,0);row=records[index]
        require((row["direction"],row["action"])==(direction,0),"no fallback allowed")
        expected=reference_call(dict(bitmap=7777,index=0,countdown=0,marker=0,x=0,y=0,
            ret=0,sound=[],helper=[]),row["frames"],ticks[index],meta,0,1)
        got=dict(bitmap=machine.word(OBJ+0x80),index=machine.word(OBJ+0x13c),
            countdown=machine.word(OBJ+0x140),marker=machine.word(OBJ+0x14c),
            x=machine.signed(OBJ+0x144),y=machine.signed(OBJ+0x148),
            ret=machine.reg_read("EAX"),sound=machine.sound[:],helper=machine.helper[:])
        require(got==expected,"original state coordinate frame mismatch "+str((dx,dy,direction,got,expected)))
        case.update(direction=direction,sequence=index,source_segment_sha256=row["sha256"],first_frame=got)
        directions[direction]+=1;cases.append(case)
    require(len(cases)==121 and set(quadrants)==set(range(4)) and set(directions)==set(range(8)),
        "coordinate case coverage")
    return dict(schema="stoneage.pet.tw10.state2-coordinate-helper-replay.r1",
        inputs={n:dict(bytes=len(b),sha256=sha(b)) for n,b in data.items()},
        leaf_cases=len(cases),state_cases=sum(directions.values()),
        angle_lookup_width=aw,distance_lookup_width=dw,quadrants=dict(quadrants),
        shifts=dict(shifts),directions=dict(directions),excluded_angles=excluded,cases=cases,
        original_coordinate_leaf_executed=True,original_state_entry_executed=True,
        two_optional_helpers_bypassed=True,controlled_actor_memory=True,
        packet_to_action_mapping_verified=False,full_client_executed=False,
        same_deployment_recovered25=False,original_wall_clock_verified=False,
        actual_audio_output=False,npc_locked=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--archive",type=Path)
    g.add_argument("--source-dir",type=Path)
    p.add_argument("--write",type=Path,required=True)
    args=p.parse_args()
    r=replay(load_inputs(args))
    args.write.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print("TW10_STATE2_COORDINATE_REPLAY",r["leaf_cases"],r["state_cases"],
        json.dumps(r["directions"],sort_keys=True),len(r["excluded_angles"]))
