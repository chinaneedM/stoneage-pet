"""Original hex stream parser, look-ahead wrapper and state-2 flag handoff.

No parser return or cursor is stubbed. The actual original parser runs on
bounded synthetic NUL-terminated stream bytes in mapped client memory.
This establishes byte grammar and state effects, not the full packet schema.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct

from pet_tw10_native_frame_replay import (Native,BASE,OBJ,STACK,HALT,load_inputs,
    parse_groups,source_metadata,pair,reference_call,require,sha)
from pet_tw10_state2_stream_wrapper_replay import ENTRY as WRAPPER,PARSER,CURSOR,parser_trace
from pet_tw10_state2_no_helper_replay import LINK,TARGET,TARGET_LINK,ENTRY,CALL
from pet_tw10_state2_coordinate_replay import (VECTORS,reference,lookup_width,
    ANGLE_TABLE,DISTANCE_TABLE,DIRECTION_TABLE)

BUFFER=0x4651e8
MASK=0xffffffff
STARTS=(0,128)
STATE_STREAMS=(b"0 0",b"0 10",b"0 1F",b"0 20",b"FF 10",b"FFFFFFFF 10",
               b"",b"0",b"z 1;10",b"0 100000010")
REGS={"ESI":0x12345678,"EBP":0x23456789,"EBX":0x3456789a,"EDI":0x456789ab}


def digit(b):
    if 48<=b<=57:
        return b-48
    if 65<=b<=70:
        return b-55
    return None


def parse_ref(data,pos):
    while True:
        require(0<=pos<len(data),"reference prefix overrun")
        b=data[pos];pos+=1
        if b==0:
            return MASK,pos
        v=digit(b)
        if v is not None:
            break
    while True:
        require(pos<len(data),"reference token overrun")
        b=data[pos];pos+=1
        if b==0:
            return v,pos-1
        d=digit(b)
        if d is None:
            return v,pos
        v=((v<<4)+d)&MASK


def lookahead_ref(data,pos):
    first,next_pos=parse_ref(data,pos)
    if first in (MASK,255):
        return 0,1
    second,_=parse_ref(data,next_pos)
    return second,2


def replay(data):
    exe=data["source/sa_3.exe"]
    graph=parser_trace(exe)
    require(graph["reachable_instructions"]==45 and len(graph["returns"])==2
        and not graph["nested_calls"] and not graph["unresolved_frontiers"],
        "parser direct graph differs")
    groups=parse_groups(data["source/data/spradrn_1.bin"],data["source/data/spr_1.bin"])
    meta=source_metadata(data["source/data/adrn_1.bin"],groups)
    machine=Native(exe,meta)
    records=groups[100297]["records"]
    ticks=[machine.normalize(r["duration"],len(r["frames"])) for r in records]
    machine.install_group(100297,records,ticks)
    for addr in (LINK,TARGET,TARGET_LINK,CURSOR,BUFFER):
        machine.map(addr,4096 if addr in (LINK,TARGET,TARGET_LINK) else 512)
    parser_entries=[];selector_entries=[]
    def monitor(u,address,size,_):
        if address==PARSER:
            parser_entries.append(machine.word(CURSOR))
        if address==0x43c380:
            ret,obj,speed,once=struct.unpack("<IIII",u.mem_read(machine.reg_read("ESP"),16))
            selector_entries.append(dict(return_va=ret,object=obj,speed=speed,once=once,
                action=machine.word(obj+0x12c),direction=machine.word(obj+0x134),
                graphic=machine.word(obj+0x124)))
    machine.u.hook_add(machine.uni.UC_HOOK_CODE,monitor)
    def setup(raw,start):
        # Guard bytes outside the tested slice are not interpreted as input.
        payload=b"\x7e"*start+raw+b"\x00\x00\x00\x00"+b"\x7e"*8
        machine.u.mem_write(BUFFER,payload)
        machine.put(CURSOR,start)
        parser_entries.clear();selector_entries.clear()
        return payload
    parser_rows=[];wrapper_rows=[];state_rows=[]
    # All unsigned byte values as initial skipped/accepted byte and as
    # terminating/continuing byte after a digit; include 32-bit wrapping.
    raws=[bytes([b])+b"1" for b in range(256)]
    raws += [b"1"+bytes([b])+b"2" for b in range(256)]
    raws += [b"",b"FFFFFFFF",b"100000000",b"100000010",
             b"123456789ABCDEF",b"abcdef",b" A0;B",b"0",b"0000000000001"]
    for raw in raws:
        for start in STARTS:
            payload=setup(raw,start)
            expected,end=parse_ref(payload,start)
            for reg,v in REGS.items():
                machine.reg_write(reg,v)
            machine.put(STACK,HALT);machine.reg_write("ESP",STACK)
            machine.run(PARSER,HALT,["state2_stream_parser"],limit=1000)
            require(machine.reg_read("EAX")==expected and machine.word(CURSOR)==end and
                machine.reg_read("ESP")==STACK+4 and
                all(machine.reg_read(k)==v for k,v in REGS.items()) and
                bytes(machine.u.mem_read(BUFFER,len(payload)))==payload,
                "actual parser/reference mismatch "+str((raw.hex(),start,expected,end)))
            require(parser_entries==[start],"standalone parser entry")
            parser_rows.append(dict(input_hex=raw.hex(),start=start,value=expected,end=end))
    for raw in STATE_STREAMS:
        for start in STARTS:
            payload=setup(raw,start)
            expected,count=lookahead_ref(payload,start)
            for reg,v in REGS.items():
                machine.reg_write(reg,v)
            machine.put(STACK,HALT);machine.reg_write("ESP",STACK)
            machine.run(WRAPPER,HALT,["state2_stream_wrapper","state2_stream_parser"],limit=1000)
            require(machine.reg_read("EAX")==expected and machine.word(CURSOR)==start and
                len(parser_entries)==count and machine.reg_read("ESP")==STACK+4 and
                all(machine.reg_read(k)==v for k,v in REGS.items()) and
                bytes(machine.u.mem_read(BUFFER,len(payload)))==payload,
                "actual wrapper/parser mismatch "+str((raw.hex(),start,expected,count)))
            wrapper_rows.append(dict(input_hex=raw.hex(),start=start,value=expected,
                parser_calls=count,cursor_restored=True))
    aw=lookup_width(exe,0x43fe74,ANGLE_TABLE)
    dw=lookup_width(exe,0x43fe8b,DISTANCE_TABLE)
    vectors={}
    for dx,dy in VECTORS:
        angle=reference(exe,dx,dy,aw,dw)["angle"]
        if 0<=angle<32:
            direction=exe[DIRECTION_TABLE-BASE+angle]
            vectors.setdefault(direction,(dx,dy,angle))
    require(set(vectors)==set(range(8)),"source direction coverage")
    counts=Counter()
    for direction,(dx,dy,angle) in sorted(vectors.items()):
        for raw in STATE_STREAMS:
            start=128;payload=setup(raw,start)
            value,count=lookahead_ref(payload,start)
            bit=bool(value&16)
            machine.reset(100297,(direction+4)&7,99)
            for addr in (LINK,TARGET,TARGET_LINK):
                machine.u.mem_write(addr,bytes(0x1000))
            machine.put(OBJ+12,LINK);machine.put(LINK+4,TARGET)
            machine.put(TARGET+12,TARGET_LINK)
            machine.put(TARGET+24,320+dx);machine.put(TARGET+28,240+dy)
            machine.put(TARGET_LINK,0)
            machine.u.mem_write(LINK+92,b"\x01")
            # +282 and +287 zero admits both coordinate and actual stream
            # helper; +96 bit8 clear bypasses the still-unresolved allocator.
            machine.put(OBJ+0x130,0x12345678)
            for reg,v in (("EAX",LINK),("ESI",OBJ),("EDI",0),("EBP",0x12345678),
                          ("ECX",0),("ESP",STACK)):
                machine.reg_write(reg,v)
            machine.sound=[];machine.helper=[]
            machine.run(ENTRY,CALL+5,["state2_coordinate_path","state2_coordinate_helper",
                "state2_stream_call","state2_stream_wrapper","state2_stream_parser","selector"],limit=4000)
            require(len(parser_entries)==count and machine.word(CURSOR)==start and
                bytes(machine.u.mem_read(BUFFER,len(payload)))==payload,
                "state2 stream/cursor mismatch")
            require(selector_entries==[dict(return_va=CALL+5,object=OBJ,speed=0,once=1,
                action=0,direction=direction,graphic=100297)],"state2 selector handoff")
            require(machine.word(OBJ+280)==angle and machine.u.mem_read(LINK+286,1)[0]==angle
                and machine.u.mem_read(LINK+92,1)[0]==0 and machine.u.mem_read(LINK+282,1)[0]==1
                and machine.u.mem_read(LINK+1,1)[0]==(255 if bit else 20)
                and machine.word(LINK+268)==machine.word(TARGET_LINK+268)==int(bit),
                "state2 bit 0x10 side effects "+str((raw.hex(),value,bit)))
            index=pair(records,direction,0);row=records[index]
            require((row["direction"],row["action"])==(direction,0),"fallback not allowed")
            want=reference_call(dict(bitmap=7777,index=0,countdown=0,marker=0,x=0,y=0,
                ret=0,sound=[],helper=[]),row["frames"],ticks[index],meta,0,1)
            got=dict(bitmap=machine.word(OBJ+0x80),index=machine.word(OBJ+0x13c),
                countdown=machine.word(OBJ+0x140),marker=machine.word(OBJ+0x14c),
                x=machine.signed(OBJ+0x144),y=machine.signed(OBJ+0x148),
                ret=machine.reg_read("EAX"),sound=machine.sound[:],helper=machine.helper[:])
            require(got==want,"state2 original frame mismatch")
            counts["bit_set" if bit else "bit_clear"]+=1
            state_rows.append(dict(input_hex=raw.hex(),direction=direction,parsed_value=value,
                parser_calls=count,bit_0x10=bit,actor_flag=int(bit),
                linked_byte=255 if bit else 20,sequence=index,first_frame=got))
    require(len(parser_rows)==1042 and len(wrapper_rows)==20 and len(state_rows)==80
            and set(counts)=={"bit_set","bit_clear"},"case coverage")
    return dict(schema="stoneage.pet.tw10.state2-real-stream-parser.r1",
        exe_sha256=sha(exe),parser_cases=parser_rows,wrapper_cases=wrapper_rows,
        state_cases=state_rows,flag_counts=dict(counts),
        original_parser_executed=True,original_wrapper_executed=True,
        original_state_entry_executed=True,controlled_stream_bytes=True,
        allocator_branch_bypassed=True,real_packet_schema_verified=False,
        bit_business_meaning_verified=False,full_client_executed=False,
        same_deployment_recovered25=False,npc_locked=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--archive",type=Path)
    g.add_argument("--source-dir",type=Path)
    p.add_argument("--write",type=Path,required=True)
    args=p.parse_args()
    r=replay(load_inputs(args))
    args.write.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print("TW10_STATE2_REAL_STREAM_PARSER",len(r["parser_cases"]),len(r["wrapper_cases"]),
        len(r["state_cases"]),json.dumps(r["flag_counts"],sort_keys=True))
