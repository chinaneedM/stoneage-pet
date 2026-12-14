"""Original B callback -> ring consumer copy -> original hex parser.

The consumer starts at the authenticated 404f54 slice with EDX supplied
from the controlled read index; the full caller and parser-start cursor
initialization remain unverified. No direct copy or parser-return stub.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct

from pet_tw10_native_frame_replay import Native,STACK,HALT,load_inputs,require,sha
from pet_tw10_allocator_receive_bridge import (replay as bridge,RECEIVE,
    RECEIVE_RING,RECEIVE_WRITE_INDEX,RECEIVE_CONTROL_RING,RECEIVE_CONTROL_WRITE_INDEX,BUFFER,CURSOR)
from pet_tw10_receive_ring_replay import (consumer_trace,CONSUMER,SOURCE,SIZE,COUNT,U_FLAG,REGS)
from pet_tw10_state2_real_stream_parser import parse_ref,lookahead_ref,STATE_STREAMS
from pet_tw10_state2_stream_wrapper_replay import ENTRY as WRAPPER,PARSER

READ_INDEX=0x4651e4
COPY_COUNT=0x17f98a8
COPY_FLAG=0x1b211b0
STOP=0x404fa3
MASK=0xffffffff


def replay(data):
    exe=data["source/sa_3.exe"]
    prior=bridge(exe)
    trace=consumer_trace(exe,prior)
    require(trace["reachable_instructions"]==71 and
        trace["reachable_reference_sites"]["receive_ring"]==[0x404f65] and
        trace["reachable_reference_sites"]["parser_buffer"]==[0x404f7d],
        "consumer source witness differs")
    machine=Native(exe,{})
    machine.map(SOURCE,0x2000)
    for addr in (CURSOR,COPY_COUNT,COPY_FLAG):
        machine.map(addr,4)
    cases=[];counts=Counter()
    queue=[]
    def reset(index,count):
        machine.u.mem_write(RECEIVE_RING,b"\x73"*(COUNT*SIZE))
        machine.u.mem_write(RECEIVE_CONTROL_RING,b"\x6f"*(COUNT*SIZE))
        machine.u.mem_write(BUFFER,b"\x6d"*SIZE)
        machine.put(RECEIVE_WRITE_INDEX,index)
        machine.put(RECEIVE_CONTROL_WRITE_INDEX,(index+2)&3)
        machine.put(READ_INDEX,index)
        machine.put(COPY_COUNT,count)
        machine.put(COPY_FLAG,0x76543210)
        machine.put(CURSOR,0x1357)
        machine.put(U_FLAG,0x2468)
        queue.clear()

    def receive(command,raw):
        require(command in (b"H",b"C") and len(raw)<=SIZE and raw[:2]==b"B"+command
                and raw[-1:]==b"\0" and b"\0" not in raw[:-1],"controlled message geometry")
        source=raw+b"\x7f"*32
        machine.u.mem_write(SOURCE,source)
        ring,index=((RECEIVE_RING,RECEIVE_WRITE_INDEX) if command==b"H" else
                    (RECEIVE_CONTROL_RING,RECEIVE_CONTROL_WRITE_INDEX))
        pos=machine.word(index)
        expected=bytearray(machine.u.mem_read(ring,COUNT*SIZE))
        expected[pos*SIZE:pos*SIZE+len(raw)]=raw
        for reg,v in REGS.items():machine.reg_write(reg,v)
        machine.reg_write("EFLAGS",2)
        machine.u.mem_write(STACK,struct.pack("<III",HALT,0x11223344,SOURCE))
        machine.reg_write("ESP",STACK)
        machine.run(RECEIVE,HALT,["battle_receive_copy"],limit=25000)
        require(bytes(machine.u.mem_read(ring,COUNT*SIZE))==expected and
                machine.word(index)==(pos+1)&3 and
                bytes(machine.u.mem_read(SOURCE,len(source)))==source,
                "original receiver did not enqueue exact bytes")
        if command==b"H":
            queue.append(raw)
            require(len(queue)<COUNT,"test avoids ambiguous full-ring overwrite")

    def consume(parse):
        read=machine.word(READ_INDEX)
        write=machine.word(RECEIVE_WRITE_INDEX)
        count=machine.word(COPY_COUNT)
        old_flag=machine.word(COPY_FLAG)
        old_cursor=machine.word(CURSOR)
        before=bytes(machine.u.mem_read(BUFFER,SIZE))
        ordinary=bytes(machine.u.mem_read(RECEIVE_RING,COUNT*SIZE))
        control=bytes(machine.u.mem_read(RECEIVE_CONTROL_RING,COUNT*SIZE))
        ctrl_index=machine.word(RECEIVE_CONTROL_WRITE_INDEX)
        ready=bool(queue)
        require(ready==(read!=write),"controlled pending queue differs")
        raw=queue.pop(0) if ready else None
        expected=raw+before[len(raw):] if ready else before
        machine.reg_write("EDX",read)
        machine.reg_write("EBX",0x12345678)
        machine.reg_write("ESP",STACK)
        machine.reg_write("EFLAGS",2)
        machine.run(CONSUMER,STOP,["battle_receive_consume"],limit=25000)
        require(bytes(machine.u.mem_read(BUFFER,SIZE))==expected and
            machine.word(READ_INDEX)==((read+1)&3 if ready else read) and
            machine.word(COPY_COUNT)==((count+1)&MASK if ready else count) and
            machine.word(COPY_FLAG)==(0x12345678 if ready else old_flag) and
            machine.word(CURSOR)==old_cursor and machine.word(RECEIVE_WRITE_INDEX)==write and
            machine.word(RECEIVE_CONTROL_WRITE_INDEX)==ctrl_index and
            bytes(machine.u.mem_read(RECEIVE_RING,COUNT*SIZE))==ordinary and
            bytes(machine.u.mem_read(RECEIVE_CONTROL_RING,COUNT*SIZE))==control and
            machine.reg_read("ESP")==STACK,"consumer copy/index/counter/isolation mismatch")
        row=dict(read_before=read,read_after=machine.word(READ_INDEX),write=write,
            count_before=count,count_after=machine.word(COPY_COUNT),
            copied=ready,copy_bytes=len(raw) if ready else 0,parser_cursor_unchanged=True)
        if ready and parse:
            # Explicit controlled offset AFTER "BH ". The full original
            # dispatch that positions this cursor is not part of the slice.
            start=3
            want,end=parse_ref(expected,start)
            look,_=lookahead_ref(expected,start)
            for reg,v in REGS.items():machine.reg_write(reg,v)
            machine.put(CURSOR,start);machine.put(STACK,HALT);machine.reg_write("ESP",STACK)
            machine.run(PARSER,HALT,["state2_stream_parser"],limit=25000)
            require(machine.reg_read("EAX")==want and machine.word(CURSOR)==end,
                    "real parser failed on actual copied buffer")
            machine.put(CURSOR,start);machine.put(STACK,HALT);machine.reg_write("ESP",STACK)
            machine.run(WRAPPER,HALT,["state2_stream_wrapper","state2_stream_parser"],limit=25000)
            require(machine.reg_read("EAX")==look and machine.word(CURSOR)==start and
                    bytes(machine.u.mem_read(BUFFER,SIZE))==expected,
                    "real lookahead failed on actual copied buffer")
            row.update(controlled_parser_start=start,first_value=want,first_end=end,lookahead=look)
            counts["copied_and_parsed"]+=1
        elif ready:
            counts["copied_only"]+=1
        else:
            counts["empty"]+=1
        cases.append(row)

    # 40 input cases plus 4 boundary-length copies. Receive a separate
    # control message before each ordinary message to check isolation.
    for index in range(COUNT):
        for raw in STATE_STREAMS:
            reset(index,0xffffffff)
            receive(b"C",b"BC controlled\0")
            receive(b"H",b"BH "+raw+b"\0")
            consume(True)
            consume(False)
        reset(index,7)
        receive(b"H",b"BH "+b"Z"*(SIZE-4)+b"\0")
        consume(False)
    # FIFO order across wraps, with at most 3 unread ordinary slots.
    reset(3,0)
    for n in range(12):
        receive(b"H",b"BH "+format(n,"X").encode()+b" 10\0")
        if len(queue)==3:consume(True)
    while queue:consume(True)
    consume(False)
    require(len(cases)==97 and counts=={"copied_and_parsed":52,"copied_only":4,"empty":41},
            "case coverage")
    return dict(schema="stoneage.pet.tw10.receive-consumer-parser.r1",
        exe_sha256=sha(exe),cases=cases,counts=dict(counts),
        original_receive_executed=True,original_consumer_slice_executed=True,
        original_parser_executed=True,actual_copied_buffer_parsed=True,
        controlled_consumer_registers=True,controlled_parser_start=True,
        full_consumer_entry_executed=False,real_packet_schema_verified=False,
        full_ring_overwrite_tested=False,full_client_executed=False,npc_locked=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--archive",type=Path)
    g.add_argument("--source-dir",type=Path)
    p.add_argument("--write",type=Path,required=True)
    args=p.parse_args();r=replay(load_inputs(args))
    args.write.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print("TW10_RECEIVE_CONSUMER_PARSER",len(r["cases"]),json.dumps(r["counts"],sort_keys=True))
