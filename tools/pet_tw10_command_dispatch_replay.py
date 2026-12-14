"""TW10 original receiver, consumer, parser and command-entry dispatch.

The original parser cursor and EDI command value are still supplied by the
harness. Twenty actor records and current actor are synthetic. Execution
stops before any command handler. No original packet schema is asserted.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct

from pet_tw10_native_frame_replay import Native, BASE, STACK, HALT, load_inputs, require, sha
from pet_tw10_battle_selector_source import native_tables
from pet_tw10_allocator_receive_bridge import RECEIVE, RECEIVE_RING, RECEIVE_WRITE_INDEX, BUFFER, CURSOR
from pet_tw10_receive_ring_replay import SOURCE, SIZE, COUNT, CONSUMER, REGS
from pet_tw10_receive_consumer_parser import READ_INDEX, COPY_COUNT, COPY_FLAG, STOP
from pet_tw10_state2_real_stream_parser import parse_ref, PARSER

ENTRY=0x436410
TABLE=0x1b21154
ACTORS=0x290000
LINKS=0x2a0000
STRIDE=0x200
CURRENT=ACTORS+20*STRIDE
CURRENT_LINK=LINKS+20*STRIDE
FIRST_TABLE=0x436fd8
COMMAND_TABLE=0x436fec
CLASSIFIER=0x437050

def replay(data):
    exe=data["source/sa_3.exe"]
    pins=native_tables(exe)["command_dispatch_va"]
    first=list(struct.unpack_from("<5I",exe,FIRST_TABLE-BASE))
    require(all(0x4362cd<=v< FIRST_TABLE for v in first),"first jump table extent")
    selectors=list(exe[CLASSIFIER-BASE:CLASSIFIER-BASE+89])
    require(len(selectors)==89 and max(selectors)<(CLASSIFIER-COMMAND_TABLE)//4,
        "command classifier range")
    command_targets=list(struct.unpack_from("<"+"I"*25,exe,COMMAND_TABLE-BASE))
    require(all(command_targets[selectors[ord(k)-2]]==v for k,v in pins.items()),
        "exact command table mismatch")
    machine=Native(exe,{})
    for addr,n in ((SOURCE,0x2000),(CURSOR,4),(COPY_COUNT,4),(COPY_FLAG,4),
                   (TABLE,80),(ACTORS,21*STRIDE),(LINKS,21*STRIDE)):
        machine.map(addr,n)
    parser_entries=[]; dispatch_entries=[]
    def monitor(u,address,size,_):
        if address==PARSER:
            parser_entries.append(machine.word(CURSOR))
        if address==0x4364fb:
            dispatch_entries.append(machine.reg_read("ECX"))
    machine.u.hook_add(machine.uni.UC_HOOK_CODE,monitor)
    cases=[]; counts=Counter()
    for k,stop in sorted(pins.items()):
        for actor in range(20):
            raw=b"B"+k.encode()+b" "+format(actor,"X").encode()+b" 10\0"
            pos=actor%COUNT
            machine.u.mem_write(RECEIVE_RING,b"\x73"*(COUNT*SIZE))
            machine.u.mem_write(BUFFER,b"\x6d"*SIZE)
            machine.u.mem_write(SOURCE,raw+b"\x7f"*32)
            machine.put(RECEIVE_WRITE_INDEX,pos); machine.put(READ_INDEX,pos)
            machine.put(COPY_COUNT,0); machine.put(COPY_FLAG,0)
            machine.put(CURSOR,0x1357)
            for reg,v in REGS.items(): machine.reg_write(reg,v)
            machine.reg_write("EFLAGS",2)
            machine.u.mem_write(STACK,struct.pack("<III",HALT,0x11223344,SOURCE))
            machine.reg_write("ESP",STACK)
            machine.run(RECEIVE,HALT,["battle_receive_copy"],limit=25000)
            ring=bytes(machine.u.mem_read(RECEIVE_RING,COUNT*SIZE))
            want_ring=bytearray(b"\x73"*(COUNT*SIZE))
            want_ring[pos*SIZE:pos*SIZE+len(raw)]=raw
            require(ring==want_ring and machine.word(RECEIVE_WRITE_INDEX)==(pos+1)&3,
                "original receive mismatch")
            machine.reg_write("EDX",pos); machine.reg_write("EBX",0x12345678)
            machine.reg_write("ESP",STACK); machine.reg_write("EFLAGS",2)
            machine.run(CONSUMER,STOP,["battle_receive_consume"],limit=25000)
            copied=raw+b"\x6d"*(SIZE-len(raw))
            require(bytes(machine.u.mem_read(BUFFER,SIZE))==copied and
                machine.word(READ_INDEX)==(pos+1)&3 and machine.word(COPY_COUNT)==1 and
                machine.word(CURSOR)==0x1357,"actual ring-to-buffer mismatch")
            # Controlled in-process actor geometry; no original allocation.
            machine.u.mem_write(ACTORS,bytes(21*STRIDE))
            machine.u.mem_write(LINKS,bytes(21*STRIDE))
            for i in range(21):
                a=ACTORS+i*STRIDE; link=LINKS+i*STRIDE
                machine.put(a+8,1); machine.put(a+12,link); machine.put(a+0x64,1)
                for off in (0x60,0x64,0xb0): machine.put(link+off,0x12345678)
                for off in (0x11a,0x11f): machine.u.mem_write(link+off,b"\x7f")
                if i<20: machine.put(TABLE+4*i,a)
            before_actors=bytes(machine.u.mem_read(ACTORS,21*STRIDE))
            expected=bytearray(machine.u.mem_read(LINKS,21*STRIDE))
            def set_word(i,off,v): struct.pack_into("<I",expected,i*STRIDE+off,v)
            for i in range(20):
                for off in (0x60,0x64,0xb0): set_word(i,off,0)
                expected[i*STRIDE+0x11f]=0
            expected[actor*STRIDE+0x11a]=0
            set_word(20,0,1); set_word(20,0x58,0)
            set_word(20,0x108,ACTORS+actor*STRIDE)
            # Existing evidence does NOT establish the original prefix/cursor
            # or command register initialization; both remain explicit inputs.
            machine.put(CURSOR,3)
            value,end=parse_ref(copied,3)
            require(value==actor,"synthetic actor token")
            machine.u.mem_write(STACK,bytes(64))
            for reg,v in (("ESP",STACK),("EBP",CURRENT),("EDI",ord(k)),("EBX",0x12345678),
                          ("ESI",0x23456789),("EFLAGS",2)):
                machine.reg_write(reg,v)
            parser_entries.clear(); dispatch_entries.clear()
            machine.run(ENTRY,stop,["battle_command_preparation","state2_stream_parser"],limit=4000)
            require(parser_entries==[3] and machine.word(CURSOR)==end and
                    dispatch_entries==[selectors[ord(k)-2]] and machine.word(STACK+0x10)==actor,
                    "original parser/dispatch mismatch")
            require(bytes(machine.u.mem_read(ACTORS,21*STRIDE))==before_actors and
                bytes(machine.u.mem_read(LINKS,21*STRIDE))==expected,
                "original actor preparation mismatch")
            require(bytes(machine.u.mem_read(BUFFER,SIZE))==copied and
                machine.reg_read("ESP")==STACK and
                machine.reg_read("EDI")==ord(k) and machine.reg_read("EBP")==CURRENT,
                "buffer/stack/register mismatch")
            counts[k]+=1
            cases.append(dict(command=k,actor_index=actor,ring_slot=pos,
                parser_start=3,parser_end=end,classifier=dispatch_entries[0],target=stop,
                actor_preparation_exact=True,handler_executed=False))
    require(len(cases)==80 and all(v==20 for v in counts.values()),"case coverage")
    return dict(schema="stoneage.pet.tw10.command-dispatch-replay.r1",exe_sha256=sha(exe),
        first_table_targets=first,command_classifier=selectors,command_table_targets=command_targets,
        counts=dict(counts),cases=cases,original_receive_consume_parser_executed=True,
        original_command_table_jump_executed=True,controlled_command_register=True,
        controlled_parser_start=True,controlled_consumer_registers=True,synthetic_actor_records=True,
        original_handler_executed=False,full_dispatch_verified=False,real_packet_schema_verified=False,
        full_client_executed=False,npc_locked=True)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--archive",type=Path)
    g.add_argument("--source-dir",type=Path)
    p.add_argument("--write",type=Path,required=True)
    a=p.parse_args(); r=replay(load_inputs(a))
    a.write.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print("TW10_COMMAND_DISPATCH",len(r["cases"]),json.dumps(r["counts"],sort_keys=True))
    print("TW10_FIRST_TABLE",json.dumps(r["first_table_targets"]))
