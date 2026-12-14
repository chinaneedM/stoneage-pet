"""TW10 original reader-to-command dispatch join.

The original reader derives EDI and numeric parser cursor from copied bytes.
Initial reader cursor zero, actor records and outer table selector are controlled.
Execution stops at command entry; no live packet schema is claimed.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct

from pet_tw10_native_frame_replay import Native, BASE, STACK, HALT, load_inputs, require, sha
from pet_tw10_battle_selector_source import native_tables
from pet_tw10_dispatch_layout import (TABLE, ACTORS, LINKS, STRIDE, CURRENT, CURRENT_LINK,
    FIRST_TABLE, COMMAND_TABLE, CLASSIFIER)
from pet_tw10_allocator_receive_bridge import RECEIVE, RECEIVE_RING, RECEIVE_WRITE_INDEX, BUFFER, CURSOR
from pet_tw10_receive_ring_replay import SOURCE, SIZE, COUNT, CONSUMER, REGS
from pet_tw10_receive_consumer_parser import READ_INDEX, COPY_COUNT, COPY_FLAG, STOP
from pet_tw10_state2_real_stream_parser import parse_ref, PARSER

ENTRY=0x4362cd
READER=0x4362f0
PARSER_CALL=0x436410

def replay(data, *, d_probe=None, d_suffix=None, prepare_actor=None):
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
    parser_entries=[]; dispatch_entries=[]; reader_entries=[]; first_entries=[]
    def monitor(u,address,size,_):
        if address==READER:
            reader_entries.append(machine.word(CURSOR))
        if address==0x4362e9:
            first_entries.append(machine.reg_read("EAX"))
        if address==PARSER:
            parser_entries.append(machine.word(CURSOR))
        if address==0x4364fb:
            dispatch_entries.append(machine.reg_read("ECX"))
    machine.u.hook_add(machine.uni.UC_HOOK_CODE,monitor)
    cases=[]; counts=Counter()
    for k,stop in sorted(pins.items()):
        for actor in range(20):
            suffix=d_suffix if k=="D" and d_suffix is not None else b" 10\0"
            require(suffix.endswith(b"\0") and b"\0" not in suffix[:-1],"synthetic suffix bounds")
            raw=b"B"+k.encode()+b" "+format(actor,"X").encode()+suffix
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
            # Optional fixture completes the actor before any command reader,
            # parser or D handler. The full dispatch checks below still apply.
            prefix = None
            if k=="D" and prepare_actor is not None:
                prefix = prepare_actor(machine,actor)
            before_actors=bytes(machine.u.mem_read(ACTORS,21*STRIDE))
            expected=bytearray(machine.u.mem_read(LINKS,21*STRIDE))
            def set_word(i,off,v): struct.pack_into("<I",expected,i*STRIDE+off,v)
            for i in range(20):
                for off in (0x60,0x64,0xb0): set_word(i,off,0)
                expected[i*STRIDE+0x11f]=0
            expected[actor*STRIDE+0x11a]=0
            set_word(20,0,1); set_word(20,0x58,0)
            set_word(20,0x108,ACTORS+actor*STRIDE)
            # Initial reader cursor and outer state selector remain explicit.
            # Do NOT supply the parsed command or numeric parser start.
            machine.put(CURSOR,0)
            value,end=parse_ref(copied,2)
            require(value==actor,"synthetic actor token")
            if prefix is None:
                machine.u.mem_write(STACK,bytes(64))
                for reg,v in (("ESP",STACK),("EBP",CURRENT),("EDI",0xdeadbeef),("EAX",0),("EBX",0x12345678),
                              ("ESI",0x23456789),("EFLAGS",2)):
                    machine.reg_write(reg,v)
            else:
                # The callback establishes EBP, ESP and the low selector byte.
                # No synthetic dispatch registers may replace its outputs.
                prefix(machine)
                require(machine.reg_read("EIP")==ENTRY and machine.reg_read("EBP")==CURRENT and
                        machine.reg_read("ESP")==STACK and machine.reg_read("EAX") & 255 == 0 and
                        machine.word(CURSOR)==0, "callback did not reach reader setup")
            parser_entries.clear(); dispatch_entries.clear(); reader_entries.clear(); first_entries.clear()
            machine.run(ENTRY,stop,["battle_first_table_and_reader","battle_first_command_helper",
                "battle_command_preparation","state2_stream_parser"],limit=4000)
            require(first_entries==[0] and reader_entries==[0] and parser_entries==[2] and machine.word(CURSOR)==end and
                    dispatch_entries==[selectors[ord(k)-2]] and machine.word(STACK+0x10)==actor,
                    "original parser/dispatch mismatch")
            require(bytes(machine.u.mem_read(ACTORS,21*STRIDE))==before_actors and
                bytes(machine.u.mem_read(LINKS,21*STRIDE))==expected,
                "original actor preparation mismatch")
            require(bytes(machine.u.mem_read(BUFFER,SIZE))==copied and
                machine.reg_read("ESP")==STACK and
                machine.reg_read("EDI")==ord(k) and machine.reg_read("EBP")==CURRENT,
                "buffer/stack/register mismatch")
            if k=="D" and d_probe is not None:
                d_probe(machine,actor,stop)
            counts[k]+=1
            cases.append(dict(command=k,actor_index=actor,ring_slot=pos,
                initial_reader_cursor=0,parser_start=parser_entries[0],parser_end=end,classifier=dispatch_entries[0],target=stop,
                actor_preparation_exact=True,handler_executed=False))
    require(len(cases)==80 and all(v==20 for v in counts.values()),"case coverage")
    boundary_rows=reader_boundaries(machine)
    return dict(schema="stoneage.pet.tw10.reader-dispatch-join.r1",exe_sha256=sha(exe),
        first_table_targets=first,command_classifier=selectors,command_table_targets=command_targets,
        counts=dict(counts),cases=cases,reader_boundary_cases=boundary_rows,
        original_receive_consume_parser_executed=True,original_first_table_jump_executed=True,
        original_reader_executed=True,original_command_table_jump_executed=True,
        controlled_command_register=False,controlled_parser_start=False,
        controlled_initial_reader_cursor=True,controlled_outer_state_selector=True,
        controlled_consumer_registers=True,synthetic_actor_records=True,
        original_handler_executed=False,full_dispatch_verified=False,real_packet_schema_verified=False,
        full_client_executed=False,npc_locked=True)


def reader_boundaries(machine):
    # At actual first-reader callsite, all byte values after B; no-marker
    # alternatives and shifted starts. Stop BEFORE K or numeric handlers.
    rows=[]
    inputs=[(b"Q B"+bytes([v])+b" 1\0",0,v,4) for v in range(256)]
    inputs += [(b"\0",0,255,1),(b"xyz\0",0,255,4),
        (b"noise B",6,0,8),(b"BH BI 1\0",2,ord("I"),5)]
    for raw,start,byte,end in inputs:
        payload=raw+b"\0"*(SIZE-len(raw))
        machine.u.mem_write(BUFFER,payload)
        machine.put(CURSOR,start)
        machine.u.mem_write(CURRENT,bytes(STRIDE))
        machine.u.mem_write(CURRENT_LINK,bytes(STRIDE))
        machine.put(CURRENT+12,CURRENT_LINK)
        machine.put(CURRENT_LINK,0x12345678)
        machine.u.mem_write(STACK,bytes(64))
        for reg,val in (("ESP",STACK),("EBP",CURRENT),("EDI",0xdeadbeef),
                        ("EAX",0x11223344),("EBX",0x12345678),("EFLAGS",2)):
            machine.reg_write(reg,val)
        signed=byte if byte<128 else byte-256
        stop=0x436ee9 if byte==255 else 0x43631b if byte==75 else PARSER_CALL
        machine.run(READER,stop,["battle_first_table_and_reader",
            "battle_first_command_helper"],limit=4000)
        require(machine.reg_read("EDI")==signed&0xffffffff,"signed command mismatch")
        require(machine.word(CURSOR)==(0 if byte==255 else end),"caller cursor mismatch")
        # 436300..436303 is a three-byte MOV [EAX],imm8; preserve
        # the adjacent three bytes, rather than treating state as a dword.
        from capstone import Cs, CS_ARCH_X86, CS_MODE_32
        md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
        ins=next(md.disasm(bytes(machine.u.mem_read(0x436300,3)),0x436300))
        require(ins.size==3 and ins.mnemonic=="mov" and ins.operands[0].size==1
            and ins.operands[1].imm==4,"source state write width")
        want=bytearray(STRIDE)
        struct.pack_into("<I",want,0,0x12345678)
        if byte==255: want[0]=4
        actual=bytes(machine.u.mem_read(CURRENT_LINK,STRIDE))
        require(actual==want,"end marker state mismatch "+str((raw.hex(),start,byte,actual[:4].hex(),want[:4].hex())))
        require(bytes(machine.u.mem_read(BUFFER,SIZE))==payload and
            machine.reg_read("ESP")==STACK,"reader input or stack changed")
        rows.append(dict(input_hex=raw.hex(),start=start,command_byte=byte,
            reader_end=end,cursor_after_caller=machine.word(CURSOR),stop=stop,
            caller_state=machine.word(CURRENT_LINK)))
    require(len(rows)==260,"reader byte coverage")
    return rows


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--archive",type=Path)
    g.add_argument("--source-dir",type=Path)
    p.add_argument("--write",type=Path,required=True)
    a=p.parse_args(); r=replay(load_inputs(a))
    a.write.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print("TW10_READER_DISPATCH_JOIN",len(r["cases"]),json.dumps(r["counts"],sort_keys=True))
    print("TW10_READER_BOUNDARIES",len(r["reader_boundary_cases"]))
    print("TW10_FIRST_TABLE",json.dumps(r["first_table_targets"]))
