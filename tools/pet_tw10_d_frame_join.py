"""D numeric update -> second effect object -> original selector -> first SPR frame.

The first original allocation and update are retained. Second allocator
logic runs with two controlled CRT returns. Graphic and direction are
explicit fixture fields, not authenticated live pet identity. Actual
selector executes on the same D actor. Sound endpoint is intercepted.
"""
import argparse
import json
from pathlib import Path
import struct

from pet_tw10_native_frame_replay import (Native,load_inputs,require,sha,parse_groups,
    source_metadata,reference_call,pair,ADRN)
from pet_tw10_d_allocator_join import replay as allocator,HEAP,DEST,LINK,HEAD,EXISTING,TAIL
from pet_tw10_d_selector_entry import CALL,RECALC,RETURN,SELECTOR,SELECTOR_CALL,COUNTER
from pet_tw10_d_object_entry import ALLOCATOR
from pet_tw10_reader_dispatch_join import CURSOR
from pet_tw10_battle_object_trace import BASE,walk

EFFECT=0x2b0000
EFFECT_LINK=0x2c0000
EFFECT_CONT=0x433afc
GRAPHIC=100297
MASK=0xffffffff


def replay(data, *, audit=None):
    exe=data["source/sa_3.exe"]
    nodes=walk(exe,BASE,[RECALC],low=RECALC,high=0x433b3d,budget=64)
    require(nodes[0x433af7][3]==ALLOCATOR and 0x433b3c in nodes,
        "source second-effect graph pin")
    groups=parse_groups(data["source/data/spradrn_1.bin"],data["source/data/spr_1.bin"])
    records=groups[GRAPHIC]["records"]
    meta=source_metadata(data["source/data/adrn_1.bin"],{GRAPHIC:groups[GRAPHIC]})
    normalizer=Native(exe,{})
    ticks=[normalizer.normalize(r["duration"],len(r["frames"])) for r in records]
    rows=[]
    def install(m):
        for addr,raw in meta.items():
            p=ADRN+addr*80;m.map(p,80);m.u.mem_write(p,raw)
        m.install_group(GRAPHIC,records,ticks)
        m.map(COUNTER,4);m.put(COUNTER,5)

    def prepare(m,slot):
        install(m)
        return audit.prepare(m,slot,GRAPHIC,records,ticks,meta)

    def probe(m,row):
        if audit is None and row["variant"] not in ("d_0_0_0","d_0_0_16"):
            return
        actor=row["source_actor"]; actor_link=m.word(actor+12)
        sp=m.reg_read("ESP"); cursor=m.word(CURSOR)
        value=m.signed(actor+0x64);direction=row["actor_index"]%8
        require(row["stop"]==m.reg_read("EIP")==CALL and m.word(sp)==actor and m.reg_read("EBX")==0,
            "same D actor and original call boundary")
        if audit is None:
            # Preserve the R1 late fixture and its accepted receipt exactly.
            for off,v in ((0x80,7777),(0x124,GRAPHIC),(0x128,0),(0x134,direction)):
                m.put(actor+off,v)
            install(m)
        else:
            audit.check_numeric(m,row,COUNTER)
        for addr in (EFFECT,EFFECT_LINK):
            m.map(addr,0x200);m.u.mem_write(addr,bytes(0x200))
        source_before=bytes(m.u.mem_read(actor,0x200))
        link_before=bytes(m.u.mem_read(actor_link,0x200))
        first_before=bytearray(m.u.mem_read(DEST,0x200))
        first_link_before=bytes(m.u.mem_read(LINK,0x200))
        m.run(CALL,ALLOCATOR,["battle_d_handler_probe","battle_d_recalc"],limit=32)
        alloc_sp=m.reg_read("ESP")
        require(struct.unpack("<III",m.u.mem_read(alloc_sp,12))==(EFFECT_CONT,73,384),
            "original second allocator call")
        m.run(ALLOCATOR,HEAP,["battle_d_allocator"],limit=32)
        def supply(ret,size,pointer):
            p=m.reg_read("ESP")
            require(struct.unpack("<III",m.u.mem_read(p,12))==(ret,1,size),
                "second allocation external argument")
            m.reg_write("EAX",pointer);m.reg_write("ESP",p+4)
        supply(0x4010ad,0x150,EFFECT)
        m.run(0x4010ad,HEAP,["battle_d_allocator"],limit=64)
        supply(0x4010e1,384,EFFECT_LINK)
        m.run(0x4010e1,EFFECT_CONT,["battle_d_allocator"],limit=256)
        require(m.reg_read("EAX")==EFFECT and m.reg_read("ESP")==alloc_sp+4,
            "second actual allocator return")
        m.run(EFFECT_CONT,RETURN,["battle_d_recalc"],limit=128)
        require(m.reg_read("ESP")==sp and m.reg_read("ESI")==actor and m.word(CURSOR)==cursor,
            "original second helper return")
        require(bytes(m.u.mem_read(actor,0x200))==source_before and
            bytes(m.u.mem_read(actor_link,0x200))==link_before,"effect mutated source actor")
        def put(buf,off,v):
            struct.pack_into("<I",buf,off,v&MASK)
        expected=bytearray(0x200);expected_link=bytearray(0x200)
        for off,v in ((0,HEAD),(4,DEST),(8,0x433870),(12,EFFECT_LINK),
            (24,m.signed(actor+24)),(28,m.signed(actor+28)-32),
            (0x20,0xfffffffe),(0x80,MASK),(0x124,25510)):
            put(expected,off,v)
        expected[0x14]=73;expected[21]=88
        expected_link[1]=8;expected_link[282]=8
        require(bytes(m.u.mem_read(EFFECT,0x200))==expected and
            bytes(m.u.mem_read(EFFECT_LINK,0x200))==expected_link,"second effect bytes")
        put(first_before,0,EFFECT)
        require(bytes(m.u.mem_read(DEST,0x200))==first_before and
            bytes(m.u.mem_read(LINK,0x200))==first_link_before and
            m.word(HEAD+4)==EFFECT and m.word(EXISTING)==DEST and m.word(TAIL)==EXISTING,
            "two effects list and first effect preserved")
        if audit is not None:
            audit.guard_effects(m,(HEAD,TAIL,EXISTING,DEST,LINK,EFFECT,EFFECT_LINK))
        m.run(RETURN,SELECTOR,["battle_d_handler_probe"],limit=128)
        ret,obj,speed,once=struct.unpack("<IIII",m.u.mem_read(m.reg_read("ESP"),16))
        require((ret,obj,speed,once)==(SELECTOR_CALL+5,actor,0,0) and
            m.word(actor+0x12c)==1 and m.word(actor+0x130)==MASK and
            m.signed(actor+0x64)==max(0,value) and m.word(COUNTER)==5+(value<=0),
            "D original clamp/counter/selector entry")
        index=pair(records,direction,1);record=records[index]
        require((record["direction"],record["action"])==(direction,1),"source exact pair")
        expected_frame=reference_call(dict(bitmap=7777,index=0,countdown=0,marker=0,
            x=0,y=0,ret=0,sound=[],helper=[]),record["frames"],ticks[index],meta,0,0)
        for event in expected_frame["sound"]:
            event[1]=m.signed(actor+24);event[2]=m.signed(actor+28)
        if audit is not None:
            audit.check_entry(m,actor,SELECTOR)
        actual=m.selector_from_stack(actor,ret)
        require(actual==expected_frame,"original first frame "+str((row["variant"],direction,actual,expected_frame)))
        require(m.word(actor+12)==actor_link and m.word(CURSOR)==cursor and
            m.signed(actor+0x64)==max(0,value) and m.word(COUNTER)==5+(value<=0),
            "source identity after original selector")
        rows.append(dict(variant=row["variant"],actor_index=row["actor_index"],actor=actor,
            graphic=GRAPHIC,direction=direction,action=1,first_effect=DEST,second_effect=EFFECT,
            second_effect_graphic=25510,original_selector_return=ret,
            source_segment_sha256=record["sha256"],first_frame=actual,
            value_before_clamp=value,value_after_clamp=m.signed(actor+0x64),
            counter=m.word(COUNTER),controlled_crt_returns_total=4,
            controlled_graphic_direction=True,original_selector_executed=True))
        if audit is not None:
            audit.check_return(m,rows[-1])
    if audit is not None:
        prior=allocator(data,continuation_probe=probe,triples=((0,0,0),(0,0,1),(0,0,16)),
                        prepare_actor=prepare)
        require(len(rows)==len(prior["cases"])==60,"D boundary coverage")
        return rows
    prior=allocator(data,continuation_probe=probe)
    require(len(rows)==40 and len(prior["cases"])==160,"D joined frame coverage")
    return dict(schema="stoneage.pet.tw10.d-frame-join.r1",exe_sha256=sha(exe),
        cases=rows,original_d_to_first_frame_executed=True,source_graphic_direction_controlled=True,
        controlled_crt_returns=True,synthetic_list=True,synthetic_actors=True,
        native_wall_clock_verified=False,actual_audio_output=False,full_client_executed=False,npc_locked=True)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--archive",type=Path)
    g.add_argument("--source-dir",type=Path)
    p.add_argument("--write",type=Path,required=True)
    a=p.parse_args();r=replay(load_inputs(a))
    a.write.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print("TW10_D_FRAME_JOIN",len(r["cases"]))
    for row in r["cases"]:
        if row["actor_index"]<8:
            print("TW10_D_FRAME_CASE",json.dumps(row,sort_keys=True,separators=(",",":")))
