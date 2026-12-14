"""Actual D command, original object allocator and original helper return.

Only the two CRT calloc returns and a synthetic linked-list environment
are supplied. The actual allocator's initialization, insertion, helper and
D continuation run. No heap implementation or full game state is claimed.
"""
import argparse
import json
from pathlib import Path
import struct

from pet_tw10_native_frame_replay import load_inputs,require,sha
from pet_tw10_d_object_entry import replay as entry,ALLOCATOR,RETURN,DEFAULT_INPUTS
from pet_tw10_state2_object_init_replay import table_reference,ADJUST
from pet_tw10_reader_dispatch_join import CURSOR
from pet_tw10_battle_object_trace import BASE,walk

HEAP=0x4484c0
DEST=0x260000
LINK=0x270000
HEAD=0x280000
TAIL=0x280200
EXISTING=0x280400
HEAD_GLOBAL=0x46518c
TAIL_GLOBAL=0x465188
MASK=0xffffffff


def replay(data, *, continuation_probe=None, triples=DEFAULT_INPUTS, prepare_actor=None):
    exe=data["source/sa_3.exe"]
    graph=walk(exe,BASE,[ALLOCATOR],low=ALLOCATOR,high=0x401167,budget=128)
    require(graph[0x4010a8][3]==graph[0x4010dc][3]==HEAP,
        "independent original CRT call pins")
    targets,selectors=table_reference(exe)
    rows=[]
    def probe(m,row):
        first,second,amount=row["parsed"]
        actor=row["actor_pointer"]
        src_link=m.word(actor+12)
        kind=row["helper_kind"]
        caller_return=row["helper_call"]+5
        saved={k:m.reg_read(k) for k in ("ESI","EBP","EBX","EDI")}
        orig_sp=m.reg_read("ESP")
        cursor=m.word(CURSOR)
        for addr in (DEST,LINK,HEAD,TAIL,EXISTING):
            m.map(addr,0x200)
            m.u.mem_write(addr,bytes(0x200))
        m.put(HEAD_GLOBAL,HEAD)
        m.put(TAIL_GLOBAL,TAIL)
        # One existing higher-priority node, so the real allocator must
        # insert before it. Source list initialization is explicitly synthetic.
        m.put(HEAD+4,EXISTING)
        m.put(EXISTING,HEAD)
        m.put(EXISTING+4,TAIL)
        m.put(TAIL,EXISTING)
        m.put(TAIL+4,TAIL)
        m.u.mem_write(EXISTING+0x14,b"\x64")
        original_actor=bytes(m.u.mem_read(actor,0x200))
        original_link=bytes(m.u.mem_read(src_link,0x200))
        m.run(ALLOCATOR,HEAP,["battle_d_allocator"],limit=32)
        def heap_return(ret,size,pointer):
            sp=m.reg_read("ESP")
            require(struct.unpack("<III",m.u.mem_read(sp,12))==(ret,1,size),
                "actual CRT argument stack")
            # Only this external allocation result is controlled; no fake
            # original allocator return or original object field writes.
            m.reg_write("EAX",pointer)
            m.reg_write("ESP",sp+4)
        heap_return(0x4010ad,0x150,DEST)
        m.run(0x4010ad,HEAP,["battle_d_allocator"],limit=64)
        heap_return(0x4010e1,384,LINK)
        m.run(0x4010e1,RETURN,["battle_d_allocator"],limit=256)
        require(m.reg_read("EAX")==DEST and m.reg_read("ESP")==orig_sp+4 and
            all(m.reg_read(k)==v for k,v in saved.items()),"original allocator return")
        want=bytearray(0x200)
        def put(buf,off,val):
            struct.pack_into("<I",buf,off,val&MASK)
        for off,val in ((0,HEAD),(4,EXISTING),(12,LINK),(0x80,MASK),(0x20,0xfffffffe)):
            put(want,off,val)
        want[0x14]=74
        require(bytes(m.u.mem_read(DEST,0x200))==want and
            bytes(m.u.mem_read(LINK,0x200))==bytes(0x200),"allocated bytes differ")
        require(m.word(HEAD+4)==DEST and m.word(EXISTING)==DEST and
            m.word(EXISTING+4)==TAIL and m.word(TAIL)==EXISTING,
            "native list insertion mismatch")
        m.run(RETURN,caller_return,["state2_object_init"],limit=256)
        adjusted=targets[selectors[kind]]==ADJUST
        x=m.signed(actor+24);y=m.signed(actor+28)
        for off,val in ((8,0x4330c0),(24,x),(28,y-80 if adjusted else y-64),
                        (276,24),(132,2)):
            put(want,off,val)
        want[21]=89
        want_link=bytearray(0x200)
        put(want_link,292,kind)
        put(want_link,288,amount)
        require(bytes(m.u.mem_read(DEST,0x200))==want and
            bytes(m.u.mem_read(LINK,0x200))==want_link,"original helper bytes")
        require(m.reg_read("EAX")==DEST and m.reg_read("ESP")==orig_sp+20 and
            all(m.reg_read(k)==v for k,v in saved.items()) and m.word(CURSOR)==cursor,
            "helper returned to wrong D caller state")
        require(bytes(m.u.mem_read(actor,0x200))==original_actor and
            bytes(m.u.mem_read(src_link,0x200))==original_link,"helper source changed")
        # Continue the actual D return into a meaningful next branch,
        # stopping at sound/second-effect calls or common branch end.
        stop=0x43671b if (first,second)==(0,0) else 0x43675d if (first,second)==(1,0) else 0x436692
        m.run(caller_return,stop,["battle_d_handler_probe"],limit=256)
        expected=bytearray(original_actor)
        if (first,second)==(0,0):
            put(expected,0x64,struct.unpack_from("<I",original_actor,0x64)[0]-amount)
        elif (first,second)==(0,1):
            put(expected,0x64,min(struct.unpack_from("<i",original_actor,0x64)[0]+amount,
                struct.unpack_from("<i",original_actor,0x68)[0]))
        elif (first,second)==(1,0):
            put(expected,0x6c,max(0,struct.unpack_from("<i",original_actor,0x6c)[0]-amount))
        else:
            put(expected,0x6c,min(100,struct.unpack_from("<i",original_actor,0x6c)[0]+amount))
        require(bytes(m.u.mem_read(actor,0x200))==expected and
            bytes(m.u.mem_read(src_link,0x200))==original_link and m.word(CURSOR)==cursor,
            "original D numeric update mismatch")
        rows.append(dict(variant=row["variant"],actor_index=row["actor_index"],
            source_actor=actor,allocated_actor=DEST,allocated_link=LINK,helper_kind=kind,
            original_allocator_executed=True,controlled_crt_returns=2,
            original_link_insertion=True,original_helper_return=True,
            adjusted_y=adjusted,stop=stop,value_64=m.signed(actor+0x64),
            value_6c=m.signed(actor+0x6c),selector_executed=False))
        if continuation_probe is not None:
            continuation_probe(m,rows[-1])
    prior=entry(data,allocation_probe=probe,triples=triples,prepare_actor=prepare_actor)
    require(len(rows)==len(prior["cases"])==20*len(triples),"coverage")
    return dict(schema="stoneage.pet.tw10.d-allocator-join.r1",exe_sha256=sha(exe),
        cases=rows,original_allocator_executed=True,original_helper_executed=True,
        original_d_numeric_continuation_executed=True,crt_heap_execution=False,
        synthetic_list=True,synthetic_actors=True,selector_executed=False,
        native_wall_clock_verified=False,full_client_executed=False,npc_locked=True)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--archive",type=Path)
    g.add_argument("--source-dir",type=Path)
    p.add_argument("--write",type=Path,required=True)
    a=p.parse_args();r=replay(load_inputs(a))
    a.write.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print("TW10_D_ALLOCATOR_JOIN",len(r["cases"]))
    for row in r["cases"]:
        if row["actor_index"]==0:
            print("TW10_D_ALLOCATOR_BRANCH",json.dumps(row,sort_keys=True,separators=(",",":")))
