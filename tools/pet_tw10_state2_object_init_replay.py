"""TW10 object helper continuation after a controlled allocator return.

Execute the original post-call code, including its real indirect jump table.
The allocator itself is not executed or claimed restored. Verify every byte
of controlled source and destination records, return stack and registers.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct

from pet_tw10_native_frame_replay import Native,BASE,OBJ,STACK,HALT,load_inputs,require,sha
from pet_tw10_state2_helper_boundaries import replay as helpers

ENTRY=0x433590
CONT=0x43359d
TABLE=0x433620
MAP=0x433628
ADJUST=0x433612
PLAIN=0x43361b
SOURCE_LINK=0x250000
DEST=0x260000
DEST_LINK=0x270000
MASK=0xffffffff


def table_reference(exe):
    targets=struct.unpack_from("<II",exe,TABLE-BASE)
    selectors=list(exe[MAP-BASE:MAP-BASE+20])
    require(set(targets)=={ADJUST,PLAIN},"jump table target identity")
    require(len(selectors)==20 and set(selectors)<={0,1},"jump table classifier")
    return targets,selectors


def replay(data):
    exe=data["source/sa_3.exe"]
    graph=helpers(exe)
    row=next(x for x in graph["helpers"] if x["entry"]==ENTRY)
    require(row["reachable_instructions"]==37 and
            [x["callee"] for x in row["nested_calls"]]==[0x4010a0] and
            [x["va"] for x in row["unresolved_frontiers"]]==[0x43360b],
            "original helper graph changed")
    targets,selectors=table_reference(exe)
    machine=Native(exe,{})
    for addr in (SOURCE_LINK,DEST,DEST_LINK):
        machine.map(addr,0x1000)
    cases=[];counts=Counter();visited=[]
    def monitor(u,address,size,_):
        if address in (0x43360b,ADJUST,PLAIN):
            visited.append(address)
    machine.u.hook_add(machine.uni.UC_HOOK_CODE,monitor)
    saved={"ESI":0x12345678,"EBP":0x23456789,"EBX":0x3456789a,"EDI":0x456789ab}
    # 20 classifier inputs, two unsigned out-of-range inputs, three offsets,
    # two coordinate pairs. Repeat allocation failure for all offset/position pairs.
    inputs=[(True,k,dy,x,y) for k in (*range(20),20,MASK)
            for dy in (-48,0,48) for x,y in ((320,240),(-17,-81))]
    inputs += [(False,12,dy,x,y) for dy in (-48,0,48)
                for x,y in ((320,240),(-17,-81))]
    for allocated,kind,dy,x,y in inputs:
        for addr in (OBJ,SOURCE_LINK,DEST,DEST_LINK):
            machine.u.mem_write(addr,bytes(0x1000))
        machine.put(OBJ+12,SOURCE_LINK)
        machine.put(OBJ+24,x)
        machine.put(OBJ+28,y)
        machine.put(SOURCE_LINK+88,0x10203040)
        machine.put(DEST+12,DEST_LINK)
        before={addr:bytes(machine.u.mem_read(addr,0x1000))
                for addr in (OBJ,SOURCE_LINK,DEST,DEST_LINK)}
        expected={addr:bytearray(raw) for addr,raw in before.items()}
        def put(addr,off,value):
            struct.pack_into("<I",expected[addr],off,value&MASK)
        for reg,value in saved.items():
            machine.reg_write(reg,value)
        # Original entry pushed ESI, 384, 74 before allocator CALL. The
        # returned EAX is the only simulated allocator effect. Stack includes
        # original caller return and its three arguments in correct order.
        machine.u.mem_write(STACK,struct.pack("<IIIIIII",
            74,384,saved["ESI"],HALT,OBJ,kind,dy&MASK))
        machine.reg_write("ESP",STACK)
        machine.reg_write("EAX",DEST if allocated else 0)
        visited.clear()
        machine.run(CONT,HALT,["state2_object_init"],limit=500)
        require(machine.reg_read("ESP")==STACK+16 and
                all(machine.reg_read(reg)==value for reg,value in saved.items()),
                "original continuation stack or register mismatch")
        require(machine.reg_read("EAX")== (DEST if allocated else 0),
                "return pointer changed")
        if not allocated:
            reason="allocation_null"
            require(visited==[PLAIN],"null path entered object code")
        else:
            adjusted=kind>19 or targets[selectors[kind]]==ADJUST
            reason=("out_of_range" if kind>19 else
                    "table_adjust" if adjusted else "table_plain")
            want_vis=[] if kind>19 else [0x43360b]
            if adjusted:
                want_vis.append(ADJUST)
            want_vis.append(PLAIN)
            require(visited==want_vis,"actual dispatch differs")
            put(DEST,8,0x4330c0)
            expected[DEST][21]=89
            put(DEST,24,x)
            put(DEST,28,y-80 if adjusted else y+dy)
            put(DEST,276,24)
            put(DEST,132,2)
            put(DEST_LINK,292,kind)
            put(DEST_LINK,288,0x10203040)
        for addr,raw in expected.items():
            got=bytes(machine.u.mem_read(addr,len(raw)))
            if got!=raw:
                diffs=[(i,v,raw[i]) for i,v in enumerate(got) if v!=raw[i]]
                raise ValueError("object field mismatch "+str((reason,kind,dy,hex(addr),diffs[:24])))
        counts[reason]+=1
        cases.append(dict(allocated=allocated,kind=kind,dy=dy,x=x,y=y,path=reason,
            output_y=machine.signed(DEST+28) if allocated else None,
            visited=list(visited),source_unchanged=True,destination_exact=True,stack_balanced=True))
    require(len(cases)==138 and counts["allocation_null"]==6 and
            counts["out_of_range"]==12 and
            counts["table_plain"]+counts["table_adjust"]==120,
            "case count")
    return dict(schema="stoneage.pet.tw10.state2-object-init-replay.r1",
        exe_sha256=sha(exe),case_count=len(cases),counts=dict(counts),
        source_table_targets=list(targets),source_table_classification_count=20,
        cases=cases,original_continuation_executed=True,controlled_allocator_return=True,
        allocator_executed=False,full_state_executed=False,packet_to_action_mapping_verified=False,
        full_client_executed=False,same_deployment_recovered25=False,npc_locked=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--archive",type=Path)
    g.add_argument("--source-dir",type=Path)
    p.add_argument("--write",type=Path,required=True)
    args=p.parse_args()
    r=replay(load_inputs(args))
    args.write.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print("TW10_STATE2_OBJECT_INIT",r["case_count"],json.dumps(r["counts"],sort_keys=True))
