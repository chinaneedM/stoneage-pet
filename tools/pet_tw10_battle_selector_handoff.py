"""Execute four original caller slices directly into the original SPR selector.

Inputs are controlled actor/register state, not a decoded network packet.
Same ESI object is passed by original PUSH/CALL, without substituting Python
selector arguments. Stop at the original CALL return address, before any
subsequent gameplay instruction. Compare against original records.
"""
import argparse
import json
from pathlib import Path
import struct

from pet_tw10_native_frame_replay import (Native, BASE, OBJ, STACK, load_inputs,
    parse_groups, source_metadata, pair, reference_call, require, sha)
from pet_tw10_battle_object_trace import trace

SLICES=(
    ("command:D",0x436738,0x43674f,1,0,0),
    ("state:2",0x43745f,0x437469,0,0,1),
    ("state:1",0x43abeb,0x43abfa,4,0,0),
    ("state:251",0x43b47e,0x43b48d,2,0,1),
)


def replay(data):
    exe=data["source/sa_3.exe"]
    static=trace(exe)
    require((static["reachable_instructions"],len(static["candidate_field_writes"]),
        len(static["reached_selector_calls"]))==(1342,17,10),"static witness differs")
    calls={c["va"]:c for c in static["reached_selector_calls"]}
    groups=parse_groups(data["source/data/spradrn_1.bin"],data["source/data/spr_1.bin"])
    meta=source_metadata(data["source/data/adrn_1.bin"],groups)
    machine=Native(exe,meta)
    records=groups[100297]["records"]
    ticks=[machine.normalize(r["duration"],len(r["frames"])) for r in records]
    machine.install_group(100297,records,ticks)
    results=[]
    current=[]
    def at_selector(u,address,size,_):
        if address==0x43c380:
            ret,obj,speed,once=struct.unpack("<IIII",u.mem_read(machine.reg_read("ESP"),16))
            current.append(dict(return_va=ret,object=obj,speed=speed,once=once,
                action=machine.word(obj+0x12c),direction=machine.word(obj+0x134),
                graphic=machine.word(obj+0x124),previous_action=machine.word(obj+0x130)))
    machine.u.hook_add(machine.uni.UC_HOOK_CODE,at_selector)
    for root,start,call,fixed_action,fixed_speed,once in SLICES:
        source=calls[call]
        require(root in source["entry_roots"] and
                source["unique_contiguous_predecessors"][0]["va"]==start,
                "original caller slice not independently reached")
        require(exe[call-BASE]==0xe8 and call+5+struct.unpack_from("<i",exe,call-BASE+1)[0]==0x43c380,
                "original CALL destination differs")
        # State 2 copies EBP into both action and speed argument. Exercise
        # valid original pairs 0,1,2,3,4,9,10, not unsupported action values.
        actions=(0,1,2,3,4,9,10) if root=="state:2" else (fixed_action,)
        for action in actions:
            speed=action if root=="state:2" else fixed_speed
            for d in range(8):
                machine.reset(100297,d,99)
                machine.reg_write("ESI",OBJ)
                machine.reg_write("EBX",0)
                machine.reg_write("EBP",action if root=="state:2" else 0)
                machine.reg_write("ESP",STACK)
                machine.put(OBJ+0x130,0x12345678)
                machine.sound=[];machine.helper=[];current.clear()
                machine.run(start,call+5,["battle_selector_handoff","selector"],limit=4000)
                require(len(current)==1,"original selector entry count")
                admitted=current[0]
                require((admitted["return_va"],admitted["object"],admitted["speed"],admitted["once"],
                    admitted["action"],admitted["direction"],admitted["graphic"])==
                    (call+5,OBJ,speed,once,action,d,100297),"caller/selector identity differs")
                if root=="command:D":
                    require(admitted["previous_action"]==0xffffffff,"D reset missing")
                index=pair(records,d,action)
                row=records[index]
                require((row["direction"],row["action"])==(d,action),"fallback not allowed in this probe")
                want=reference_call(dict(bitmap=7777,index=0,countdown=0,marker=0,x=0,y=0,
                    ret=0,sound=[],helper=[]),row["frames"],ticks[index],meta,speed,once)
                got=dict(bitmap=machine.word(OBJ+0x80),index=machine.word(OBJ+0x13c),
                    countdown=machine.word(OBJ+0x140),marker=machine.word(OBJ+0x14c),
                    x=machine.signed(OBJ+0x144),y=machine.signed(OBJ+0x148),
                    ret=machine.reg_read("EAX"),sound=machine.sound[:],helper=machine.helper[:])
                require(got==want,"original caller to first-frame reference mismatch "+str((root,d,action,got,want)))
                results.append(dict(root=root,start_va=start,call_va=call,return_va=call+5,
                    action=action,direction=d,speed=speed,once=once,sequence=index,
                    source_segment_sha256=row["sha256"],selector_entry=admitted,first_frame=got))
    require(len(results)==80,"case count")
    return dict(schema="stoneage.pet.tw10.battle-selector-handoff.r1",
        inputs={n:dict(bytes=len(b),sha256=sha(b)) for n,b in data.items()},
        cases=results,case_count=len(results),caller_slices=len(SLICES),
        same_object_passed_and_selected=True,original_call_executed=True,
        full_battle_state_executed=False,controlled_registers=True,
        packet_to_action_mapping_verified=False,native_wall_clock_verified=False,
        full_client_executed=False,same_deployment_recovered25=False,
        actual_audio_output=False,npc_locked=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--archive",type=Path)
    g.add_argument("--source-dir",type=Path)
    p.add_argument("--write",type=Path,required=True)
    args=p.parse_args()
    report=replay(load_inputs(args))
    args.write.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print("TW10_BATTLE_SELECTOR_HANDOFF",report["case_count"],report["caller_slices"])
