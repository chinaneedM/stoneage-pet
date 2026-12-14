"""Bounded original state-2 no-helper path with actual selector invocation.

Start at the real state-dispatch target, not the earlier controlled EBP caller
slice. Vary linked-record counter, flag and target state. Stop before helper
branch or target-state >=250 branch; neither is executed nor stubbed.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct

from pet_tw10_native_frame_replay import (Native,OBJ,STACK,load_inputs,parse_groups,
    source_metadata,pair,reference_call,require,sha)
from pet_tw10_state2_action_source import replay as static_replay

ENTRY=0x43732e
CALL=0x437469
LINK=0x210000
TARGET=0x220000
TARGET_LINK=0x230000
STOPS={"counter":0x43b4b8,"helper":0x43735b,"target_state":0x437428,
       "selector_return":CALL+5}


def replay(data):
    exe=data["source/sa_3.exe"]
    static=static_replay(exe)
    require((static["state_reachable_instructions"],static["reverse_reachable_instructions"],
             len(static["argument_uses"]),len(static["branch_conditions"]))==(422,76,4,7),
            "state 2 static source differs")
    groups=parse_groups(data["source/data/spradrn_1.bin"],data["source/data/spr_1.bin"])
    meta=source_metadata(data["source/data/adrn_1.bin"],groups)
    machine=Native(exe,meta)
    records=groups[100297]["records"]
    ticks=[machine.normalize(r["duration"],len(r["frames"])) for r in records]
    machine.install_group(100297,records,ticks)
    for addr in (LINK,TARGET,TARGET_LINK):
        machine.map(addr,0x1000)
    entries=[]
    def at_selector(u,address,size,_):
        if address==0x43c380:
            ret,obj,speed,once=struct.unpack("<IIII",u.mem_read(machine.reg_read("ESP"),16))
            entries.append(dict(return_va=ret,object=obj,speed=speed,once=once,
                action=machine.word(obj+0x12c),direction=machine.word(obj+0x134),
                graphic=machine.word(obj+0x124)))
    machine.u.hook_add(machine.uni.UC_HOOK_CODE,at_selector)
    cases=[]; counts=Counter()
    for counter in (0,1,2,255):
        for flag in (0,1):
            for state in (0,249,250,251):
                for direction in range(8):
                    machine.reset(100297,direction,99)
                    for addr in (LINK,TARGET,TARGET_LINK):
                        machine.u.mem_write(addr,bytes(0x1000))
                    machine.put(OBJ+12,LINK)
                    machine.put(LINK+4,TARGET)
                    machine.put(TARGET+12,TARGET_LINK)
                    machine.put(TARGET_LINK,state)
                    machine.u.mem_write(LINK+92,bytes([counter]))
                    machine.u.mem_write(LINK+282,bytes([flag]))
                    machine.put(OBJ+0x130,0x12345678)
                    for reg,val in (("EAX",LINK),("ESI",OBJ),("EDI",0),
                                    ("EBP",0x12345678),("ECX",0),("ESP",STACK)):
                        machine.reg_write(reg,val)
                    machine.sound=[];machine.helper=[];entries.clear()
                    reason=("counter" if counter>=2 else "helper" if flag==0
                            else "target_state" if state>=250 else "selector_return")
                    machine.run(ENTRY,STOPS[reason],["state2_no_helper","selector"],limit=4000)
                    require(machine.reg_read("EBP")==0,"state 2 failed to clear incoming EBP")
                    remaining=machine.u.mem_read(LINK+92,1)[0]
                    require(remaining==max(0,counter-1),"counter transition differs")
                    result=dict(counter=counter,flag=flag,target_state=state,direction=direction,
                        stop_reason=reason,stop_va=STOPS[reason],counter_after=remaining,ebp_after=0)
                    if reason=="selector_return":
                        require(entries==[dict(return_va=CALL+5,object=OBJ,speed=0,once=1,
                                action=0,direction=direction,graphic=100297)],"natural zero selector entry differs")
                        index=pair(records,direction,0);row=records[index]
                        require((row["direction"],row["action"])==(direction,0),"fallback not allowed")
                        want=reference_call(dict(bitmap=7777,index=0,countdown=0,marker=0,
                            x=0,y=0,ret=0,sound=[],helper=[]),row["frames"],ticks[index],meta,0,1)
                        got=dict(bitmap=machine.word(OBJ+0x80),index=machine.word(OBJ+0x13c),
                            countdown=machine.word(OBJ+0x140),marker=machine.word(OBJ+0x14c),
                            x=machine.signed(OBJ+0x144),y=machine.signed(OBJ+0x148),
                            ret=machine.reg_read("EAX"),sound=machine.sound[:],helper=machine.helper[:])
                        require(got==want,"state 2 natural zero frame mismatch "+str((counter,flag,state,direction)))
                        result.update(selector_entry=entries[0],first_frame=got,
                                      sequence=index,source_segment_sha256=row["sha256"])
                    else:
                        require(not entries and machine.word(OBJ+0x12c)==99
                                and machine.word(OBJ+0x80)==7777,
                                "nonadmitted branch unexpectedly called selector")
                    counts[reason]+=1;cases.append(result)
    require(len(cases)==256 and counts=={"counter":128,"helper":64,"target_state":32,
                "selector_return":32},"state 2 gate matrix differs")
    return dict(schema="stoneage.pet.tw10.state2-no-helper-replay.r1",
        inputs={n:dict(bytes=len(b),sha256=sha(b)) for n,b in data.items()},
        counts=dict(counts),cases=cases,original_state_entry_executed=True,
        natural_zero_on_admitted_no_helper_path=True,helper_calls_executed=False,
        target_state_ge250_branch_executed=False,controlled_actor_memory=True,
        full_client_executed=False,packet_to_action_mapping_verified=False,
        native_wall_clock_verified=False,same_deployment_recovered25=False,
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
    print("TW10_STATE2_NO_HELPER_REPLAY",len(r["cases"]),json.dumps(r["counts"],sort_keys=True))
