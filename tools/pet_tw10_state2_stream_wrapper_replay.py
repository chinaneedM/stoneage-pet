"""Original state-2 stream look-ahead wrapper and downstream parser trace.

Execute the authentic wrapper up to each actual parser CALL boundary.
Supply controlled parser results and cursor changes only at that boundary;
resume the original return address. The parser itself is NOT executed.
Independently trace its direct original instructions for the next source task.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct

from pet_tw10_native_frame_replay import Native,STACK,HALT,load_inputs,require,sha
from pet_tw10_battle_object_trace import BASE,walk
from pet_tw10_state2_helper_boundaries import replay as helpers,executable_sections,summarize_helper

ENTRY=0x43b700
PARSER=0x435f30
CURSOR=0x17f6f98
FIRST_RET=0x43b70c
SECOND_RET=0x43b727
MASK=0xffffffff
SPECIAL=(MASK,255)
FIRST_VALUES=(MASK,255,0,1,256,0x7fffffff,0x80000000)
SECOND_VALUES=(0,16,255,MASK)
SAVED_CURSORS=(0,0x1234,MASK)


def parser_trace(exe):
    sections=executable_sections(exe)
    match=[s for s in sections if s["low"]<=PARSER<s["high"]]
    require(len(match)==1,"parser outside admitted executable section")
    bounds=match[0]
    nodes=walk(exe,BASE,[PARSER],low=bounds["low"],high=bounds["high"],budget=12000)
    r=summarize_helper(nodes,PARSER,bounds["low"],bounds["high"])
    r["section"]=bounds["name"]
    return r


def replay(data):
    exe=data["source/sa_3.exe"]
    graph=helpers(exe)
    original=next(x for x in graph["helpers"] if x["entry"]==ENTRY)
    require(original["reachable_instructions"]==15 and not original["unresolved_frontiers"]
        and [(r["va"],r["callee"]) for r in original["nested_calls"]]==
        [(0x43b707,PARSER),(0x43b722,PARSER)],"original wrapper graph differs")
    parser=parser_trace(exe)
    machine=Native(exe,{})
    machine.map(CURSOR,4)
    saved={"ESI":0x12345678,"EBP":0x23456789,"EBX":0x3456789a,"EDI":0x456789ab}
    counts=Counter();cases=[]
    window=["state2_stream_wrapper"]
    for cursor in SAVED_CURSORS:
        for first in FIRST_VALUES:
            for second in ((None,) if first in SPECIAL else SECOND_VALUES):
                for reg,value in saved.items():
                    machine.reg_write(reg,value)
                machine.put(CURSOR,cursor)
                machine.put(STACK,HALT)
                machine.reg_write("ESP",STACK)
                machine.run(ENTRY,PARSER,window,limit=100)
                # The actual wrapper loaded and saved the old cursor and
                # pushed the original ESI and original parser return.
                require(machine.reg_read("ESI")==cursor and
                    machine.reg_read("ESP")==STACK-8 and
                    machine.word(STACK-8)==FIRST_RET and
                    machine.word(STACK-4)==saved["ESI"],"first parser call boundary")
                # Explicitly simulate only the unimplemented parser return.
                after_first=(cursor+3)&MASK
                machine.put(CURSOR,after_first)
                machine.reg_write("EAX",first)
                machine.reg_write("ESP",STACK-4)
                if second is None:
                    machine.run(FIRST_RET,HALT,window,limit=100)
                    reason="first_minus_one" if first==MASK else "first_255"
                    result=0
                    calls=1
                else:
                    machine.run(FIRST_RET,PARSER,window,limit=100)
                    require(machine.reg_read("ESI")==cursor and
                        machine.reg_read("ESP")==STACK-8 and
                        machine.word(STACK-8)==SECOND_RET and
                        machine.word(CURSOR)==after_first,"second parser call boundary")
                    machine.put(CURSOR,(after_first+7)&MASK)
                    machine.reg_write("EAX",second)
                    machine.reg_write("ESP",STACK-4)
                    machine.run(SECOND_RET,HALT,window,limit=100)
                    reason="second_value"
                    result=second
                    calls=2
                require(machine.word(CURSOR)==cursor and
                    machine.reg_read("EAX")==result and
                    machine.reg_read("ESP")==STACK+4 and
                    all(machine.reg_read(k)==v for k,v in saved.items()),
                    "wrapper return/cursor/stack differs")
                counts[reason]+=1
                cases.append(dict(cursor=cursor,first_controlled_result=first,
                    second_controlled_result=second,return_value=result,calls=calls,
                    cursor_restored=True,stack_balanced=True,registers_preserved=True))
    require(len(cases)==66 and counts=={"first_minus_one":3,"first_255":3,"second_value":60},
            "wrapper case coverage")
    return dict(schema="stoneage.pet.tw10.state2-stream-wrapper.r1",
        exe_sha256=sha(exe),case_count=len(cases),counts=dict(counts),cases=cases,
        downstream_parser_static=parser,original_wrapper_executed=True,
        controlled_parser_returns=True,original_parser_executed=False,
        packet_to_action_mapping_verified=False,full_state_executed=False,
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
    print("TW10_STATE2_STREAM_WRAPPER",r["case_count"],json.dumps(r["counts"],sort_keys=True))
    q=r["downstream_parser_static"]
    print("TW10_STATE2_PARSER_SUMMARY",json.dumps({k:q[k] for k in
        ("entry","reachable_instructions","nested_calls","returns","unresolved_frontiers")},
        sort_keys=True,separators=(",",":")))
    for row in q["direct_graph"][:100]:
        print("TW10_STATE2_PARSER_NODE",json.dumps(row,sort_keys=True,separators=(",",":")))
