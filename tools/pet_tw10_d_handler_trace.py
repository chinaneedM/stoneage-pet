"""Trace original D command from decoded input toward its proven selector call.

Separate static corridor, actual instruction execution and stopped boundaries.
No synthesized call results, unknown global data, or packet meaning.
"""
import argparse
from collections import Counter,deque
import json
from pathlib import Path

from pet_tw10_native_frame_replay import BASE,load_inputs,require,sha
from pet_tw10_battle_object_trace import walk,describe
from pet_tw10_battle_selector_source import native_tables
from pet_tw10_state2_helper_boundaries import summarize_helper
from pet_tw10_reader_dispatch_join import replay as join,CURSOR,CURRENT,CURRENT_LINK,ACTORS,STRIDE,PARSER,BUFFER,SIZE,parse_ref

ENTRY=0x436607
CALL=0x43674f
END=0x436754
SELECTOR=0x43c380
REGS=("EAX","EBX","ECX","EDX","ESI","EDI","EBP","ESP","EFLAGS")


def replay(data, *, extra_variants=(), boundary_probe=None, prepare_actor=None, log_inputs=False):
    exe=data["source/sa_3.exe"]
    require(native_tables(exe)["command_dispatch_va"]["D"]==ENTRY,"original D entry")
    nodes=walk(exe,BASE,[ENTRY],low=ENTRY,high=END,budget=2048)
    require(CALL in nodes and nodes[CALL][3]==SELECTOR,"source D to selector call")
    # Reverse reachability through exact decoded direct edges. This is not
    # proof that arbitrary branch conditions can jointly be satisfied.
    corridor={CALL}
    changed=True
    while changed:
        add={a for a,(_,succ,_,_) in nodes.items() if set(succ)&corridor}
        changed=bool(add-corridor)
        corridor.update(add)
    require(ENTRY in corridor,"no bounded direct corridor")
    graph=summarize_helper(nodes,ENTRY,ENTRY,END)
    graph["selector_corridor"]=sorted(corridor)
    graph["corridor_calls"]=[r for r in graph["nested_calls"] if r["va"] in corridor]
    graph["corridor_branches"]=[r for r in graph["branch_conditions"] if r["va"] in corridor]
    probes=[]
    variant="short"
    print("TW10_D_CORRIDOR_STATIC",len(corridor),json.dumps(graph["corridor_calls"],sort_keys=True,separators=(",",":")))
    def probe(machine,actor,entry):
        require(entry==ENTRY and machine.reg_read("EIP")==ENTRY,
            "probe did not start at actual decoded D")
        steps=[]; reason=None
        # Continue the exact emulator state, without resetting registers or
        # fields. Only the previously verified numeric parser call is admitted.
        for _ in range(512):
            pc=machine.reg_read("EIP")
            if pc==CALL:
                reason="selector_call_boundary";break
            if pc not in nodes:
                reason="outside_bounded_graph";break
            ins,succ,frontier,callee=nodes[pc]
            if frontier=="indirect_branch" or frontier=="indirect_call":
                reason="indirect_boundary";break
            if frontier=="return_or_stop":
                reason="return_boundary";break
            if callee is not None and callee!=PARSER:
                reason="unresolved_call_boundary";break
            regs={k:machine.reg_read(k) for k in REGS}
            before=machine.word(CURSOR)
            row=dict(va=pc,registers_before=regs,cursor_before=before,
                     original_parser_call=callee==PARSER)
            machine.allowed={"battle_d_handler_probe"}
            machine.stop=None
            try:
                if callee==PARSER:
                    # A previous original parser can consume the NUL and
                    # leave the cursor in the deliberately non-NUL copy guard.
                    # Do not silently extend the packet or let it scan the guard.
                    payload=bytes(machine.u.mem_read(BUFFER,SIZE))
                    terminal=payload.find(b"\0")
                    require(terminal>=0,"controlled terminator missing")
                    row["terminator"]=terminal
                    if before>terminal:
                        row.update(instruction_completed=False,
                            parser_input_beyond_terminator=True)
                        steps.append(row);reason="parser_input_exhausted";break
                    want,end=parse_ref(payload[:terminal+1],before)
                    # Execute actual CALL and RET within one emulator run,
                    # rather than restarting a count-limited emulation mid-call.
                    if log_inputs:
                        print("TW10_D_PARSER_INPUT",variant,actor,hex(pc),before,terminal,want,end)
                    machine.run(pc,succ[0],["battle_d_handler_probe","state2_stream_parser"],limit=4000)
                    require(machine.reg_read("EAX")==want and machine.word(CURSOR)==end and
                        machine.reg_read("ESP")==regs["ESP"],f"D parser/reference/stack mismatch {variant} slot={actor} pc={pc:#x} "
                        f"start={before} terminal={terminal} expected={want} end={end}")
                    row.update(parser_value=want,parser_expected_end=end)
                else:
                    machine.u.emu_start(pc,0,count=1)
            except machine.uni.UcError as err:
                row.update(error=str(err),instruction_completed=False)
                steps.append(row);reason="emulator_memory_or_execution_boundary";break
            after=machine.reg_read("EIP")
            require(after in succ,"actual direct successor not in source graph")
            row.update(next_va=after,cursor_after=machine.word(CURSOR),
                       instruction_completed=True)
            steps.append(row)
        require(reason is not None,"D instruction budget exceeded")
        require(steps or reason in ("unresolved_call_boundary","indirect_boundary"),
                "no original D evidence")
        pc=machine.reg_read("EIP")
        stop_regs={k:machine.reg_read(k) for k in REGS}
        if boundary_probe is not None:
            boundary_probe(machine,variant,actor,pc,reason,steps)
        probes.append(dict(variant=variant,actor_index=actor,entry=entry,stop=pc,reason=reason,
            completed_steps=sum(s["instruction_completed"] for s in steps),
            actor_pointer=ACTORS+actor*STRIDE,current_actor=CURRENT,
            current_link=CURRENT_LINK,registers_at_stop=stop_regs,
            steps=steps,selector_executed=False,handler_completed=False))
    receipt=join(data,d_probe=probe)
    require(len(probes)==20 and len(receipt["cases"])==80 and len(receipt["reader_boundary_cases"])==260,
        "short joined D coverage")
    variant="extended"
    receipt2=join(data,d_probe=probe,d_suffix=b" 10 0 1 0 0 0 0 0 0 0 0 0 0 0 0\0")
    require(len(probes)==40 and len(receipt2["cases"])==80 and len(receipt2["reader_boundary_cases"])==260,
        "extended joined D coverage")
    for variant,suffix in extra_variants:
        extra=join(data,d_probe=probe,d_suffix=suffix,prepare_actor=prepare_actor)
        require(len(extra["cases"])==80 and len(extra["reader_boundary_cases"])==260,"extra joined coverage")
    require(len(probes)==40+20*len(extra_variants),"total joined D coverage")
    return dict(schema="stoneage.pet.tw10.d-handler-trace.r1",exe_sha256=sha(exe),
        graph=graph,probes=probes,synthetic_stream_variants=["short","extended"]+[v for v,_ in extra_variants],stop_counts=dict(Counter(p["reason"] for p in probes)),
        original_decoded_d_entry_verified=True,synthetic_actor_records=True,
        original_selector_execution_claimed=False,full_handler_verified=False,
        real_packet_schema_verified=False,full_client_executed=False,npc_locked=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--archive",type=Path)
    g.add_argument("--source-dir",type=Path)
    p.add_argument("--write",type=Path,required=True)
    p.add_argument("--log-inputs",action="store_true",help="print parser input diagnostics")
    a=p.parse_args();r=replay(load_inputs(a),log_inputs=a.log_inputs)
    a.write.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    q=r["graph"]
    print("TW10_D_HANDLER_GRAPH",q["reachable_instructions"],len(q["selector_corridor"]),
          json.dumps(q["corridor_calls"],sort_keys=True,separators=(",",":")))
    for row in q["direct_graph"]:
        print("TW10_D_HANDLER_NODE",json.dumps(row,sort_keys=True,separators=(",",":")))
    print("TW10_D_HANDLER_PROBES",len(r["probes"]),json.dumps(r["stop_counts"],sort_keys=True))
    for row in r["probes"]:
        print("TW10_D_HANDLER_STOP",json.dumps({k:v for k,v in row.items() if k!="steps"},
            sort_keys=True,separators=(",",":")))
    print("TW10_D_HANDLER_FIRST_PATH",json.dumps(r["probes"][0]["steps"],sort_keys=True,separators=(",",":")))
