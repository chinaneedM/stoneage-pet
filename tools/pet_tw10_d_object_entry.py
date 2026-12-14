"""D command, four original branches to actual object allocation call.

Run the original parser and D handler without injected branch parameters.
Execute the original object-helper prologue to its allocator call, NOT
the allocator itself. Controlled actors and stream grammar remain explicit.
"""
import argparse
import json
from pathlib import Path
import struct

from pet_tw10_native_frame_replay import BASE,load_inputs,require,sha
from pet_tw10_d_handler_trace import replay as trace
from pet_tw10_reader_dispatch_join import ACTORS,LINKS,STRIDE,CURRENT_LINK,CURSOR
from pet_tw10_battle_object_trace import walk

HELPER=0x433590
ALLOCATOR=0x4010a0
RETURN=0x43359d
BRANCHES={(0,0):(0x436707,6),(0,1):(0x4366dc,14),
          (1,0):(0x4366a4,16),(1,1):(0x436668,15)}


DEFAULT_INPUTS=tuple((a,b,n) for a,b in sorted(BRANCHES) for n in (0,16))


def replay(data, *, allocation_probe=None, triples=DEFAULT_INPUTS, prepare_actor=None):
    exe=data["source/sa_3.exe"]
    helper=walk(exe,BASE,[HELPER],low=HELPER,high=RETURN,budget=32)
    require([v[3] for v in helper.values() if v[3] is not None]==[ALLOCATOR],
        "original allocation call pin")
    for call,_ in BRANCHES.values():
        require(exe[call-BASE]==0xe8 and
            call+5+struct.unpack_from("<i",exe,call-BASE+1)[0]==HELPER,
            "original D helper call pin")
    variants={f"d_{a}_{b}_{n}":(a,b,n) for a,b,n in triples}
    require(variants and len(variants)==len(triples) and
        all((a,b) in BRANCHES and n in (0,1,16) for a,b,n in triples),
        "invalid D input matrix")
    inputs=[(key,(" %X %X %X\0"%values).encode("ascii"))
        for key,values in variants.items()]
    rows=[]
    def at_boundary(machine,variant,actor,pc,reason,steps):
        if variant not in variants:
            return
        first,second,amount=variants[variant]
        expected,kind=BRANCHES[first,second]
        pointer=ACTORS+actor*STRIDE
        link=LINKS+actor*STRIDE
        require(reason=="unresolved_call_boundary" and pc==expected,
            "D branch did not reach original helper "+str((variant,actor,hex(pc),reason)))
        require([s["parser_value"] for s in steps if "parser_value" in s]==
            [first,second,amount],"original parser values")
        require(machine.reg_read("ESI")==pointer and machine.word(pointer+12)==link,
            "selected object identity")
        require(machine.word(link+0x58)==amount and machine.word(link+0x130)==0 and
            machine.u.mem_read(link,1)==b"\x4f" and
            machine.u.mem_read(CURRENT_LINK+0x54,1)==b"\x01",
            "original D preparation")
        sp=machine.reg_read("ESP")
        cursor=machine.word(CURSOR)
        args=struct.unpack("<III",machine.u.mem_read(sp,12))
        require(args==(pointer,kind,0xffffffc0),"original D helper argument stack")
        # Actual D CALL, actual helper prologue, actual allocator CALL.
        # Stop before any allocator instruction or fabricated return.
        machine.run(pc,ALLOCATOR,["battle_d_handler_probe","battle_d_object_helper_entry"],limit=32)
        new_sp=machine.reg_read("ESP")
        stack=struct.unpack("<8I",machine.u.mem_read(new_sp,32))
        require(new_sp==sp-20 and stack[0]==RETURN and stack[1:3]==(74,384)
            and stack[4]==pc+5 and stack[5:]==args,
            "original nested call stack "+str((variant,actor,stack)))
        require(machine.word(CURSOR)==cursor and machine.reg_read("ESI")==pointer,
            "helper changed source identity/cursor")
        rows.append(dict(variant=variant,actor_index=actor,actor_pointer=pointer,
            parsed=[first,second,amount],helper_call=pc,helper_kind=kind,
            helper_entry=HELPER,allocator_entry=ALLOCATOR,stack=list(stack),
            original_helper_prologue_executed=True,allocator_executed=False))
        if allocation_probe is not None:
            allocation_probe(machine,rows[-1])
    previous=trace(data,extra_variants=inputs,boundary_probe=at_boundary,prepare_actor=prepare_actor)
    require(len(rows)==20*len(triples) and len(previous["probes"])==40+len(rows),"coverage")
    counts={key:sum(r["variant"]==key for r in rows) for key in variants}
    require(set(counts.values())=={20},"variant coverage")
    return dict(schema="stoneage.pet.tw10.d-object-entry.r1",exe_sha256=sha(exe),
        cases=rows,variant_counts=counts,prior_stop_counts=previous["stop_counts"],
        original_d_parameters_executed=True,original_helper_call_executed=True,
        allocator_executed=False,original_selector_executed=False,
        real_packet_schema_verified=False,synthetic_actor_records=True,npc_locked=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--archive",type=Path)
    g.add_argument("--source-dir",type=Path)
    p.add_argument("--write",type=Path,required=True)
    a=p.parse_args();r=replay(load_inputs(a))
    a.write.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print("TW10_D_OBJECT_ENTRY",len(r["cases"]),json.dumps(r["variant_counts"],sort_keys=True))
    for row in r["cases"]:
        if row["actor_index"]==0:
            print("TW10_D_OBJECT_BRANCH",json.dumps(row,sort_keys=True,separators=(",",":")))
