"""TW10 original first command helper and caller-side cursor observations.

The first jump-table target is independently pinned by #870. Execute its
first actual CALL and the called original helper separately with identical
bounded synthetic inputs. Compare all general registers, cursor and buffer;
the input cursor is controlled, not asserted as original initialization.
"""
import argparse
import json
from pathlib import Path
import struct

from pet_tw10_native_frame_replay import Native,BASE,STACK,HALT,load_inputs,require,sha
from pet_tw10_battle_selector_source import native_tables
from pet_tw10_battle_object_trace import walk
from pet_tw10_state2_helper_boundaries import summarize_helper
from pet_tw10_allocator_receive_bridge import BUFFER,CURSOR

ROOT=0x4362f0
RETURN=0x4362f5
HELPER=0x43b7b0
HELPER_END=0x43b820
NEXT=0x436410
FIRST_TABLE=0x436fd8
REGS={"EAX":0x11223344,"EBX":0x12345678,"ECX":0x3456789a,
      "EDX":0x456789ab,"ESI":0x23456789,"EDI":0x56789abc,"EBP":0x6789abcd}
STREAMS=(b"BH 0 10",b"BI 1 10",b"BD 2 10",b"BB F 10",
         b"BH  0 10",b"BI a;F 20",b"BD 9 0",b"BB Z A")

def replay(data):
    exe=data["source/sa_3.exe"]
    pins=native_tables(exe)
    require(struct.unpack_from("<I",exe,FIRST_TABLE-BASE)[0]==ROOT and
            pins["direct_calls_va"][hex(ROOT)]==HELPER,"first source call pin")
    helper=walk(exe,BASE,[HELPER],low=HELPER,high=HELPER_END,budget=512)
    helper_graph=summarize_helper(helper,HELPER,HELPER,HELPER_END)
    require(helper_graph["returns"] and not helper_graph["nested_calls"] and
            not helper_graph["unresolved_frontiers"],"helper not a closed direct graph")
    root=walk(exe,BASE,[ROOT],low=ROOT,high=NEXT,budget=2048)
    root_graph=summarize_helper(root,ROOT,ROOT,NEXT)
    require(root[ROOT][3]==HELPER and RETURN in root,"actual caller continuation missing")
    machine=Native(exe,{})
    machine.map(CURSOR,4)
    visited=[]
    def monitor(u,address,size,_):
        if address==machine.stop:
            return
        require(address==ROOT or address in helper,"outside exact source graph")
        visited.append(address)
    machine.u.hook_add(machine.uni.UC_HOOK_CODE,monitor)
    rows=[]
    for stream in STREAMS:
        for origin in (0,128):
            raw=b"\x7e"*origin+stream+b"\0"
            payload=raw+b"\0"*(4096-len(raw))
            for start in (0,1,2,3):
                cursor=origin+start
                def execute(caller):
                    machine.u.mem_write(BUFFER,payload)
                    machine.put(CURSOR,cursor)
                    for reg,v in REGS.items():machine.reg_write(reg,v)
                    machine.reg_write("EFLAGS",2)
                    machine.u.mem_write(STACK-16,bytes(64))
                    machine.put(STACK,HALT)
                    machine.reg_write("ESP",STACK)
                    visited.clear()
                    machine.run(ROOT if caller else HELPER,
                        RETURN if caller else HALT,["battle_first_command_helper"],limit=4096)
                    require(machine.reg_read("ESP")==STACK+(0 if caller else 4),
                        "original stack return mismatch")
                    require(bytes(machine.u.mem_read(BUFFER,4096))==payload,
                        "original helper modified input buffer")
                    end=machine.word(CURSOR)
                    require(origin<=end<=origin+len(stream)+1,
                        "cursor escaped controlled stream")
                    return dict(registers={k:machine.reg_read(k) for k in REGS},
                        cursor=end,visited=list(visited))
                direct=execute(False)
                caller=execute(True)
                require(caller["visited"]==[ROOT]+direct["visited"] and
                    caller["registers"]==direct["registers"] and
                    caller["cursor"]==direct["cursor"],"actual caller vs direct helper mismatch")
                rows.append(dict(stream=stream.decode("ascii"),origin=origin,start=start,
                    end_relative=caller["cursor"]-origin,eax=caller["registers"]["EAX"],
                    actual_call_and_return=True,registers_equal=True,buffer_unchanged=True))
    require(len(rows)==64,"case coverage")
    # Report rather than assume relocation invariance or the character meaning.
    pairs={}
    for row in rows:
        pairs.setdefault((row["stream"],row["start"]),[]).append(
            (row["eax"],row["end_relative"]))
    equal=sum(len(v)==2 and v[0]==v[1] for v in pairs.values())
    return dict(schema="stoneage.pet.tw10.first-command-helper.r1",
        exe_sha256=sha(exe),first_jump_table_entry=ROOT,helper_entry=HELPER,
        original_call_return=RETURN,helper_graph=helper_graph,root_graph=root_graph,
        cases=rows,relative_relocation_pairs=len(pairs),relative_relocation_equal=equal,
        original_first_call_executed=True,original_helper_executed=True,
        controlled_initial_cursor=True,caller_graph_after_return_static_only=True,
        original_first_table_dispatch_executed=False,natural_parser_cursor_verified=False,
        original_command_semantics_verified=False,full_client_executed=False,npc_locked=True)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--archive",type=Path)
    g.add_argument("--source-dir",type=Path)
    p.add_argument("--write",type=Path,required=True)
    a=p.parse_args();r=replay(load_inputs(a))
    a.write.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print("TW10_FIRST_COMMAND_HELPER",len(r["cases"]),r["relative_relocation_equal"],r["relative_relocation_pairs"])
    for row in r["cases"]:
        print("TW10_FIRST_COMMAND_CASE",json.dumps(row,sort_keys=True,separators=(",",":")))
    for name in ("helper_graph","root_graph"):
        g=r[name]
        print("TW10_FIRST_COMMAND_GRAPH",name,json.dumps({k:g[k] for k in
            ("reachable_instructions","nested_calls","returns","unresolved_frontiers")},
            sort_keys=True,separators=(",",":")))
        for row in g["direct_graph"][:160]:
            print("TW10_FIRST_COMMAND_NODE",name,json.dumps(row,sort_keys=True,separators=(",",":")))
