"""Continue a decoded D command after its actual numeric update.

Execute the original recalculation call on the same actor, stopping at
unknown nested calls or memory boundaries. If it returns, execute the
original zero-clamp/counter and call into the original selector entry.
No fabricated recalculation result, selector frame or live game claim.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct

from pet_tw10_native_frame_replay import load_inputs,require,sha
from pet_tw10_d_allocator_join import replay as allocator
from pet_tw10_battle_object_trace import BASE,walk
from pet_tw10_state2_helper_boundaries import summarize_helper
from pet_tw10_reader_dispatch_join import CURSOR

CALL=0x43671b
RECALC=0x433af0
HIGH=0x433d00
RETURN=0x436720
SELECTOR=0x43c380
SELECTOR_CALL=0x43674f
COUNTER=0x1b211d8
REGS=("EAX","EBX","ECX","EDX","ESI","EDI","EBP","ESP","EFLAGS")


def replay(data):
    exe=data["source/sa_3.exe"]
    require(exe[CALL-BASE]==0xe8 and
        CALL+5+struct.unpack_from("<i",exe,CALL-BASE+1)[0]==RECALC,
        "original recalculation call pin")
    nodes=walk(exe,BASE,[RECALC],low=RECALC,high=HIGH,budget=512)
    graph=summarize_helper(nodes,RECALC,RECALC,HIGH)
    rows=[]
    def probe(m,row):
        if row["variant"] not in ("d_0_0_0","d_0_0_16"):
            return
        actor=row["source_actor"]
        link=m.word(actor+12)
        require(row["stop"]==CALL and m.reg_read("EIP")==CALL,"D call boundary")
        require(m.word(m.reg_read("ESP"))==actor,"D recalculation actor argument")
        cursor=m.word(CURSOR)
        sp=m.reg_read("ESP")
        saved={r:m.reg_read(r) for r in ("ESI","EBX","EBP","EDI")}
        before=m.signed(actor+0x64)
        # Explicit controlled counter value; no result is injected into
        # recalculation. Source objects/links remain those from prior probe.
        m.map(COUNTER,4);m.put(COUNTER,5)
        m.run(CALL,RECALC,["battle_d_handler_probe"],limit=4)
        require(m.reg_read("ESP")==sp-4 and m.word(sp-4)==RETURN,
            "actual original recalculation CALL stack")
        steps=[];reason=None
        for _ in range(512):
            pc=m.reg_read("EIP")
            if pc==RETURN:
                reason="returned";break
            if pc not in nodes:
                reason="outside_recalc_graph";break
            ins,succ,frontier,callee=nodes[pc]
            if frontier in ("direct_call_not_followed","indirect_call","indirect_branch"):
                reason="nested_or_indirect_boundary";break
            if frontier=="return_or_stop" and not ins.mnemonic.startswith("ret"):
                reason="original_stop_boundary";break
            item=dict(va=pc,registers_before={r:m.reg_read(r) for r in REGS})
            m.allowed={"battle_d_recalc"}
            m.stop=None
            try:
                m.u.emu_start(pc,0,count=1)
            except m.uni.UcError as err:
                item.update(error=str(err),completed=False)
                steps.append(item);reason="memory_or_execution_boundary";break
            dest=m.reg_read("EIP")
            require(dest==RETURN if ins.mnemonic.startswith("ret") else dest in succ,
                "actual recalculation successor")
            item.update(next_va=dest,completed=True)
            steps.append(item)
        require(reason is not None,"recalculation probe budget")
        selector=None
        if reason=="returned":
            require(m.reg_read("ESP")==sp and
                all(m.reg_read(r)==v for r,v in saved.items()) and
                m.word(CURSOR)==cursor,"recalculation return continuity")
            prior=m.signed(actor+0x64)
            counter=m.word(COUNTER)
            require(m.reg_read("EBX")==0 and m.reg_read("ESI")==actor,
                "original D continuation actor")
            # Original D code selects clamp/counter and performs actual
            # selector CALL. Stop at its entry; no frame is fabricated.
            m.run(RETURN,SELECTOR,["battle_d_handler_probe"],limit=128)
            ret,obj,speed,once=struct.unpack("<IIII",m.u.mem_read(m.reg_read("ESP"),16))
            require((ret,obj,speed,once)==(SELECTOR_CALL+5,actor,0,0) and
                m.word(actor+0x12c)==1 and m.word(actor+0x130)==0xffffffff,
                "original selector argument and action")
            require(m.signed(actor+0x64)==max(0,prior) and
                m.word(COUNTER)==(counter+(prior<=0))&0xffffffff and
                m.word(CURSOR)==cursor and m.word(actor+12)==link,
                "original D clamp/counter/identity")
            selector=dict(return_va=ret,actor=obj,speed=speed,once=once,
                action=m.word(actor+0x12c),direction=m.word(actor+0x134),
                graphic=m.word(actor+0x124),value_before_clamp=prior,
                value_after_clamp=m.signed(actor+0x64),counter_before=counter,
                counter_after=m.word(COUNTER))
            reason="selector_entry"
        rows.append(dict(variant=row["variant"],actor_index=row["actor_index"],
            source_actor=actor,value_after_numeric_update=before,reason=reason,
            stop=m.reg_read("EIP"),steps=steps,selector_entry=selector,
            selector_body_executed=False))
    prior=allocator(data,continuation_probe=probe)
    require(len(rows)==40 and len(prior["cases"])==160,"D continuity coverage")
    return dict(schema="stoneage.pet.tw10.d-selector-entry.r1",exe_sha256=sha(exe),
        recalculation_graph=graph,cases=rows,stop_counts=dict(Counter(r["reason"] for r in rows)),
        selector_entries=sum(r["selector_entry"] is not None for r in rows),
        original_selector_body_executed=False,controlled_counter=True,
        controlled_crt_returns=True,synthetic_actors=True,
        original_packet_schema_verified=False,full_client_executed=False,npc_locked=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--archive",type=Path)
    g.add_argument("--source-dir",type=Path)
    p.add_argument("--write",type=Path,required=True)
    a=p.parse_args();r=replay(load_inputs(a))
    a.write.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print("TW10_D_SELECTOR_ENTRY",len(r["cases"]),r["selector_entries"],json.dumps(r["stop_counts"],sort_keys=True))
    for row in r["recalculation_graph"]["direct_graph"]:
        print("TW10_D_RECALC_NODE",json.dumps(row,sort_keys=True,separators=(",",":")))
    for row in r["cases"]:
        if row["actor_index"]==0:
            print("TW10_D_RECALC_PATH",json.dumps(row,sort_keys=True,separators=(",",":")))
