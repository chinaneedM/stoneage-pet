"""Follow registered graphic zero without replacing the auxiliary object.

Stop before any unknown call or unqualified memory access. A return is
different from a boundary observation; neither proves full registration.
"""
import argparse
from pathlib import Path
import json
from collections import Counter

from pet_tw10_native_frame_replay import BASE, STACK, load_inputs, require, sha
from pet_tw10_outer_callback import AFTER, OTHER, finish_prefix, InputBoundary
from pet_tw10_outer_table import GLOBAL, SELECTOR
from pet_tw10_registration_prefix import case, validate as validate_prefix, SELECT_CALL, fields
from pet_tw10_battle_object_trace import walk, describe
from pet_tw10_d_return_trace import admitted

RET = 0x436143
END = 0x43c5b8


def probe(m, row, graph):
    c, a = row["controller_pointer"], row["auxiliary_pointer"]
    cl, al = row["controller"]["link"], row["auxiliary"]["link"]
    sp = m.reg_read("ESP")
    require(m.word(GLOBAL) == a and m.word(sp) == a and m.word(a+0x124) == 0
            and m.u.mem_read(cl,1)[0] == 3, "registered input")
    m.run(SELECT_CALL, SELECTOR, ["battle_outer_helper"], limit=2)
    require(m.reg_read("ESP") == sp-4 and m.word(sp-4) == RET
            and m.word(sp) == a, "actual call stack")
    saved = {k:m.reg_read(k) for k in ("EBX","EBP","ESI","EDI")}
    before = {str(ptr):bytes(m.u.mem_read(ptr,512)) for ptr in (c,cl,a,al)}
    ranges = ((STACK-512,576), (a,512), (al,384), (c,512), (cl,384))
    accesses, steps = [], []
    denied = None

    def observe(u, access, address, width, value, _):
        nonlocal denied
        pc = m.reg_read("EIP")
        item = [pc,address,width,access == m.uni.UC_MEM_WRITE]
        accesses.append(item)
        if not admitted(address,width,ranges):
            denied = item
            raise InputBoundary

    hook = m.u.hook_add(m.uni.UC_HOOK_MEM_READ | m.uni.UC_HOOK_MEM_WRITE, observe)
    m.allowed, m.stop = {"selector"}, None
    try:
        for _ in range(512):
            pc = m.reg_read("EIP")
            if pc == RET:
                reason = "returned"
                break
            if pc not in graph:
                reason = "outside_graph"
                break
            ins,succ,front,target = graph[pc]
            returning = front == "return_or_stop" and ins.mnemonic == "ret"
            if front and not returning:
                reason = front
                break
            try:
                m.u.emu_start(pc,0,count=1)
            except InputBoundary:
                reason = "undeclared_data"
                break
            except m.uni.UcError:
                reason = "unmapped_or_execution_boundary"
                break
            require(m.reg_read("EIP") in ((RET,) if returning else succ),
                    "original selector successor")
            steps.append(pc)
        else:
            raise ValueError("selector budget")
    finally:
        m.u.hook_del(hook)
    changed = {str(ptr):[i for i,(old,new) in enumerate(zip(before[str(ptr)],m.u.mem_read(ptr,512)))
                         if old != new] for ptr in (c,cl,a,al)}
    result = dict(delta=row["delta"],dirty=row["dirty"],controller=c,auxiliary=a,
                  controller_link=cl,auxiliary_link=al,entry=SELECTOR,input_graphic=0,
                  input_state=3,stop=pc,reason=reason,steps=steps,data_access=accesses,
                  denied_access=denied,changed_offsets=changed,selector_return=None,
                  outer_prefix_stop=None,state_after=m.u.mem_read(cl,1)[0],
                  bitmap_after=m.word(a+0x80))
    if reason == "returned":
        require(m.reg_read("ESP") == sp and all(m.reg_read(k)==v for k,v in saved.items()),
                "selector ABI")
        result["selector_return"] = m.reg_read("EAX")
        m.run(RET,AFTER,["battle_outer_helper"],limit=8)
        result["outer_prefix_stop"] = finish_prefix(m,c)
        result["state_after"] = m.u.mem_read(cl,1)[0]
    return result


def validate(rows):
    require(len(rows)==4 and {(r["delta"],r["dirty"]) for r in rows} ==
            {(d,v) for d in (0,0x1000) for v in (0,0xa5)}, "coverage")
    for r in rows:
        require(r["controller"] != r["auxiliary"] and
                r["controller_link"] != r["auxiliary_link"] and
                (r["input_graphic"],r["input_state"],r["entry"]) == (0,3,SELECTOR),
                "registered identity")
        require(r["steps"] and r["steps"][0] == SELECTOR, "no executed selector instruction")
        if r["reason"] == "returned":
            require(r["stop"] == RET and r["selector_return"] is not None
                    and r["outer_prefix_stop"] is not None, "return evidence")
        else:
            require(r["selector_return"] is None and r["outer_prefix_stop"] is None,
                    "boundary cannot claim return")
        require((r["reason"] == "undeclared_data") == (r["denied_access"] is not None),
                "denied access evidence")


def replay(data):
    exe=data["source/sa_3.exe"]
    graph=walk(exe,BASE,[SELECTOR],low=SELECTOR,high=END,budget=512)
    results=[]
    def continuation(m,row):
        results.append(probe(m,row,graph))
    prefix=[case(exe,d,v,continuation=continuation) for d in (0,0x1000) for v in (0,0xa5)]
    validate_prefix(prefix)
    validate(results)
    return dict(schema="stoneage.pet.tw10.registered-selector-zero.r1",exe_sha256=sha(exe),
                cases=results,selector_graph=[dict(**describe(i),successors=list(s),
                    frontier=f,callee=t) for _,(i,s,f,t) in sorted(graph.items())],
                original_registration_prefix_replayed=True,controlled_calloc=True,
                callback_invoked_separately=True,full_registration_executed=False,
                natural_state_transition_verified=False,original_clock_verified=False,
                full_client_executed=False,npc_locked=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source-dir",type=Path,required=True)
    p.add_argument("--write",type=Path,required=True)
    a=p.parse_args()
    a.archive=None
    result=replay(load_inputs(a))
    a.write.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print("TW10_REGISTERED_ZERO",Counter((r["reason"],hex(r["stop"]),
          r["state_after"],r["outer_prefix_stop"]) for r in result["cases"]))
