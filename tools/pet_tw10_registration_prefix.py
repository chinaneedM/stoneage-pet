"""Join original registration with its first two original allocator calls.

Only calloc results, list sentinels and initial process memory are controlled.
Do not fabricate the auxiliary graphic or the transition out of state 3.
"""
import argparse
import json
from pathlib import Path
import struct

from pet_tw10_native_frame_replay import Native, STACK, HALT, load_inputs, require, sha
from pet_tw10_outer_callback import ENTRY, HELPER, start_frame
from pet_tw10_outer_table import REGISTER, GLOBAL, registration_context
from pet_tw10_d_allocator_join import HEAP, HEAD_GLOBAL, TAIL_GLOBAL

ALLOC = 0x4010a0
CONTROL_GLOBAL = 0x17f6f8c
BOUNDARY = 0x43b7f2
SELECT_CALL = 0x43613e
ZERO_RANGES = ((0x17f703c, 84), (0x1b21154, 80))
SAVED = dict(EBX=0x12345678, EBP=0x23456789, ESI=0x3456789a, EDI=0x456789ab)


def alloc(m, ret, obj, link):
    sp = m.reg_read("ESP")
    require(tuple(struct.unpack("<III", m.u.mem_read(sp, 12))) == (ret, 100, 384),
            "registration allocator arguments")
    saved = {k: m.reg_read(k) for k in SAVED}
    m.run(ALLOC, HEAP, ["battle_d_allocator"], limit=32)
    for resume, size, ptr, following in ((0x4010ad, 336, obj, HEAP),
                                         (0x4010e1, 384, link, ret)):
        p = m.reg_read("ESP")
        require(tuple(struct.unpack("<III", m.u.mem_read(p, 12))) == (resume, 1, size),
                "original calloc arguments")
        m.reg_write("EAX", ptr)
        m.reg_write("ESP", p+4)
        m.run(resume, following, ["battle_d_allocator"], limit=256)
    require(m.reg_read("EAX") == obj and m.reg_read("ESP") == sp+4
            and all(m.reg_read(k) == v for k,v in saved.items()), "allocator return")
    actual = (m.word(obj+12), m.word(obj+0x80), m.word(obj+0x20), m.u.mem_read(obj+20, 1)[0])
    require(actual == (link, 0xffffffff, 0xfffffffe, 100), "allocator fields " + repr(actual))
    require(bytes(m.u.mem_read(link, 384)) == bytes(384), "linked calloc fixture")


def fields(m, obj, link):
    return dict(callback=m.word(obj+8), link=m.word(obj+12),
                state=m.u.mem_read(link, 1)[0], priority=m.u.mem_read(obj+20, 1)[0],
                style=m.u.mem_read(obj+21, 1)[0], x=m.signed(obj+24), y=m.signed(obj+28),
                graphic=m.word(obj+0x124), direction=m.word(obj+0x134),
                action=m.word(obj+0x12c), flags=m.word(obj+0x84))


def expected(controller, clink, aux, alink):
    return (dict(callback=ENTRY, link=clink, state=3, priority=100, style=80,
                 x=320, y=240, graphic=31027, direction=3, action=0, flags=0),
            dict(callback=0, link=alink, state=0, priority=100, style=80,
                 x=608, y=416, graphic=0, direction=0, action=0, flags=2))


def case(exe, delta, dirty, *, continuation=None):
    m = Native(exe, {})
    c, cl, a, al = (0x260000+delta, 0x270000+delta, 0x260200+delta, 0x270200+delta)
    head, tail, existing = (0x280000+delta, 0x280200+delta, 0x280400+delta)
    for ptr in (c,cl,a,al,head,tail,existing):
        m.map(ptr, 0x200)
        m.u.mem_write(ptr, bytes(0x200))
    for ptr, val in ((HEAD_GLOBAL,head),(TAIL_GLOBAL,tail),(head+4,existing),
                     (existing,head),(existing+4,tail),(tail,existing),(tail+4,tail)):
        m.put(ptr,val)
    m.u.mem_write(existing+20,bytes([200]))
    for ptr,size in (*ZERO_RANGES, (0x17f6f88,16)):
        m.map(ptr,size)
        m.u.mem_write(ptr, bytes([dirty])*size)
    m.reg_write("ESP", STACK)
    m.put(STACK, HALT)
    m.reg_write("EFLAGS", 2)
    for k,v in SAVED.items():
        m.reg_write(k,v)
    m.run(REGISTER, ALLOC, ["battle_registration_prefix"], limit=200)
    require(all(bytes(m.u.mem_read(p,n)) == bytes(n) for p,n in ZERO_RANGES)
            and m.word(0x17f6f88) == 0, "registration clears")
    alloc(m, 0x43b765, c, cl)
    m.run(0x43b765, ALLOC, ["battle_registration_prefix"], limit=64)
    require(m.word(CONTROL_GLOBAL) == c, "first global")
    require(m.u.mem_read(cl,1)[0] == 3, "initial linked state")
    alloc(m, 0x43b7c0, a, al)
    m.run(0x43b7c0, BOUNDARY, ["battle_registration_prefix"], limit=64)
    require(m.word(CONTROL_GLOBAL) == c and m.word(GLOBAL) == a and c != a and cl != al,
            "separate registration pointers")
    normal = fields(m,c,cl), fields(m,a,al)
    require(normal == expected(c,cl,a,al), "native registration fields")
    require(m.word(head+4) == c and m.word(c) == head and m.word(c+4) == a
            and m.word(a) == c and m.word(a+4) == existing and m.word(existing) == a
            and m.word(existing+4) == tail and m.word(tail) == existing, "actual equal-priority insertion")
    # The remaining registration routine is not executed. Probe the callback
    # separately on this untouched pair, not an injected state-zero actor.
    start_frame(m,c)
    m.run(HELPER, SELECT_CALL, ["battle_outer_helper"], limit=32)
    sp = m.reg_read("ESP")
    args = tuple(struct.unpack("<III",m.u.mem_read(sp,12)))
    require(args == (a,0,1) and fields(m,c,cl) == normal[0]
            and fields(m,a,al) == normal[1], "registered pair selector boundary")
    row = dict(delta=delta, dirty=dirty, controller=normal[0], auxiliary=normal[1],
                controller_pointer=c, auxiliary_pointer=a, calloc_returns=4,
                registered_selector_args=list(args), selector_input_graphic=m.word(a+0x124),
                stop=SELECT_CALL, state_after=m.u.mem_read(cl,1)[0])
    if continuation is not None:
        continuation(m, row)
    return row


def validate(rows):
    require(len(rows)==4 and {(r["delta"],r["dirty"]) for r in rows} ==
            {(d,v) for d in (0,0x1000) for v in (0,0xa5)}, "matrix")
    for r in rows:
        c,a=r["controller_pointer"],r["auxiliary_pointer"]
        require(c!=a and r["controller"]["link"]!=r["auxiliary"]["link"], "alias")
        require((r["controller"],r["auxiliary"]) ==
                expected(c,r["controller"]["link"],a,r["auxiliary"]["link"]), "fields")
        require(r["registered_selector_args"]==[a,0,1] and r["selector_input_graphic"]==0
                and r["stop"]==SELECT_CALL and r["state_after"]==3, "boundary")


def replay(data):
    exe=data["source/sa_3.exe"]
    graph=registration_context(exe)
    require(graph["extended_graph_limit"] is None and 0x43b7ed in graph["aligned_stores"],
            "registration source context")
    rows=[case(exe,d,v) for d in (0,0x1000) for v in (0,0xa5)]
    validate(rows)
    return dict(schema="stoneage.pet.tw10.registration-prefix.r1", exe_sha256=sha(exe),
                cases=rows, registration_prefix_executed=True, original_allocator_executed=True,
                controlled_calloc=True, synthetic_initial_list=True,
                callback_entry_supplied=True, full_registration_executed=False,
                selector_executed=False, natural_state_transition_verified=False,
                wall_clock_verified=False, full_client_executed=False,npc_locked=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source-dir",type=Path,required=True)
    p.add_argument("--write",type=Path,required=True)
    a=p.parse_args()
    a.archive=None
    result=replay(load_inputs(a))
    a.write.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print("TW10_REGISTRATION_PREFIX",len(result["cases"]),[r["state_after"] for r in result["cases"]])
