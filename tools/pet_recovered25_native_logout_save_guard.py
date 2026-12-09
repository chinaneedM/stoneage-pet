"""Bounded original logout save-gate probe, not full logout or persistence."""
import argparse
from collections import deque
from hashlib import sha256
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_native_pickup_boundary import setup
from tools.pet_recovered25_native_follow_callers import decoded_edges
from tools.pet_recovered25_native_logout_pickup import WINDOW
from tools.pet_recovered25_wild_birth_replay import map_image

AFTER_LEAVE = 4467194
NOTIFY, SAVE_CONNECT, SAVE = 4467219, 4467991, 4468066
KEY = {"pickup":4466547, "notify":NOTIFY, "roster_cleanup":4467352,
       "object_delete":4467402, "actor_cleanup":4467413,
       "family_logout_notice":4467879,"actor_cleanup_alt":4467975,
       "save_connect":SAVE_CONNECT,"save":SAVE}
STACK = 0x2B000000


def reachable(graph, start, target, avoid=()):
    queue = deque([start])
    seen = set(avoid)
    while queue:
        a = queue.popleft()
        if a in seen:
            continue
        if a == target:
            return True
        seen.add(a)
        queue.extend(graph.get(a, ()))
    return False


def first_calls(graph, calls, start):
    queue = deque([start])
    seen, result = set(), set()
    while queue:
        a = queue.popleft()
        if a in seen:
            continue
        seen.add(a)
        if a in calls:
            result.add(a)
        else:
            queue.extend(graph.get(a, ()))
    return sorted(result)


def derive(archive, executable):
    from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
    from unicorn import x86_const as ux
    raw, take, names, _, cs = setup(archive, executable)
    lo, hi, digest = WINDOW
    body = take(lo, hi-lo)
    assert sha256(body).hexdigest() == digest and "CHAR_logout" in names[lo]
    ops, end, _ = decoded_edges(cs, body, lo, set(names))
    assert end == hi
    by = {i.address:i for i in ops}
    graph, calls, unknown = {}, {}, []
    for i in ops:
        a, nxt = i.address, i.address+i.size
        direct = len(i.operands)==1 and i.operands[0].type==X86_OP_IMM
        target = i.operands[0].imm if direct else None
        if i.mnemonic == "call":
            calls[a] = sorted(names.get(target, ()))
            succ = [nxt]
        elif i.mnemonic == "jmp":
            succ = [target] if direct else []
            if not direct: unknown.append(a)
        elif i.mnemonic.startswith("j") or i.mnemonic.startswith("loop"):
            succ = [nxt, target] if direct else [nxt]
            if not direct: unknown.append(a)
        elif i.mnemonic.startswith("ret") or i.mnemonic in ("int", "int3", "ud2", "hlt"):
            succ = []
        else:
            succ = [nxt]
        graph[a] = [b for b in succ if b in by]
    assert all(a in calls for a in KEY.values())
    assert calls[SAVE] == ["CHAR_charSaveFromConnectAndChar"]
    assert calls[NOTIFY] == ["ADDRESSBOOK_notifyLoginLogout"]
    assert calls[SAVE_CONNECT] == ["CONNECT_getCharaindex"]
    assert by[4467189].mnemonic == "call" and 4467189+by[4467189].size == AFTER_LEAVE
    def describe(a):
        i = by[a]
        return {"site":a,"mnemonic":i.mnemonic,"operands":i.op_str,
                "instruction_sha256":sha256(bytes(i.bytes)).hexdigest()}
    guards = []
    for i in ops:
        a = i.address
        if not AFTER_LEAVE <= a < NOTIFY or len(graph[a]) != 2:
            continue
        ends = [first_calls(graph,calls,b) for b in graph[a]]
        if sorted(ends) == [[NOTIFY],[SAVE_CONNECT]]:
            guards.append((a,ends))
    report = {"schema":"stoneage.pet.recovered25.native_logout_save_guard.r1",
        "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
        "window_sha256":digest,"key_calls":KEY,"unknown_indirect_jumps":unknown,
        "leave_to_notify":[describe(a) for a in by if AFTER_LEAVE <= a < NOTIFY],
        "save_caller_window":[describe(a) for a in by if SAVE_CONNECT-20 <= a <= SAVE+20],
        "static_graph":{"scope":"Instruction-level direct branches and returning calls; no assertion of feasible path predicates or callee effects.",
            "save_can_reach_notify":reachable(graph,SAVE,NOTIFY),
            "notify_can_reach_object_delete":reachable(graph,NOTIFY,KEY["object_delete"]),
            "save_can_reach_object_delete":reachable(graph,SAVE,KEY["object_delete"]),
            "pickup_can_reach_save":reachable(graph,KEY["pickup"],SAVE),
            "pickup_can_reach_object_delete_without_save":reachable(graph,KEY["pickup"],KEY["object_delete"],[SAVE]),
            "save_can_be_reached_after_object_delete":reachable(graph,KEY["object_delete"],SAVE)},
        "guards":[{"branch":a,"successors":graph[a],"first_calls":ends} for a,ends in guards],
        "cases":[],"scope":"Original save decision and first dependency boundary only; controlled operand, not full logout, save execution, actual persistence, network or official deployment.",
        "official_closures":0,"npc_locked":True}
    if len(guards) != 1:
        report["stop_reason"]="Expected unique direct guard split not found"
        return report
    branch, ends = guards[0]
    prev = [i for i in ops if i.address+i.size==branch]
    if len(prev)!=1:
        report["stop_reason"]="Predecessor not unique"
        return report
    predicate=prev[0]
    report["predicate"]=describe(predicate.address)
    if len(predicate.operands)!=2:
        report["stop_reason"]="Unsupported predicate operands"
        return report
    left,right=predicate.operands
    if predicate.mnemonic=="cmp" and right.type==X86_OP_IMM and right.imm==0:
        seeds=(0,1)
    elif predicate.mnemonic=="test" and left.type==right.type==X86_OP_REG and left.reg==right.reg:
        seeds=(0,1)
    elif predicate.mnemonic=="test" and right.type==X86_OP_IMM and right.imm>0:
        seeds=(0,right.imm & -right.imm)
    else:
        report["stop_reason"]="Unsupported original zero/nonzero predicate"
        return report
    if left.type==X86_OP_MEM and (left.mem.index or predicate.reg_name(left.mem.base) not in ("ebp","esp")):
        report["stop_reason"]="Operand not bounded to fixture stack"
        return report
    if left.type not in (X86_OP_MEM,X86_OP_REG) or left.size not in (1,2,4):
        report["stop_reason"]="Unsupported operand"
        return report
    for value in seeds:
        cpu=Uc(UC_ARCH_X86,UC_MODE_32)
        map_image(cpu,raw)
        cpu.mem_map(STACK,0x10000)
        sp,bp=STACK+0xD000,STACK+0xE000
        cpu.reg_write(ux.UC_X86_REG_ESP,sp)
        cpu.reg_write(ux.UC_X86_REG_EBP,bp)
        cpu.reg_write(ux.UC_X86_REG_EFLAGS,2)
        cpu.mem_write(bp-104,struct.pack("<i",1))
        if left.type==X86_OP_MEM:
            addr=(bp if predicate.reg_name(left.mem.base)=="ebp" else sp)+left.mem.disp
            assert STACK<=addr and addr+left.size<=STACK+0x10000
            cpu.mem_write(addr,value.to_bytes(left.size,"little"))
        else:
            reg=predicate.reg_name(left.reg).upper()
            if reg in ("ESP","EBP") or not hasattr(ux,"UC_X86_REG_"+reg):
                report["stop_reason"]="Unsafe register seed"
                return report
            cpu.reg_write(getattr(ux,"UC_X86_REG_"+reg),value)
        trace, boundaries = [], []
        def guard(m,a,size,_):
            if a in calls:
                boundaries.append({"site":a,"names":calls[a]})
                m.emu_stop()
                return
            if a not in by or len(trace)>=128:
                raise ValueError(f"Unexpected logout guard PC {a:#x}")
            trace.append(a)
        def write(m,access,a,size,value,_):
            if not STACK<=a or a+size>STACK+0x10000:
                raise ValueError(f"Unexpected guard write {a:#x}")
        cpu.hook_add(UC_HOOK_CODE,guard)
        cpu.hook_add(UC_HOOK_MEM_WRITE,write)
        cpu.emu_start(predicate.address,hi,count=128)
        assert len(boundaries)==1 and boundaries[0]["site"] in (NOTIFY,SAVE_CONNECT)
        assert trace[:2]==[predicate.address,branch]
        report["cases"].append({"operand_seed":value,"trace":trace,"first_boundary":boundaries[0]})
    assert {c["first_boundary"]["site"] for c in report["cases"]}=={NOTIFY,SAVE_CONNECT}
    return report


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe),sort_keys=True))
