"""TW10 dispatcher callback argument, first helper and registration candidates.

Use a controlled call frame and distinguish the controller from every table
entry. Never supply the nested helper's result or execute an unknown callee.
"""
import argparse
from collections import Counter
import json
from pathlib import Path

from pet_tw10_native_frame_replay import BASE, HALT, STACK, Native, load_inputs, require, sha
from pet_tw10_d_return_trace import admitted
from pet_tw10_dispatch_layout import ACTORS, LINKS, CURRENT, CURRENT_LINK, SLOTS, STRIDE, TABLE
from pet_tw10_outer_dispatch_audit import DISPATCH
from pet_tw10_d_terminal import link_offset

ENTRY = 0x4362b0
LOAD = 0x4362b5
CALL = 0x4362bc
HELPER = 0x436110
AFTER = 0x4362c1
OTHER = 0x4362db
REGISTRATION = 0x43b779
END = 0x436230
SAVED = {"EBX": 0x11223344, "EBP": 0x22334455, "ESI": 0x33445566, "EDI": 0x44556677}
STACK_ARG = STACK + 32
ENTRY_SP = STACK + 28
N = (SLOTS + 1) * STRIDE


def registration(exe):
    from pet_tw10_battle_object_trace import walk, describe
    from pet_tw10_dispatch_prelude import transfer_candidates
    from pet_tw10_allocator_receive_bridge import candidate_xrefs
    from pet_tw10_state2_helper_boundaries import executable_sections

    sections = executable_sections(exe)
    refs = candidate_xrefs(exe, sections, {"callback": ENTRY})["callback"]
    require(len(refs) == 1 and refs[0]["va"] == REGISTRATION and
            refs[0]["operand_kind"] == "immediate_address" and
            refs[0]["operands"][0].get("base") == "eax" and
            refs[0]["operands"][0].get("displacement") == 8, "callback operand changed")
    # Previous verified stream wrapper returns at 43b72e. Use only exact
    # direct or literal references into the gap as external candidates.
    targets = set(range(0x43b72f, REGISTRATION+1))
    direct = transfer_candidates(exe, sections, targets)
    literals = candidate_xrefs(exe, sections, {hex(t): t for t in targets})
    references = {k: v for k, v in literals.items() if v}
    starts = {r["target"] for r in direct} | {int(k, 16) for k in references} | {0x43b730}
    candidates = []
    for start in sorted(starts):
        try:
            nodes = walk(exe, BASE, [start], low=start, high=0x43b820, budget=256)
        except ValueError:
            candidates.append(dict(start=start, decoded=False))
            continue
        if REGISTRATION in nodes:
            candidates.append(dict(start=start, decoded=True, anchored=start in
                ({r["target"] for r in direct} | {int(k, 16) for k in references}),
                graph=[dict(**describe(ins), successors=list(succ), frontier=front, callee=callee)
                       for _, (ins, succ, front, callee) in sorted(nodes.items())]))
    return dict(callback_operand=refs[0], literal_sites=references, direct_sites=direct,
                candidates=candidates, live_registration_verified=False)


def start_frame(m, controller):
    # Test entry only. Never patch the argument after the prologue runs.
    require(controller != 0 and m.word(controller+8) == ENTRY, "controller callback")
    m.u.mem_write(STACK, bytes(64))
    m.put(ENTRY_SP, HALT)
    m.put(ENTRY_SP+4, controller)
    for k, v in SAVED.items():
        m.reg_write(k, v)
    m.reg_write("EAX", 0xa5a5a5a5)
    m.reg_write("EFLAGS", 2)
    m.reg_write("ESP", ENTRY_SP)
    m.run(ENTRY, HELPER, ["battle_outer_prefix"], limit=12)
    require(m.reg_read("ESP") == STACK-8 and m.reg_read("EBP") == controller and
            (m.word(STACK-8), m.word(STACK-4)) == (AFTER, controller) and
            m.word(STACK_ARG) == controller and m.word(ENTRY_SP) == HALT, "nested stack layout")
    require([m.word(STACK+4*i) for i in range(4)] == list(SAVED.values())[::-1],
            "outer register save layout")


def check_slot(controller, first_read, linked_read):
    require(first_read == (LOAD, STACK_ARG, 4) and linked_read == (AFTER, controller+12, 4),
            "callback argument pointer provenance")


class InputBoundary(Exception):
    pass


def execute_helper(m, nodes, controller):
    # Only declared test memory may be consumed. Even mapped BSS needs
    # separate provenance. A denied access never counts as a completed step.
    accesses, steps = [], []
    ranges = ((STACK-0x400, 0x400+36), (ACTORS, N), (LINKS, N), (TABLE, SLOTS*4))

    def observe(u, access, address, size, value, _):
        pc = m.reg_read("EIP")
        accesses.append([pc, "write" if access == m.uni.UC_MEM_WRITE else "read", address, size])
        if not admitted(address, size, ranges):
            raise InputBoundary

    handle = m.u.hook_add(m.uni.UC_HOOK_MEM_READ | m.uni.UC_HOOK_MEM_WRITE, observe)
    m.allowed, m.stop = {"battle_outer_helper"}, None
    try:
        for _ in range(4096):
            pc = m.reg_read("EIP")
            if pc == AFTER:
                require(m.reg_read("ESP") == STACK-4 and m.reg_read("EBP") == controller and
                        m.word(STACK_ARG) == controller, "helper stack/argument drift")
                reason = "returned"
                break
            if pc not in nodes:
                reason = "outside_helper"
                break
            ins, succ, front, callee = nodes[pc]
            returning = front == "return_or_stop" and ins.mnemonic == "ret"
            if front and not returning:
                reason = front
                break
            try:
                m.u.emu_start(pc, 0, count=1)
            except InputBoundary:
                reason = "undeclared_data"
                break
            except m.uni.UcError:
                reason = "unmapped_or_execution_boundary"
                break
            require(m.reg_read("EIP") in ((AFTER,) if returning else succ),
                    "unwitnessed callback successor")
            steps.append(pc)
        else:
            raise ValueError("callback helper budget")
    finally:
        m.u.hook_del(handle)
    return dict(reason=reason, stop=pc, steps=steps, data_access=accesses)


def finish_prefix(m, controller):
    require(m.reg_read("EIP") == AFTER, "helper did not return")
    link = m.word(controller + 12)
    state = m.u.mem_read(link, 1)[0]
    dest = OTHER if state else DISPATCH
    m.run(AFTER, dest, ["battle_outer_prefix"], limit=8)
    require(m.reg_read("EBP") == m.word(STACK_ARG) == controller and
            m.reg_read("ESI") == link and m.reg_read("ESP") == STACK and
            m.reg_read("EAX") & 255 == state, "prologue did not establish linked state")
    return dest


def trial(exe, nodes, initial, alternate):
    m = Native(exe, {})
    for p, size in ((ACTORS, N), (LINKS, N), (TABLE, 4*SLOTS)):
        m.map(p, size)
    for i in range(SLOTS):
        addr, target = ACTORS + i*STRIDE, LINKS + link_offset(i)
        m.put(TABLE+4*i, addr)
        m.put(addr+8, 1)
        m.put(addr+12, target)
        m.put(addr+0x64, 1)
        for off in (0x60, 0x64, 0xb0):
            m.put(target+off, 0x12345678)
        for off in (0x11a, 0x11f):
            m.u.mem_write(target+off, b"\x7f")
    # Relocate the controller and move its former table entry with it.
    actor, link = CURRENT, CURRENT_LINK
    if alternate:
        actor, link = ACTORS + 4*STRIDE, LINKS + link_offset(4)
        # Keep the controller out of the table even after relocation.
        m.put(TABLE+16, CURRENT)
        m.u.mem_write(CURRENT, bytes(m.u.mem_read(actor, STRIDE)))
        m.u.mem_write(CURRENT_LINK, bytes(m.u.mem_read(link, STRIDE)))
        m.put(CURRENT+12, CURRENT_LINK)
        m.u.mem_write(actor, bytes(STRIDE))
        m.u.mem_write(link, bytes(STRIDE))
    require(actor not in [m.word(TABLE+4*i) for i in range(SLOTS)], "table alias")
    m.put(actor+8, ENTRY)
    m.put(actor+12, link)
    m.put(link, initial)
    before = bytes(m.u.mem_read(ACTORS, N)) + bytes(m.u.mem_read(LINKS, N))
    reads = []

    def observe(u, access, address, width, value, _):
        if m.reg_read("EIP") in (LOAD, AFTER):
            reads.append((m.reg_read("EIP"), address, width))

    handle = m.u.hook_add(m.uni.UC_HOOK_MEM_READ, observe)
    start_frame(m, actor)
    require(reads == [(LOAD, STACK_ARG, 4)], "entry argument source")
    result = execute_helper(m, nodes, actor)
    result.update(initial=initial, controller=actor, link=link, pre_dispatch_stop=None)
    if result["reason"] == "returned":
        result["pre_dispatch_stop"] = finish_prefix(m, actor)
        require(len(reads) == 2, "outer record load count")
        check_slot(actor, *reads)
    m.u.hook_del(handle)
    after = bytes(m.u.mem_read(ACTORS, N)) + bytes(m.u.mem_read(LINKS, N))
    result.update(argument_reads=reads, changed_offsets=[i for i,(a,b) in enumerate(zip(before, after)) if a != b])
    return result


def replay(data):
    from pet_tw10_battle_object_trace import walk, describe
    exe = data["source/sa_3.exe"]
    prefix = walk(exe, BASE, [ENTRY], low=ENTRY, high=DISPATCH)
    require(prefix[CALL][3] == HELPER and prefix[CALL][1] == (AFTER,), "outer prefix call pin")
    nodes = walk(exe, BASE, [HELPER], low=HELPER, high=END, budget=512)
    rows = [trial(exe, nodes, value, alt) for alt in (False, True) for value in (0, 1, 2, 3, 4, 5, 255)]
    return dict(schema="stoneage.pet.tw10.outer-callback.r1", exe_sha256=sha(exe),
                registration=registration(exe), probes=rows,
                helper_graph=[dict(**describe(ins), successors=list(succ), frontier=front, callee=callee)
                              for _, (ins, succ, front, callee) in sorted(nodes.items())],
                synthetic_table_and_controller=True, caller_supplied=True, full_dispatch_verified=False,
                original_clock_verified=False, full_client_executed=False, npc_locked=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source-dir", type=Path, required=True)
    p.add_argument("--write", type=Path, required=True)
    a = p.parse_args()
    a.archive = None
    result = replay(load_inputs(a))
    a.write.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print("TW10_CONTROLLER", Counter((x["reason"], hex(x["stop"])) for x in result["probes"]))
