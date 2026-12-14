"""Qualify the controller's five-way table and isolated selector calls.

The auxiliary object is a separate, explicitly controlled fixture. Neither
global provenance nor a caller identity follows from mapping an address.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct

from pet_tw10_native_frame_replay import (
    BASE, OBJ, STACK, Native, load_inputs, parse_groups, source_metadata, pair,
    reference_call, require, sha,
)
from pet_tw10_dispatch_layout import CURRENT, CURRENT_LINK, STRIDE
from pet_tw10_outer_callback import ENTRY, HELPER, AFTER, STACK_ARG, REGISTRATION, start_frame, finish_prefix

GLOBAL = 0x17f6f94
JUMP = 0x436128
TABLE = 0x4361e4
SELECTOR = 0x43c380
REGISTER = 0x43b730
GRAPHIC = 100297
VALUES = (0, 1, 2, 3, 4, 5, 0xffffffff)


def checked_slots(exe):
    table = struct.unpack_from("<5I", exe, TABLE-BASE)
    require(all(JUMP < addr < TABLE for addr in table), "embedded helper table target")
    return table


def graph_rows(nodes, describe):
    return [dict(**describe(ins), successors=list(succ), frontier=front, callee=call)
            for pc, (ins, succ, front, call) in sorted(nodes.items())]


def registration_context(exe):
    from pet_tw10_battle_object_trace import walk, describe
    from pet_tw10_state2_helper_boundaries import executable_sections
    from pet_tw10_allocator_receive_bridge import candidate_xrefs
    from pet_tw10_dispatch_prelude import transfer_candidates

    sections = executable_sections(exe)
    sites = candidate_xrefs(exe, sections, {"aux": GLOBAL})["aux"]
    require(any(x["va"] == 0x436114 for x in sites), "missing auxiliary-object read")
    transfers = transfer_candidates(exe, sections, {REGISTER, HELPER})
    require(any(x["va"] == 0x404a24 and x["target"] == REGISTER for x in transfers),
            "registration caller not pinned")
    # A fixed byte ceiling can bisect the next instruction. First stop
    # immediately after the aligned candidate store, then traverse to RET
    # within the authenticated executable section with a separate budget.
    store_end = REGISTRATION+7
    prefix = walk(exe, BASE, [REGISTER], low=REGISTER, high=store_end, budget=128)
    require(REGISTRATION in prefix and prefix[REGISTRATION][1] == (store_end,), "callback store")
    store = describe(prefix[REGISTRATION][0])
    require(store["mnemonic"] == "mov" and store["operands"] == [
        dict(kind="memory", base="eax", index=None, displacement=8, scale=1),
        dict(kind="immediate", value=ENTRY)], "registration target or carrier")
    section = next(s for s in sections if s["low"] <= REGISTER < s["high"])
    try:
        full = walk(exe, BASE, [REGISTER], low=REGISTER, high=section["high"], budget=1024)
    except ValueError as err:
        full, limitation = prefix, str(err)
    else:
        limitation = None
    return dict(absolute_access_candidates=sites, direct_transfers=transfers,
                graph=graph_rows(full, describe), extended_graph_limit=limitation,
                aligned_stores=[x["va"] for x in sites if x["write"] and x["va"] in full],
                natural_entry_execution_verified=False)


def helper_source(exe):
    from pet_tw10_battle_object_trace import walk, describe
    slots = checked_slots(exe)
    graph = walk(exe, BASE, [HELPER, *slots], low=HELPER, high=TABLE, budget=192)
    ins = describe(graph[JUMP][0])
    require(graph[JUMP][2] == "indirect_branch" and ins["operands"] ==
            [dict(kind="memory", base=None, index="ecx", displacement=TABLE, scale=4)]
            and describe(graph[0x436119][0])["operands"][1]["displacement"] == 0x84
            and describe(graph[0x43611f][0])["operands"][1]["value"] == 4
            and graph[0x436122][0].mnemonic == "ja", "controller table guard")
    return graph, slots


class SelectorFixture:
    def __init__(self, data):
        groups = parse_groups(data["source/data/spradrn_1.bin"], data["source/data/spr_1.bin"])
        self.records = groups[GRAPHIC]["records"]
        self.meta = source_metadata(data["source/data/adrn_1.bin"], {GRAPHIC: groups[GRAPHIC]})
        m = Native(data["source/sa_3.exe"], {})
        self.ticks = [m.normalize(r["duration"], len(r["frames"])) for r in self.records]

    def install(self, m, direction):
        m.install_group(GRAPHIC, self.records, self.ticks)
        m.reset(GRAPHIC, direction, 1)
        m.map(GLOBAL, 4)
        m.put(GLOBAL, OBJ)

    def select(self, m, pc, ret):
        sp = m.reg_read("ESP")
        obj, speed, once = struct.unpack("<III", m.u.mem_read(sp, 12))
        if obj != OBJ or m.word(OBJ + 0x124) != GRAPHIC:
            return None
        direction, action = m.word(obj + 0x134), m.word(obj + 0x12c)
        i = pair(self.records, direction, action)
        rec = self.records[i]
        if (rec["direction"], rec["action"]) != (direction, action):
            return None
        if any(m.word(obj + off) for off in (0x13c, 0x140, 0x14c)):
            return None
        initial = dict(bitmap=m.word(obj+0x80), index=0, countdown=0, marker=0, x=0, y=0)
        expected = reference_call(initial, rec["frames"], self.ticks[i], self.meta, speed, once)
        for event in expected["sound"]:
            event[1:3] = [m.signed(obj+24), m.signed(obj+28)]
        m.run(pc, SELECTOR, ["battle_outer_helper"], limit=2)
        require(m.reg_read("ESP") == sp-4 and m.word(sp-4) == ret, "selector stack")
        actual = m.selector_from_stack(obj, ret)
        require(expected == actual, "auxiliary selector differential " + str((action, expected, actual)))
        return dict(call=pc, object=obj, speed=speed, once=once, direction=direction,
                    action=action, source_segment_sha256=rec["sha256"], first_frame=actual)


def run_helper(m, graph, slots, fixture, controller):
    # Execute direct steps only, except the verified table and admitted
    # selector. Unknown data, callees and indirect paths remain boundaries.
    from pet_tw10_d_return_trace import admitted
    from pet_tw10_outer_callback import InputBoundary
    require(m.reg_read("EIP") == HELPER and m.word(GLOBAL) == OBJ, "helper context")
    ranges = ((STACK-256, 292), (controller, STRIDE), (m.word(controller+12), STRIDE),
              (GLOBAL, 4), (TABLE, 20), (OBJ, STRIDE))
    steps, accesses, calls = [], [], []
    dispatch = None

    def observe(u, access, address, width, value, _):
        if "battle_outer_helper" not in m.allowed:
            return
        pc = m.reg_read("EIP")
        accesses.append((pc, address, width, access == m.uni.UC_MEM_WRITE))
        if not admitted(address, width, ranges):
            raise InputBoundary

    handle = m.u.hook_add(m.uni.UC_HOOK_MEM_READ | m.uni.UC_HOOK_MEM_WRITE, observe)
    try:
        for _ in range(256):
            pc = m.reg_read("EIP")
            if pc == AFTER:
                require(m.reg_read("ESP") == STACK-4 and m.reg_read("EBP") == controller
                        and m.word(STACK_ARG) == controller, "unbalanced helper return")
                reason = "returned"
                break
            if pc not in graph:
                reason = "outside_graph"
                break
            ins, succ, front, target = graph[pc]
            m.allowed, m.stop = {"battle_outer_helper"}, None
            if pc == JUMP:
                index = m.reg_read("ECX")
                require(index == m.word(controller+0x84) and index < 5, "jump slot")
                dispatch = slots[index]
                succ = (dispatch,)
            elif target == SELECTOR:
                selected = fixture.select(m, pc, succ[0])
                if selected is None:
                    reason = "unqualified_selector_input"
                    break
                calls.append(selected)
                steps.append(pc)
                continue
            elif front == "return_or_stop" and ins.mnemonic == "ret":
                succ = (AFTER,)
            elif front:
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
            require(m.reg_read("EIP") in succ, "helper successor")
            steps.append(pc)
        else:
            raise ValueError("helper budget")
    finally:
        m.u.hook_del(handle)
    return dict(reason=reason, stop=pc, dispatch=dispatch, steps=steps,
                calls=calls, data_access=accesses, graphic_after=m.word(OBJ+0x124))


def replay(data):
    from pet_tw10_battle_object_trace import describe
    exe = data["source/sa_3.exe"]
    context = registration_context(exe)
    graph, slots = helper_source(exe)
    fixture = SelectorFixture(data)
    rows = []
    for value in VALUES:
        for direction in range(8):
            m = Native(exe, fixture.meta)
            m.map(CURRENT, STRIDE)
            m.map(CURRENT_LINK, STRIDE)
            m.put(CURRENT + 8, ENTRY)
            m.put(CURRENT + 12, CURRENT_LINK)
            m.put(CURRENT + 0x84, value)
            fixture.install(m, direction)
            start_frame(m, CURRENT)
            row = run_helper(m, graph, slots, fixture, CURRENT)
            row.update(value=value, direction=direction, prefix_stop=None)
            if row["reason"] == "returned":
                row["prefix_stop"] = finish_prefix(m, CURRENT)
            rows.append(row)
    require(len(rows) == len({(r["value"], r["direction"]) for r in rows}) == 56,
            "helper matrix")
    return dict(schema="stoneage.pet.tw10.outer-table.r1", exe_sha256=sha(exe),
                registration=context, helper_graph=graph_rows(graph, describe), slots=slots, cases=rows,
                controlled_controller_and_auxiliary=True, original_clock_verified=False,
                full_client_executed=False, npc_locked=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source-dir", type=Path, required=True)
    p.add_argument("--write", type=Path, required=True)
    a = p.parse_args()
    a.archive = None
    result = replay(load_inputs(a))
    a.write.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print("TW10_OUTER_TABLE", Counter((x["reason"], hex(x["stop"])) for x in result["cases"]))
    print("TW10_OUTER_REGISTRATION", result["registration"]["aligned_stores"])
