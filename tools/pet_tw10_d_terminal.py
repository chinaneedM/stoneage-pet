"""Continue actual D input at its terminal byte. Test link identity separately.

The linked-record experiment starts at a controlled entry in a fresh machine.
It makes no claim that a particular D stream selected the test global or slot.
"""
from collections import Counter
import json
import struct

from pet_tw10_d_return_trace import COMMON, follow
from pet_tw10_dispatch_layout import ACTORS, LINKS, SLOTS, STRIDE, TABLE, FIRST_TABLE
from pet_tw10_native_frame_replay import BASE, STACK, Native, require

RETURN_SHA = "6874298dcffb5636572c42a3d54fb1814e8e5d9ce3c863c03370688c007c836b"
READER_CALL = 0x436763
READER_RETURN = 0x436768
OUTER_ENTRY = 0x436d65
MODE = 0x465190
LINK_ADD = 0x436f22
NEXT_CALL = 0x436f28
SKIP = 0x436f3b
MODES = (-1, 0, 147, 148, 149, 150, 151)
MASK = 0xffffffff


def validate_terminal(payload, cursor, slot, amount):
    expected = f"BD {slot:X} 0 0 {amount:X}".encode("ascii")
    require(cursor == len(expected) and payload[:cursor+1] == expected + b"\0",
            "reader must start on the actual terminal, never a padding byte")


def link_offset(slot):
    # Bijection without fixed points. The same-index link is deliberately wrong.
    return ((7 * slot + 3) % SLOTS) * STRIDE


def put(buf, pos, value):
    struct.pack_into("<I", buf, pos, value & MASK)


def setup_arrays(first):
    actors = bytearray(SLOTS * STRIDE)
    links = bytearray(SLOTS * STRIDE)
    for slot in range(SLOTS):
        a, link = slot * STRIDE, link_offset(slot)
        for off, value in ((8, int(slot >= first)), (12, LINKS + link), (28, 120 + slot),
                           (0x124, 100297), (0x12c, 1)):
            put(actors, a + off, value)
        put(links, link + 0x124, 1000 + slot)
        put(links, link + 0x12c, -9 if slot % 2 else 7)
    return actors, links


def expected_effect(mode, first, actors, links):
    if mode not in (148, 149, 150) or first == SLOTS:
        return None
    a, link = first * STRIDE, link_offset(first)
    delta = -9 if first % 2 else 7
    put(actors, a + 28, 120 + first + delta)
    put(links, link + 0x124, 1000 + first + delta)
    return LINKS + link


def link_controls(exe):
    from pet_tw10_battle_object_trace import walk
    graph = walk(exe, BASE, [COMMON], low=COMMON, high=SKIP, budget=64)
    require(graph[LINK_ADD][1] == (NEXT_CALL,) and graph[NEXT_CALL][3] == 0x435ec0,
            "shared link block boundary")
    m = Native(exe, {})
    n = SLOTS * STRIDE
    table = b"".join(struct.pack("<I", ACTORS + i * STRIDE) for i in range(SLOTS))
    for addr, size in ((ACTORS, n), (LINKS, n), (TABLE, len(table)), (MODE, 4)):
        m.map(addr, size)
    m.u.mem_write(TABLE, table)
    writes = []

    def observe(u, access, address, size, value, _):
        writes.append((m.reg_read("EIP"), address, size))

    m.u.hook_add(m.uni.UC_HOOK_MEM_WRITE, observe)
    rows = []
    for mode in MODES:
        for first in range(SLOTS + 1):
            actors, links = setup_arrays(first)
            m.u.mem_write(ACTORS, bytes(actors))
            m.u.mem_write(LINKS, bytes(links))
            m.put(MODE, mode)
            m.reg_write("ESP", STACK)
            m.reg_write("EFLAGS", 2)
            selected = expected_effect(mode, first, actors, links)
            stop = NEXT_CALL if selected is not None else SKIP
            writes.clear()
            m.run(COMMON, stop, ["battle_common_link"], limit=512)
            require(m.u.mem_read(ACTORS, n) == actors and m.u.mem_read(LINKS, n) == links
                    and m.u.mem_read(TABLE, len(table)) == table, "actor vs linked-record bytes")
            if selected is not None:
                actor = ACTORS + first * STRIDE
                require(m.reg_read("ESP") == STACK - 4 and m.word(STACK - 4) == actor
                        and m.reg_read("ECX") == selected and m.word(actor + 0x124) == 100297,
                        "actor/link registers at next call")
                require(writes == [(0x436f10, STACK - 4, 4), (0x436f19, actor + 28, 4),
                                   (LINK_ADD, selected + 0x124, 4)], "shared link write target")
            else:
                require(not writes and m.reg_read("ESP") == STACK, "unexpected shared updates")
            rows.append(dict(controlled_global=mode, first_active=first if first < SLOTS else None,
                             stop=stop, actor_graphic_changed=False, linked_record=selected,
                             writes=list(writes)))
    require(len(rows) == 147 and sum(r["stop"] == NEXT_CALL for r in rows) == 60,
            "shared processing control coverage")
    return rows


class TerminalAudit:
    def __init__(self, trace, exe):
        from pet_tw10_first_command_helper import HELPER
        from pet_tw10_reader_dispatch_join import BUFFER, SIZE

        # The previous probe caught an undeclared access at the second
        # first-level target. Pin both independent witnesses. No stack range
        # is added, and this instruction is never executed in the D replay.
        require(struct.unpack_from("<I", exe, FIRST_TABLE - BASE + 4)[0] == OUTER_ENTRY,
                "first-table target changed")
        entry = trace.describe(trace.nodes[OUTER_ENTRY][0])
        require(entry["mnemonic"] == "mov" and entry["operands"] == [
                {"kind": "register", "name": "edx"},
                {"kind": "memory", "base": "esp", "index": None,
                 "scale": 1, "displacement": 32}], "unproven caller input changed")
        self.before_outer = {pc: node for pc, node in trace.nodes.items() if pc != OUTER_ENTRY}
        self.trace = trace
        self.buffer = BUFFER
        self.size = SIZE
        self.cases = []
        require(trace.nodes[READER_CALL][1] == (READER_RETURN,) and
                trace.nodes[READER_CALL][3] == HELPER, "next original command reader")

    def __call__(self, m, row):
        trace = self.trace
        slot, actor = row["actor_index"], row["actor"]
        link = LINKS + slot * STRIDE
        require(m.u.mem_read(link, 1) == b"O", "D linked state before continuation")
        trace(m, row)
        r = trace.cases[-1]
        require(m.reg_read("EIP") == r["stop"] == READER_CALL and r["esp_delta"] == 0
                and not r["actor_changed_bytes"] and r["link_changed_bytes"] == [slot * STRIDE]
                and m.u.mem_read(link, 1) == b"N", "post-selector linked byte")
        cursor = m.word(trace.cursor)
        payload = bytes(m.u.mem_read(self.buffer, self.size))
        validate_terminal(payload, cursor, slot, row["amount"])
        require(m.reg_read("EDI") == cursor == r["cursor_before"], "D reader origin")
        saved = {k: m.reg_read(k) for k in ("EBX", "EBP", "EDI", "ESI", "ESP")}
        eax = m.reg_read("EAX")
        m.run(READER_CALL, READER_RETURN, ["battle_d_return", "battle_first_command_helper"], limit=32)
        require(m.reg_read("EAX") == (eax | 255) and m.word(trace.cursor) == cursor + 1
                and all(m.reg_read(k) == v for k, v in saved.items())
                and bytes(m.u.mem_read(self.buffer, self.size)) == payload, "D terminal read/return")
        steps, accesses, stop = follow(m, self.before_outer, trace.ranges, READER_RETURN)
        require(stop == OUTER_ENTRY and m.reg_read("ESP") == STACK and OUTER_ENTRY not in steps,
                f"terminal path did not reach expected outer boundary {stop:#x}")
        callee = trace.nodes[stop][3] if stop in trace.nodes else None
        require(m.word(actor + 12) == link and m.word(TABLE + 4 * slot) == actor
                and m.word(actor + 0x124) == row["graphic"]
                and m.word(trace.counter) == row["counter"], "D identity after reader")
        self.cases.append(dict(warm=row["warm"], slot=slot, amount=row["amount"],
            linked_byte_before=0x4f, linked_byte_at_call=0x4e, terminal=cursor,
            reader_low_byte=255, cursor_after_reader=cursor+1, cursor_at_stop=m.word(trace.cursor),
            steps=steps, data_access=accesses, stop=stop, unexecuted_callee=callee,
            esp_delta=m.reg_read("ESP") - STACK))

    def write(self, path, exe, digest):
        require(digest == RETURN_SHA and len(self.cases) == 120, "D return scope changed")
        controls = link_controls(exe)
        nodes = self.trace.nodes
        visited = {a for row in self.cases for a in row["steps"] + [row["stop"]] if a in nodes}
        graph = [dict(**self.trace.describe(nodes[a][0]), successors=list(nodes[a][1]),
                      frontier=nodes[a][2], callee=nodes[a][3]) for a in sorted(visited)]
        receipt = dict(schema="stoneage.pet.tw10.d-terminal-and-link.r1", return_sha256=digest,
                       exe_sha256=self.trace.digest, cases=self.cases, visited_graph=graph,
                       first_table_index=1, outer_stack_offset=32, outer_entry_executed=False,
                       separate_common_entry_controls=controls, controlled_global_and_objects=True,
                       actual_d_to_controlled_common_cases=False, full_client_executed=False,
                       original_packet_schema_verified=False, wall_clock_verified=False,
                       npc_locked=True)
        path.write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
        print("TW10_D_TERMINAL", len(self.cases), sorted(Counter(hex(r["stop"]) for r in self.cases).items()))
        print("TW10_LINK_CONTROLS", len(controls), sorted(Counter(hex(r["stop"]) for r in controls).items()))
