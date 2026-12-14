"""Bounded dispatch-stack analysis and independent index-1 record controls.

A numeric offset is not an identity. Distinguish the caller's first stack
slot, the dispatcher's linked record, and actors referenced via the table.
The D replay still stops before the unproved caller input.
"""
import argparse
import json
from pathlib import Path
import struct

from pet_tw10_dispatch_layout import ACTORS, LINKS, TABLE, SLOTS, STRIDE, CURRENT, CURRENT_LINK, FIRST_TABLE
from pet_tw10_native_frame_replay import BASE, STACK, Native, load_inputs, require, sha
from pet_tw10_d_terminal import OUTER_ENTRY, link_offset, put
from pet_tw10_d_return_trace import COMMON

DISPATCH = 0x4362cd
RESTORE = 0x436fce
SAVED = ["ebx", "ebp", "esi", "edi"]
MATRIX = ((1, 1, 1), (1, 1, 249), (1, 1, 250), (1, 1, 255), (1, 1, 0),
          (1, 0, 1), (1, -1, 1), (1, -2147483648, 1), (0, 1, 1),
          (2, 2147483647, 129))


def stack_prefix(rows):
    """Account only for a straight, unambiguous stack prefix."""
    depth, saved, loads = 0, [], []
    for row in rows:
        op, args = row["mnemonic"], row["operands"]
        left = args[0] if args else {}
        if op == "push" and len(args) == 1 and left["kind"] == "register":
            saved.append(left["name"])
            depth += 4
        elif op == "sub" and len(args) == 2 and left.get("name") == "esp" and args[1].get("kind") == "immediate":
            if depth != 0 or args[1]["value"] != 12:
                return None
            depth += 12
        elif (left.get("name") in ("esp", "sp") or row.get("writes_stack_pointer")
              or op in ("pop", "enter", "leave", "call", "ret")):
            return None
        elif op == "mov" and len(args) == 2 and args[1].get("base") == "esp" and not args[1].get("index"):
            loads.append(dict(va=row["va"], to=left.get("name"),
                              entry_offset=args[1]["displacement"] - depth))
    if depth != 28 or saved != SAVED:
        return None
    return dict(stack_bytes=depth, saved=saved, loads=loads, outer_slot_at_entry=32-depth)


def source_witness(exe):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from capstone.x86_const import X86_REG_ESP
    from pet_tw10_battle_object_trace import describe, walk
    from pet_tw10_state2_helper_boundaries import executable_sections
    from pet_tw10_dispatch_prelude import transfer_candidates
    from pet_tw10_allocator_receive_bridge import candidate_xrefs

    sections = executable_sections(exe)
    require(struct.unpack_from("<I", exe, FIRST_TABLE-BASE+4)[0] == OUTER_ENTRY, "first table")
    post = walk(exe, BASE, [RESTORE], low=RESTORE, high=FIRST_TABLE)
    epilogue = [describe(post[pc][0]) for pc in sorted(post)]
    require([r["mnemonic"] for r in epilogue] == ["pop"]*4 + ["add", "ret"] and
            [r["operands"][0]["name"] for r in epilogue[:4]] == SAVED[::-1] and
            epilogue[4]["operands"] == [dict(kind="register", name="esp"),
                                       dict(kind="immediate", value=12)] and
            not epilogue[5]["operands"], "dispatch return stack")
    # Start after the previously identified parser cursor write at 43629a.
    # Look at every possible start. Do not accept alignment as a witness.
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    low = 0x43629f
    transfers = transfer_candidates(exe, sections, set(range(low, DISPATCH+1)))
    literals = candidate_xrefs(exe, sections, {hex(a): a for a in range(low, DISPATCH+1)})
    refs = {k: v for k, v in literals.items() if v}
    prefixes = []
    for entry in range(low, DISPATCH):
        rows = []
        for ins in md.disasm(exe[entry-BASE:DISPATCH-BASE], entry):
            if ins.mnemonic in ("int3", "ud2", "nop", "ret") or ins.mnemonic.startswith("j"):
                break
            row = describe(ins)
            row["writes_stack_pointer"] = X86_REG_ESP in ins.regs_access()[1]
            rows.append(row)
            if ins.address + ins.size == DISPATCH:
                layout = stack_prefix(rows)
                if layout:
                    prefixes.append(dict(entry=entry, layout=layout, code=rows,
                        direct_targets=[r["va"] for r in transfers if r["target"] == entry],
                        literal_sites=[r["va"] for r in refs.get(hex(entry), [])]))
    # Preserve structurally reachable predecessor candidates even if the
    # prologue is conditional and therefore fails the straight-line proof.
    alternatives = []
    for entry in sorted({r["target"] for r in transfers} | {int(a, 16) for a in refs}):
        if entry >= DISPATCH:
            continue
        try:
            nodes = walk(exe, BASE, [entry], low=entry, high=DISPATCH, budget=48)
        except ValueError:
            alternatives.append(dict(entry=entry, decoded=False))
            continue
        alternatives.append(dict(entry=entry, decoded=True,
            reaches=any(DISPATCH in n[1] for n in nodes.values()),
            graph=[dict(**describe(v[0]), successors=list(v[1]), frontier=v[2])
                   for _, v in sorted(nodes.items())]))
    return dict(epilogue=epilogue, prefixes=prefixes, transfer_candidates=transfers,
                exact_operand_candidates=refs, candidate_graphs=alternatives,
                outer_caller_execution_verified=False)


def cases():
    for slot in range(SLOTS):
        for active, value, state in MATRIX:
            yield (slot, active, value, state, 1, 1)
    for byte, word in ((0, 0), (0, 1), (1, 0), (255, 255), (255, 0xffffffff), (1, 257)):
        yield (SLOTS, 0, 0, 0, byte, word)


def reference(slot, active, value, state, byte, word):
    if byte != word:
        return [], False
    match = slot < SLOTS and active != 0 and value > 0 and 0 < state < 250
    return list(range(slot+1 if match else SLOTS)), not match


def controls(exe):
    m = Native(exe, {})
    size = (SLOTS + 1)*STRIDE
    for p, n in ((ACTORS, size), (LINKS, size), (TABLE, 4*SLOTS)):
        m.map(p, n)
    table = b"".join(struct.pack("<I", ACTORS + i*STRIDE) for i in range(SLOTS))
    m.u.mem_write(TABLE, table)
    visited, writes, reads = [], [], []

    def observe(u, access, address, width, value, _):
        pc = m.reg_read("EIP")
        if access == m.uni.UC_MEM_WRITE:
            writes.append((pc, address, width))
        elif pc == OUTER_ENTRY or pc == 0x436d6b:
            reads.append((pc, address, width))
        elif pc == 0x436d83:
            visited.append(address)

    m.u.hook_add(m.uni.UC_HOOK_MEM_READ | m.uni.UC_HOOK_MEM_WRITE, observe)
    out = []
    for spec in cases():
        slot, active, value, state, byte, word = spec
        actors = bytearray(size)
        links = bytearray(size)
        for index in range(SLOTS):
            p = index*STRIDE
            put(actors, p+12, LINKS + link_offset(index))
            put(actors, p+8, active if index == slot else 0)
            put(actors, p+0x64, value if index == slot else 1)
            links[link_offset(index)] = state if index == slot else 1
        control = SLOTS*STRIDE
        put(actors, control+12, CURRENT_LINK)
        put(links, control, 0x88776655)
        put(links, control+0x54, 0xaa223300 | byte)
        put(links, control+0x58, word)
        m.u.mem_write(ACTORS, bytes(actors))
        m.u.mem_write(LINKS, bytes(links))
        # Standalone controlled pointer and unrelated register values.
        m.put(STACK+32, CURRENT)
        for k, v in (("ESP", STACK), ("ESI", ACTORS), ("EBP", ACTORS+STRIDE),
                     ("EDX", ACTORS+2*STRIDE), ("EBX", 0), ("EFLAGS", 2)):
            m.reg_write(k, v)
        reads.clear()
        writes.clear()
        visited.clear()
        m.run(OUTER_ENTRY, COMMON, ["battle_outer_control"], limit=512)
        scan, clear = reference(*spec)
        require(reads == [(OUTER_ENTRY, STACK+32, 4), (0x436d6b, CURRENT+12, 4)],
                "outer pointer source " + str(reads))
        require(visited == [TABLE+4*i for i in scan], "table coverage " + str(spec))
        if clear:
            links[control] = 0
        require(writes == ([(0x436db5, CURRENT_LINK, 1)] if clear else []),
                "control byte write " + str((spec, writes)))
        require(m.u.mem_read(ACTORS, size) == actors and m.u.mem_read(LINKS, size) == links and
                m.u.mem_read(TABLE, len(table)) == table and m.reg_read("ESP") == STACK and
                m.word(STACK+32) == CURRENT, "index-1 control drift")
        out.append(dict(inputs=list(spec), scanned=len(visited), cleared=bool(writes)))
    require(len(out) == len(set(tuple(r["inputs"]) for r in out)) == 206, "index-1 matrix")
    return out


def replay(data):
    exe = data["source/sa_3.exe"]
    witness = source_witness(exe)
    rows = controls(exe)
    return dict(schema="stoneage.pet.tw10.outer-dispatch-audit.r1", exe_sha256=sha(exe),
                witness=witness, separate_controls=rows, controlled_stack_argument=True,
                continued_d_execution=False, real_packet_schema_verified=False,
                full_client_executed=False, npc_locked=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source-dir", type=Path, required=True)
    p.add_argument("--write", type=Path, required=True)
    a = p.parse_args()
    a.archive = None
    r = replay(load_inputs(a))
    a.write.write_text(json.dumps(r, sort_keys=True, indent=2) + "\n")
    w = r["witness"]
    print("TW10_OUTER_WITNESS", [(hex(x["entry"]), x["layout"]) for x in w["prefixes"]],
          list(w["exact_operand_candidates"]))
    print("TW10_OUTER_CONTROLS", len(r["separate_controls"]),
          sum(x["cleared"] for x in r["separate_controls"]))
