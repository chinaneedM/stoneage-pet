"""Replay native MAP_addNewObj with isolated tile and node storage.

The record offsets and globals are derived from the accepted entry report.
Allocation and diagnostics remain controlled; no live world map is used.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_native_map_link_entry import START, END, WINDOW_SHA, STACK, STACK_SIZE, STOP
from tools.pet_recovered25_wild_birth_preflight import code_symbols
from tools.pet_recovered25_wild_birth_replay import map_image

FLOOR_MAX, FLOOR_LOOKUP, MAP_RECORDS = 0x616638, 0x616628, 0x6165F8
LOOKUP, RECORD, TILES, NODES = 0x2E000000, 0x2E001000, 0x2E010000, 0x2E020000
WIDTH = HEIGHT = 128
TILE_BYTES = WIDTH*HEIGHT*4
OLD, NEW = NODES, NODES+0x100
FLOOR = 20


def derive(archive, executable):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_READ
    from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_EFLAGS
    raw = executable.read_bytes()
    capture.verify_archive(archive, json.loads(capture.REPORT.read_bytes())["source_member"], raw)
    _, take, *_ = capture.original_image(raw, capture.SYMBOLS)
    body = take(START, END-START)
    assert sha256(body).hexdigest() == WINDOW_SHA
    names = {addr: name.lstrip("_") for name, addr, *_ in code_symbols(raw) if name != ".text"}
    assert names[START] == "MAP_addNewObj"
    cs = Cs(CS_ARCH_X86, CS_MODE_32)
    cs.detail = True
    ins = list(cs.disasm(body, START))
    addresses = {i.address for i in ins}
    callsites = {(i.operands[0].imm, i.address+i.size): names.get(i.operands[0].imm)
                 for i in ins if i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM}

    def trial(*, args=(FLOOR, 121, 122, 2), seed=None, allocate=True, present=True):
        cpu = Uc(UC_ARCH_X86, UC_MODE_32)
        map_image(cpu, raw)
        cpu.mem_map(STACK, STACK_SIZE)
        cpu.mem_map(LOOKUP, 0x2000)
        cpu.mem_map(TILES, TILE_BYTES)
        cpu.mem_map(NODES, 0x1000)

        def put(addr, *values):
            cpu.mem_write(addr, struct.pack("<"+"I"*len(values), *(v&0xffffffff for v in values)))

        def get(addr, count=1):
            return struct.unpack("<"+"I"*count, cpu.mem_read(addr, count*4))

        put(FLOOR_MAX, FLOOR)
        put(FLOOR_LOOKUP, LOOKUP)
        put(MAP_RECORDS, RECORD)
        put(LOOKUP, *([-1]*(FLOOR+1)))
        if present:
            put(LOOKUP+FLOOR*4, 0)
        put(RECORD+4, WIDTH, HEIGHT)
        put(RECORD+0x54, TILES)
        if seed is not None:
            index, existing = seed
            assert 0 <= index < WIDTH*HEIGHT
            put(TILES+index*4, OLD)
            put(OLD, existing, 0)
        before_tiles = bytes(cpu.mem_read(TILES, TILE_BYTES))
        before_nodes = bytes(cpu.mem_read(NODES, 0x1000))
        before_records = bytes(cpu.mem_read(LOOKUP, 0x2000))
        sp = STACK+0xD000
        put(sp, STOP, *args)
        cpu.reg_write(UC_X86_REG_ESP, sp)
        cpu.reg_write(UC_X86_REG_EFLAGS, 2)
        calls, writes, tile_reads = [], [], []

        def read(_machine, _access, address, size, _value, _data):
            if TILES <= address < TILES+TILE_BYTES:
                assert size == 4 and (address-TILES)%4 == 0
                tile_reads.append((address-TILES)//4)

        def write(_machine, _access, address, size, value, _data):
            if STACK <= address <= STACK+STACK_SIZE-size:
                return
            if TILES <= address <= TILES+TILE_BYTES-size:
                kind, off = "tile", address-TILES
            elif address in (OLD, OLD+4, NEW, NEW+4):
                kind, off = "node", address-NODES
            else:
                raise ValueError(f"unadmitted map fixture write: {address:#x}/{size}")
            assert size == 4 and off%4 == 0
            writes.append([kind, off, get(address)[0], value&0xffffffff])

        def dispatch(machine, address, size, _data):
            if address in addresses and address+size <= END:
                return
            cur = machine.reg_read(UC_X86_REG_ESP)
            assert STACK <= cur <= STACK+STACK_SIZE-8
            ret, arg = get(cur, 2)
            name = callsites.get((address, ret))
            if name == "allocateMemory":
                assert not any(c["symbol"] == name for c in calls)
                # The requested length is observed, not inferred from the allocation result.
                assert 0 < arg <= 0x100
                value = NEW if allocate else 0
            elif name == "getreent":
                value = STACK+0x200
            elif name == "fprintf":
                value = 0
            else:
                raise ValueError(f"unadmitted map dependency {address:#x} from {ret:#x}")
            calls.append({"symbol": name, "return_site": ret, "first_stack_word": arg, "controlled_return": value})
            machine.reg_write(UC_X86_REG_EAX, value)
            machine.reg_write(UC_X86_REG_ESP, cur+4)
            machine.reg_write(UC_X86_REG_EIP, ret)

        cpu.hook_add(UC_HOOK_CODE, dispatch)
        cpu.hook_add(UC_HOOK_MEM_WRITE, write)
        cpu.hook_add(UC_HOOK_MEM_READ, read)
        cpu.emu_start(START, STOP, count=20000)
        assert cpu.reg_read(UC_X86_REG_EIP) == STOP and cpu.reg_read(UC_X86_REG_ESP) == sp+4
        assert bytes(cpu.mem_read(LOOKUP, 0x2000)) == before_records
        after_tiles = bytes(cpu.mem_read(TILES, TILE_BYTES))
        changed_tiles = [i for i in range(WIDTH*HEIGHT) if before_tiles[4*i:4*i+4] != after_tiles[4*i:4*i+4]]
        assert len(changed_tiles) <= 1
        chains = {}
        for idx in sorted(set(tile_reads+changed_tiles)):
            node, = get(TILES+4*idx)
            chain, seen = [], set()
            while node:
                assert node in (OLD, NEW) and node not in seen
                seen.add(node)
                object_id, successor = get(node, 2)
                chain.append({"node_offset": node-NODES, "object_id": object_id})
                node = successor
            chains[str(idx)] = chain
        return {"args": list(args), "return": struct.unpack("<i", struct.pack("<I", cpu.reg_read(UC_X86_REG_EAX)))[0],
                "tile_reads": sorted(set(tile_reads)), "changed_tiles": changed_tiles,
                "chains": chains, "writes": writes, "controlled_calls": calls,
                "nodes_changed": bytes(cpu.mem_read(NODES, 0x1000)) != before_nodes}

    empty = trial()
    assert len(empty["changed_tiles"]) == 1, empty
    idx = empty["changed_tiles"][0]
    assert empty["chains"][str(idx)] == [{"node_offset": NEW-NODES, "object_id": 2}], empty
    cases = {"empty": empty,
             "origin": trial(args=(FLOOR, 0, 0, 3)),
             "neighbor": trial(args=(FLOOR, 122, 122, 2)),
             "occupied": trial(seed=(idx, 1)),
             "duplicate": trial(seed=(idx, 2)),
             "empty_allocation_failure": trial(allocate=False),
             "occupied_allocation_failure": trial(seed=(idx, 1), allocate=False),
             "missing_floor": trial(present=False),
             "negative_floor": trial(args=(-1, 121, 122, 2)),
             "floor_above_max": trial(args=(FLOOR+1, 121, 122, 2)),
             "negative_x": trial(args=(FLOOR, -1, 122, 2)),
             "negative_y": trial(args=(FLOOR, 121, -1, 2)),
             "x_at_extent": trial(args=(FLOOR, WIDTH, 122, 2)),
             "y_at_extent": trial(args=(FLOOR, 121, HEIGHT, 2))}
    # Preserve measured behavior; only promote the individual gates actually met.
    def ids(key):
        return [row["object_id"] for row in cases[key]["chains"].get(str(idx), [])]
    def untouched(key):
        c = cases[key]
        return not c["changed_tiles"] and not c["nodes_changed"] and not c["writes"]
    def unchanged_with_idempotent_writes(key):
        c = cases[key]
        return not c["changed_tiles"] and not c["nodes_changed"] and all(w[2] == w[3] for w in c["writes"])
    invalid = ("missing_floor", "negative_floor", "floor_above_max", "negative_x", "negative_y", "x_at_extent", "y_at_extent")
    verified = {
        "native_empty_tile_link": True,
        "occupied_tile_preserves_both_objects": sorted(ids("occupied")) == [1, 2],
        "duplicate_does_not_create_second_link": ids("duplicate") == [2] and untouched("duplicate"),
        "allocation_failures_leave_fixture_unchanged": all(unchanged_with_idempotent_writes(key) for key in ("empty_allocation_failure", "occupied_allocation_failure")),
        "occupied_failure_exact_idempotent_write": cases["occupied_allocation_failure"]["writes"] == [["node", 4, 0, 0]],
        "empty_failure_no_writes": untouched("empty_allocation_failure"),
        "signed_return_contract": all(cases[k]["return"] == 1 for k in ("empty", "occupied", "origin", "neighbor")) and cases["duplicate"]["return"] == 0 and all(cases[k]["return"] == -1 for k in (*invalid, "empty_allocation_failure", "occupied_allocation_failure")),
        "eight_byte_node_allocation": all(c["first_stack_word"] == 8 for case in cases.values() for c in case["controlled_calls"] if c["symbol"] == "allocateMemory"),
        "invalid_floor_or_coordinates_leave_fixture_unchanged": all(untouched(key) for key in invalid),
        "distinct_neighbor_tile": len(cases["neighbor"]["changed_tiles"]) == 1 and cases["neighbor"]["changed_tiles"] != [idx],
        "origin_uses_first_tile": cases["origin"]["changed_tiles"] == [0],
    }
    return {"schema": "stoneage.pet.recovered25.native_map_link_fixture.r1", "archive_sha256": capture.ARCHIVE_SHA,
            "executable_sha256": capture.EXE_SHA, "window_sha256": WINDOW_SHA, "cases": cases,
            "verified_fixture_gates": verified, "allocator_and_diagnostics_controlled": True,
            "live_world_map_link_created": False, "follow_placement_joined": False,
            "original_notification_executed": False, "official_closures": 0, "npc_locked": True}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--exe", type=Path, required=True)
    args = parser.parse_args()
    result = derive(args.archive, args.exe)
    print(json.dumps(result, sort_keys=True), flush=True)
    assert all(result["verified_fixture_gates"].values()), result["verified_fixture_gates"]
