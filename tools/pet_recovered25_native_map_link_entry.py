"""Source-qualified MAP_addNewObj dependency and bounded entry probe.

No invented map layout, tile records, allocation results or game-world writes.
This is preparation for the native tile-list replay, not that replay itself.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_wild_birth_preflight import code_symbols
from tools.pet_recovered25_wild_birth_replay import map_image

START, END = 0x4F5640, 0x4F5840
WINDOW_SHA = "5ec670350d3c16cfa83edf298ca371a7002450811fa2401bdf4a2c19a559195a"
STACK, STACK_SIZE = 0x2D000000, 0x10000
STOP = STACK+0x100


def derive(archive, executable):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_GRP_JUMP, CS_GRP_CALL
    from capstone.x86_const import X86_OP_IMM, X86_OP_MEM
    from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
    from unicorn.x86_const import UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_EFLAGS, UC_X86_REG_EAX

    raw = executable.read_bytes()
    capture.verify_archive(archive, json.loads(capture.REPORT.read_bytes())["source_member"], raw)
    _, take, *_ = capture.original_image(raw, capture.SYMBOLS)
    body = take(START, END-START)
    assert len(body) == END-START and sha256(body).hexdigest() == WINDOW_SHA
    names = {}
    for name, address, kind, storage, section in code_symbols(raw):
        if name != ".text":
            names[address] = name.lstrip("_")
    assert names[START] == "MAP_addNewObj"
    cs = Cs(CS_ARCH_X86, CS_MODE_32)
    cs.detail = True
    instructions = list(cs.disasm(body, START))
    assert instructions and instructions[0].address == START
    calls, branches, memory, returns = [], [], [], []
    for ins in instructions:
        direct = bool(ins.operands and ins.operands[0].type == X86_OP_IMM)
        if ins.group(CS_GRP_CALL):
            dest = ins.operands[0].imm if direct else None
            calls.append({"site": ins.address, "return_site": ins.address+ins.size,
                          "target": dest, "symbol": names.get(dest)})
        elif ins.group(CS_GRP_JUMP):
            dest = ins.operands[0].imm if direct else None
            branches.append({"site": ins.address, "condition": ins.mnemonic,
                             "target": dest, "within_window": dest is not None and START <= dest < END})
        elif ins.mnemonic.startswith("ret"):
            returns.append(ins.address)
        for i, operand in enumerate(ins.operands):
            if operand.type == X86_OP_MEM and ins.mnemonic != "lea":
                m = operand.mem
                memory.append({"site": ins.address, "operand": i, "base": ins.reg_name(m.base) or None,
                               "index": ins.reg_name(m.index) or None, "scale": m.scale,
                               "displacement": m.disp, "width": operand.size, "access": operand.access})
    assert calls and branches and returns
    callsites = {(c["target"], c["return_site"]): c for c in calls if c["target"] is not None}
    instruction_addresses = {i.address for i in instructions}

    def entry_trial(args):
        cpu = Uc(UC_ARCH_X86, UC_MODE_32)
        map_image(cpu, raw)
        cpu.mem_map(STACK, STACK_SIZE)
        sp = STACK+0xD000
        cpu.mem_write(sp, struct.pack("<I4i", STOP, *args))
        cpu.reg_write(UC_X86_REG_ESP, sp)
        cpu.reg_write(UC_X86_REG_EFLAGS, 2)
        observed = {"args": list(args), "steps": 0, "boundary": None}

        def dispatch(machine, address, size, _data):
            observed["steps"] += 1
            if address in instruction_addresses and address+size <= END:
                return
            cur = machine.reg_read(UC_X86_REG_ESP)
            ret = struct.unpack("<I", machine.mem_read(cur, 4))[0] if STACK <= cur <= STACK+STACK_SIZE-4 else None
            dependency = callsites.get((address, ret))
            observed["boundary"] = {"kind": "external_call" if dependency else "unadmitted_execution",
                                    "address": address, "return_site": ret,
                                    "symbol": dependency["symbol"] if dependency else None}
            if dependency and STACK <= cur <= STACK+STACK_SIZE-20:
                observed["boundary"]["raw_stack_words"] = list(struct.unpack("<4i", machine.mem_read(cur+4, 16)))
            machine.emu_stop()

        def guard(machine, access, address, size, value, _data):
            if not STACK <= address <= STACK+STACK_SIZE-size:
                observed["boundary"] = {"kind": "non_stack_write_not_admitted", "address": address, "size": size}
                machine.emu_stop()

        cpu.hook_add(UC_HOOK_CODE, dispatch)
        cpu.hook_add(UC_HOOK_MEM_WRITE, guard)
        try:
            cpu.emu_start(START, STOP, count=2000)
        except UcError as err:
            observed["emulator_error"] = str(err)
        returned = cpu.reg_read(UC_X86_REG_EIP) == STOP and cpu.reg_read(UC_X86_REG_ESP) == sp+4
        observed["native_return_without_map_fixture"] = cpu.reg_read(UC_X86_REG_EAX) if returned else None
        observed["returned"] = returned
        if not returned and observed["boundary"] is None and "emulator_error" not in observed:
            observed["boundary"] = {"kind": "instruction_limit"}
        return observed

    # Input order derives from the accepted placement call; these are probes,
    # not assertions that a floor or coordinate is valid in a live world.
    cases = {label: entry_trial(args) for label, args in {
        "placement_input": (20, 121, 122, 2),
        "negative_floor": (-1, 121, 122, 2),
        "negative_x": (20, -1, 122, 2),
        "negative_y": (20, 121, -1, 2),
        "negative_object": (20, 121, 122, -1),
    }.items()}
    return {
        "schema": "stoneage.pet.recovered25.native_map_link_entry.r1",
        "archive_sha256": capture.ARCHIVE_SHA, "executable_sha256": capture.EXE_SHA,
        "symbol": names[START], "window": [START, END], "window_sha256": WINDOW_SHA,
        "linear_decoded_bytes": instructions[-1].address+instructions[-1].size-START,
        "direct_and_indirect_calls": calls, "branches": branches, "memory_operands": memory,
        "return_sites": returns, "isolated_entry_cases": cases,
        "map_fixture_initialized": False, "actual_tile_list_insertion_executed": False,
        "allocation_failure_and_duplicate_behavior_verified": False,
        "original_notification_executed": False, "official_closures": 0, "npc_locked": True,
        "next": "Use observed dependencies and memory accesses to construct a bounded map and allocator fixture, then verify actual tile-list writes and failure paths before joining follow placement."
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--exe", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(derive(args.archive, args.exe), sort_keys=True))
