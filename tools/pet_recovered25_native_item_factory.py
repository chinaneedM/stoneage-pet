"""Observe the native Recovered25 factory and initializer in an isolated pool."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_wild_birth_preflight import code_symbols
from tools.pet_recovered25_wild_birth_replay import map_image


ROOT = Path(__file__).resolve().parents[1]
STACK = 0x21000000
INDEX = 0x22000000
TABLE = 0x23000000
POOL = 0x24000000
ARENA_BYTES = 0x28000
STOP = STACK + 0x100
DIAGNOSTIC = STACK + 0x200
ITEM_ID = 19624
TABLE_INDEX = 0x61B608
POOL_CURSOR = 0x5885CC
LOADER_WINDOW = (0x4F9110, 0x4F9A70)


def derive(archive, executable):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
    from unicorn.x86_const import (
        UC_X86_REG_EAX, UC_X86_REG_EFLAGS, UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_FPCW,
    )

    raw = executable.read_bytes()
    capture.verify_archive(archive, json.loads(capture.REPORT.read_bytes())["source_member"], raw)
    _, take, *_ = capture.original_image(raw, capture.SYMBOLS)
    pool = json.loads((ROOT / "evidence/source-screen/recovered25-native-item-pool-final.json").read_bytes())
    assert pool["exe_sha256"] == capture.EXE_SHA and pool["archive_sha256"] == capture.ARCHIVE_SHA
    stride = pool["observed_stride"]
    assert stride == 1924 and pool["linear_pool_stride_verified"] and pool["native_use_flag_verified"]
    cursor = POOL_CURSOR
    count = pool["verified_count_global"]
    windows = {}
    entries = {}
    names = {addr: name.lstrip("_") for name, addr, *_ in code_symbols(raw) if name != ".text"}
    disasm = Cs(CS_ARCH_X86, CS_MODE_32)
    disasm.detail = True
    callers = {}
    for name in ("ITEM_makeItemAndRegist", "ITEM_initExistItemsOne"):
        contract = pool["source_contract"][name]
        low, high = contract["window"]
        body = take(low, high - low)
        assert names[low] == name and sha256(body).hexdigest() == contract["sha256"]
        windows[name] = low, high
        entries[low] = name
        for instruction in disasm.disasm(body, low):
            if instruction.mnemonic == "call" and instruction.operands[0].type == X86_OP_IMM:
                address = instruction.operands[0].imm
                callers[address, instruction.address + instruction.size] = names.get(address)

    loader_start, loader_end = LOADER_WINDOW
    loader = take(loader_start, loader_end - loader_start)
    assert names[loader_start] == "ITEM_readItemConfFile"
    assert sha256(loader).hexdigest() == "ac30601ed06f17f49c3f1b43399d167346a3cf8414c5ea00cc65ae03256d205c"
    startup = next(disasm.disasm(take(0x401FA4, 5), 0x401FA4))
    assert startup.mnemonic == "call" and startup.operands[0].imm == loader_start

    def observe(occupied, template):
        cpu = Uc(UC_ARCH_X86, UC_MODE_32)
        map_image(cpu, raw)
        for base in (STACK, INDEX, POOL):
            cpu.mem_map(base, ARENA_BYTES)
        cpu.mem_map(TABLE, 4096)

        def write(addr, *values):
            cpu.mem_write(addr, struct.pack(f"<{len(values)}I", *values))

        def read(addr, size=1):
            return struct.unpack(f"<{size}I", cpu.mem_read(addr, 4 * size))

        write(TABLE_INDEX, INDEX, TABLE, ITEM_ID + 2)
        write(INDEX + ITEM_ID * 8, 1, 0)
        write(TABLE, ITEM_ID)
        write(pool["pool_pointer_global"], POOL)
        write(pool["pool_size_global"], len(occupied))
        write(count, sum(occupied))
        write(cursor, 0)
        for slot, used in enumerate(occupied):
            write(POOL + slot * stride, used)

        sp = STACK + 0x14000
        write(sp, STOP, template)
        for register, value in ((UC_X86_REG_ESP, sp), (UC_X86_REG_EFLAGS, 2), (UC_X86_REG_FPCW, 0x037F)):
            cpu.reg_write(register, value)
        pool_end = POOL + len(occupied) * stride
        before = [bytes(cpu.mem_read(POOL + slot * stride, stride)) for slot in range(len(occupied))]
        controlled = Counter()
        entries_seen = []

        def writable(addr, size):
            return (STACK <= addr and addr + size <= STACK + ARENA_BYTES
                    or POOL <= addr and addr + size <= pool_end
                    or addr in (count, cursor) and size == 4)

        def check_write(_machine, _access, addr, size, _value, _data):
            if not writable(addr, size):
                raise ValueError(f"write outside fixture: {addr:#x}/{size}")

        def dispatch(machine, addr, size, _data):
            if addr in entries:
                entries_seen.append(entries[addr])
            if any(low <= addr and addr + size <= high for low, high in windows.values()):
                return
            call_sp = machine.reg_read(UC_X86_REG_ESP)
            ret, dest, source, length = read(call_sp, 4)
            function = callers.get((addr, ret))
            value = 0
            if function in ("memcpy", "memset"):
                if length != 1920 or not writable(dest, length):
                    raise ValueError(f"unexpected copy destination: {dest:#x}/{length}")
                if function == "memcpy":
                    if not (source == TABLE or STACK <= source and source + length <= STACK + ARENA_BYTES):
                        raise ValueError(f"unexpected copy source: {source:#x}")
                    data = bytes(machine.mem_read(source, length))
                else:
                    data = bytes([source & 255]) * length
                machine.mem_write(dest, data)
                value = dest
            elif function == "getreent":
                value = DIAGNOSTIC
            elif function == "getFunctionPointerFromName":
                if not (STACK <= dest < STACK + ARENA_BYTES or POOL <= dest < pool_end):
                    raise ValueError("callback name outside fixture")
                if bytes(machine.mem_read(dest, 1)) != b"\0":
                    raise ValueError("fixture unexpectedly requests a callback")
            elif function not in ("CHAR_CHECKINDEX", "rand", "fprintf"):
                raise ValueError(f"unadmitted dependency at {addr:#x} from {ret:#x}")
            controlled[function] += 1
            machine.reg_write(UC_X86_REG_EAX, value)
            machine.reg_write(UC_X86_REG_ESP, call_sp + 4)
            machine.reg_write(UC_X86_REG_EIP, ret)

        cpu.hook_add(UC_HOOK_CODE, dispatch)
        cpu.hook_add(UC_HOOK_MEM_WRITE, check_write)
        cpu.emu_start(windows["ITEM_makeItemAndRegist"][0], STOP, count=18000)
        assert cpu.reg_read(UC_X86_REG_EIP) == STOP and cpu.reg_read(UC_X86_REG_ESP) == sp + 4
        result = struct.unpack("<i", struct.pack("<I", cpu.reg_read(UC_X86_REG_EAX)))[0]
        return {
            "input_id": template, "return_value": result, "native_entries": entries_seen,
            "controlled_dependencies": dict(controlled), "pool_use_count": read(count)[0],
            "pool_cursor": read(cursor)[0], "pool_first_two_words": [list(read(POOL + i * stride, 2)) for i in range(len(occupied))],
            "mutated_slots": [i for i, old in enumerate(before) if old != bytes(cpu.mem_read(POOL + i * stride, stride))],
        }

    allocated = observe((0, 1, 0, 1), ITEM_ID)
    full = observe((0, 1, 1, 1), ITEM_ID)
    missing = observe((0, 1, 0, 1), ITEM_ID + 1)
    native_path = ["ITEM_makeItemAndRegist", "ITEM_initExistItemsOne"]
    assert allocated["native_entries"] == full["native_entries"] == native_path
    assert allocated["return_value"] == 2 and allocated["mutated_slots"] == [2]
    assert allocated["pool_first_two_words"][2] == [1, ITEM_ID] and allocated["pool_use_count"] == 3
    assert missing["native_entries"] == native_path[:1]
    for case, count_before in ((full, 3), (missing, 2)):
        assert case["return_value"] == -1 and case["mutated_slots"] == [] and case["pool_use_count"] == count_before
    assert allocated["controlled_dependencies"]["rand"] == full["controlled_dependencies"]["rand"] == 66
    assert "rand" not in missing["controlled_dependencies"]
    return {
        "schema": "stoneage.pet.recovered25.native_item_factory_fixture.r1",
        "archive_sha256": capture.ARCHIVE_SHA, "exe_sha256": capture.EXE_SHA,
        "table_loader": {"window": list(LOADER_WINDOW), "sha256": sha256(loader).hexdigest(), "startup_direct_call": startup.address},
        "cases": {"allocated": allocated, "full": full, "missing_template": missing},
        "original_factory_executed": True, "table_fixture": "one synthetic runtime record bearing source item ID 19624",
        "original_item_source_rows_loaded": False, "original_owner_mutation_executed": False,
        "original_callback_executed": False, "full_quest_execution_verified": False,
        "historical_official_deployment_verified": False, "official_closures": 0, "npc_locked": True,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--exe", required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(derive(args.archive, args.exe), sort_keys=True))
