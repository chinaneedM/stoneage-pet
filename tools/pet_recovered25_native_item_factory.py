"""Observe the native Recovered25 factory and initializer in an isolated pool."""

import argparse
from collections import Counter
from dataclasses import dataclass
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
FUNCTION_TABLE = 0x55E240
FUNCTION_TABLE_SIZE = 274 * 40
FUNCTION_HASH_FIELD = FUNCTION_TABLE + 36
FUNCTION_REGISTRY = {
    "initFunctionTable": (0x417700, 0x4177F0),
    "getFunctionPointerFromName": (0x4177F0, 0x417860),
    "hashpjw": (0x4075E0, 0x407630),
    "checkStringsUnique": (0x407B50, 0x407BF0),
}
CHARACTER_FIELD_GETTER = (0x4F76E0, 0x4F7780)


@dataclass(frozen=True)
class LoadedItemTables:
    index_bytes: bytes
    table_bytes: bytes
    source_missing_id: int


def derive(archive, executable, *, loaded_tables=None, dispatch_probe=False):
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
    native_path = ["ITEM_makeItemAndRegist", "ITEM_initExistItemsOne"]
    for name in native_path:
        contract = pool["source_contract"][name]
        low, high = contract["window"]
        body = take(low, high - low)
        assert names[low] == name and sha256(body).hexdigest() == contract["sha256"]
        windows[name] = low, high
        entries[low] = name
    if loaded_tables is not None:
        windows.update(FUNCTION_REGISTRY)
        windows["ITEM_getChar"] = CHARACTER_FIELD_GETTER
    for name, (low, high) in windows.items():
        assert names[low] == name
        body = take(low, high - low)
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

    missing_id = ITEM_ID + 1
    if loaded_tables is not None:
        assert len(loaded_tables.index_bytes) % 8 == 0
        flags = [active for active, _ in struct.iter_unpack("<II", loaded_tables.index_bytes)]
        missing_id = loaded_tables.source_missing_id
        assert flags[ITEM_ID] == 1 and flags[missing_id] == 0

    def observe(occupied, template):
        cpu = Uc(UC_ARCH_X86, UC_MODE_32)
        map_image(cpu, raw)
        for base in (STACK, POOL):
            cpu.mem_map(base, ARENA_BYTES)

        def write(addr, *values):
            cpu.mem_write(addr, struct.pack(f"<{len(values)}I", *values))

        def read(addr, size=1):
            return struct.unpack(f"<{size}I", cpu.mem_read(addr, 4 * size))

        if loaded_tables is None:
            table = TABLE
            table_size = 4096
            cpu.mem_map(INDEX, ARENA_BYTES)
            cpu.mem_map(table, table_size)
            write(TABLE_INDEX, INDEX, table, ITEM_ID + 2)
            write(INDEX + ITEM_ID * 8, 1, 0)
            write(table, ITEM_ID)
        else:
            table = 0x25000000
            table_size = len(loaded_tables.table_bytes)
            cpu.mem_map(INDEX, (len(loaded_tables.index_bytes)+4095) & ~4095)
            cpu.mem_map(table, (table_size+4095) & ~4095)
            cpu.mem_write(INDEX, loaded_tables.index_bytes)
            cpu.mem_write(table, loaded_tables.table_bytes)
            write(TABLE_INDEX, INDEX, table, len(flags))
        write(pool["pool_pointer_global"], POOL)
        write(pool["pool_size_global"], len(occupied))
        write(count, sum(occupied))
        write(cursor, 0)
        for slot, used in enumerate(occupied):
            write(POOL + slot * stride, used)

        sp = STACK + 0x14000
        pool_end = POOL + len(occupied) * stride
        before = [bytes(cpu.mem_read(POOL + slot * stride, stride)) for slot in range(len(occupied))]
        controlled = Counter()
        entries_seen = []
        initializing_registry = False

        def writable(addr, size):
            return (STACK <= addr and addr + size <= STACK + ARENA_BYTES
                    or POOL <= addr and addr + size <= pool_end
                    or addr in (count, cursor) and size == 4
                    or initializing_registry and size == 4 and FUNCTION_HASH_FIELD <= addr < FUNCTION_TABLE+FUNCTION_TABLE_SIZE
                    and (addr-FUNCTION_HASH_FIELD)%40 == 0)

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
                    if not (table <= source and source + length <= table+table_size
                            or STACK <= source and source + length <= STACK + ARENA_BYTES):
                        raise ValueError(f"unexpected copy source: {source:#x}")
                    data = bytes(machine.mem_read(source, length))
                else:
                    data = bytes([source & 255]) * length
                machine.mem_write(dest, data)
                value = dest
            elif function == "getreent":
                value = DIAGNOSTIC
            elif function == "strcmp" and loaded_tables is not None:
                a = bytes(machine.mem_read(dest, 32)).split(b"\0", 1)[0]
                b = bytes(machine.mem_read(source, 32)).split(b"\0", 1)[0]
                value = (a > b) - (a < b)
            elif function == "getFunctionPointerFromName":
                if not (STACK <= dest < STACK + ARENA_BYTES or POOL <= dest < pool_end):
                    raise ValueError("callback name outside fixture")
                if bytes(machine.mem_read(dest, 1)) != b"\0":
                    raise ValueError("fixture unexpectedly requests a callback")
            elif function not in ("CHAR_CHECKINDEX", "rand", "fprintf"):
                raise ValueError(f"unadmitted dependency at {addr:#x} from {ret:#x}")
            controlled[function] += 1
            machine.reg_write(UC_X86_REG_EAX, value & 0xFFFFFFFF)
            machine.reg_write(UC_X86_REG_ESP, call_sp + 4)
            machine.reg_write(UC_X86_REG_EIP, ret)

        dispatch_hook = cpu.hook_add(UC_HOOK_CODE, dispatch)
        write_hook = cpu.hook_add(UC_HOOK_MEM_WRITE, check_write)

        def run(entry, limit, *arguments):
            write(sp, STOP, *arguments)
            for register, value in ((UC_X86_REG_ESP, sp), (UC_X86_REG_EFLAGS, 2), (UC_X86_REG_FPCW, 0x037F)):
                cpu.reg_write(register, value)
            cpu.emu_start(windows[entry][0], STOP, count=limit)
            assert cpu.reg_read(UC_X86_REG_EIP) == STOP and cpu.reg_read(UC_X86_REG_ESP) == sp + 4
            return struct.unpack("<i", struct.pack("<I", cpu.reg_read(UC_X86_REG_EAX)))[0]

        if loaded_tables is not None:
            initializing_registry = True
            assert run("initFunctionTable", 1_000_000) == 1
            initializing_registry = False
            controlled.clear()
        result = run("ITEM_makeItemAndRegist", 18000, template)
        observed = {
            "input_id": template, "return_value": result, "native_entries": entries_seen,
            "controlled_dependencies": dict(controlled), "pool_use_count": read(count)[0],
            "pool_cursor": read(cursor)[0], "pool_first_two_words": [list(read(POOL + i * stride, 2)) for i in range(len(occupied))],
            "mutated_slots": [i for i, old in enumerate(before) if old != bytes(cpu.mem_read(POOL + i * stride, stride))],
        }
        if result >= 0 and loaded_tables is not None:
            slot = POOL + result*stride
            use_callback = read(slot+0x76C)[0]
            observed["instance_numeric_prefix"] = list(read(slot+4, 7))
            observed["instance_use_callback_symbol"] = names.get(use_callback)
            assert use_callback and observed["instance_use_callback_symbol"]
            argument_pointer = run("ITEM_getChar", 1000, result, 3)
            assert argument_pointer == slot+0x1CC
            argument = bytes(cpu.mem_read(argument_pointer, 64)).split(b"\0", 1)[0]
            observed["instance_use_argument"] = int(argument)
            cpu.hook_del(dispatch_hook)
            cpu.hook_del(write_hook)
            from tools.pet_recovered25_native_pet_follow import observe_follow

            observed["follow_item_use"] = observe_follow(
                cpu, take, names, use_callback, result, argument_pointer, observed["instance_use_argument"],
            )
            if dispatch_probe:
                from tools.pet_recovered25_native_follow_dispatch import observe_dispatch
                probe = dispatch_probe if callable(dispatch_probe) else observe_dispatch
                observed["follow_dispatch"] = probe(
                    cpu, take, raw, names, use_callback, result, argument_pointer,
                    observed["instance_use_argument"], POOL, stride, len(occupied), count,
                )
        return observed

    allocated = observe((0, 1, 0, 1), ITEM_ID)
    full = observe((0, 1, 1, 1), ITEM_ID)
    missing = observe((0, 1, 0, 1), missing_id)
    assert allocated["native_entries"] == full["native_entries"] == native_path
    assert allocated["return_value"] == 2 and allocated["mutated_slots"] == [2]
    assert allocated["pool_first_two_words"][2] == [1, ITEM_ID] and allocated["pool_use_count"] == 3
    assert missing["native_entries"] == native_path[:1]
    for case, count_before in ((full, 3), (missing, 2)):
        assert case["return_value"] == -1 and case["mutated_slots"] == [] and case["pool_use_count"] == count_before
    assert allocated["controlled_dependencies"]["rand"] == full["controlled_dependencies"]["rand"] == 66
    assert "rand" not in missing["controlled_dependencies"]
    report = {
        "schema": "stoneage.pet.recovered25.native_item_factory_fixture.r1",
        "archive_sha256": capture.ARCHIVE_SHA, "exe_sha256": capture.EXE_SHA,
        "table_loader": {"window": list(LOADER_WINDOW), "sha256": sha256(loader).hexdigest(), "startup_direct_call": startup.address},
        "cases": {"allocated": allocated, "full": full, "missing_template": missing},
        "original_factory_executed": True, "table_fixture": "one synthetic runtime record bearing source item ID 19624",
        "original_item_source_rows_loaded": False, "original_owner_mutation_executed": False,
        "original_callback_executed": False, "full_quest_execution_verified": False,
        "historical_official_deployment_verified": False, "official_closures": 0, "npc_locked": True,
    }
    if loaded_tables is not None:
        report.update(schema="stoneage.pet.recovered25.native_item_factory_loaded.r1",
                      table_fixture="byte-for-byte tables emitted by the native loader",
                      original_item_source_rows_loaded=True, original_callback_registry_executed=True,
                      original_callback_executed=True,
                      loaded_index_sha256=sha256(loaded_tables.index_bytes).hexdigest(),
                      loaded_table_sha256=sha256(loaded_tables.table_bytes).hexdigest())
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--exe", required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(derive(args.archive, args.exe), sort_keys=True))
