"""Observe native pet and roster writes around the follow-placement boundary."""

import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_wild_birth_preflight import code_symbols
from tools.pet_recovered25_wild_birth_replay import map_image


POOL, STACK = 0x2A000000, 0x2B000000
STOP = STACK+0x100
START, END = 0x469530, 0x469D10
ROSTER = 0x1CBC
OWNER, PET, ROSTER_SLOT = 1, 2, 4


def derive(archive, executable):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
    from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EFLAGS, UC_X86_REG_EIP, UC_X86_REG_ESP

    raw = executable.read_bytes()
    capture.verify_archive(archive, json.loads(capture.REPORT.read_bytes())["source_member"], raw)
    _, take, *_ = capture.original_image(raw, capture.SYMBOLS)
    body = take(START, END-START)
    window_sha = sha256(body).hexdigest()
    assert window_sha == "31e795c18fb3916b3f923d956e6b3f86ef31f6e377b35294591be1cad88851b1"
    entries, starts = {}, defaultdict(set)
    for name, address, kind, storage, section in code_symbols(raw):
        if name != ".text":
            entries[address] = name.lstrip("_"), section
        if name.startswith("_") and (kind & 32 or storage in (2, 3)):
            starts[section].add(address)
    assert entries[START][0] == "PET_dropPetFollow"
    admitted = {"PET_dropPetFollow", "CHAR_getWorkInt", "CHAR_getCharPet", "CHAR_CHECKINDEX", "CHAR_getInt",
                "CHAR_getIntStrict", "CHAR_getDX", "CHAR_getDY", "CHAR_setWorkInt", "CHAR_setCharPet", "CHAR_setInt"}
    windows = [(address, min(end for end in starts[section] if end > address))
               for address, (name, section) in entries.items() if name in admitted]
    cs = Cs(CS_ARCH_X86, CS_MODE_32)
    cs.detail = True
    direct_calls = {(ins.operands[0].imm, ins.address+ins.size): entries[ins.operands[0].imm][0]
                    for ins in cs.disasm(body, START)
                    if ins.mnemonic == "call" and ins.operands[0].type == X86_OP_IMM}

    stride, work = capture.CHAR_STRIDE, capture.WORK_OFFSET
    pool_bytes = 4*stride

    def trial(*, battle=0, has_pet=True, object_result=None):
        cpu = Uc(UC_ARCH_X86, UC_MODE_32)
        map_image(cpu, raw)
        cpu.mem_map(POOL, (pool_bytes+4095)&~4095)
        cpu.mem_map(STACK, 0x10000)

        def put(address, *words):
            cpu.mem_write(address, struct.pack(f"<{len(words)}i", *words))

        def get(address, count=1):
            return struct.unpack(f"<{count}i", cpu.mem_read(address, count*4))

        owner, pet = POOL+OWNER*stride, POOL+PET*stride
        put(0x5AB500, 4)
        put(0x6C63F0, POOL)
        put(owner, 1)
        put(pet, 1)
        put(owner+work, battle)
        put(owner+work+0x74*4, -1)
        put(owner+ROSTER, -1, -1, -1, -1, PET if has_pet else -1)
        put(owner+4+4*4, 20, 120, 121, 3)
        put(owner+4+0x57*4, -1)
        before = bytes(cpu.mem_read(POOL, pool_bytes))
        sp = STACK+0xD000
        put(sp, STOP, OWNER, ROSTER_SLOT, -1, -1, -1)
        cpu.reg_write(UC_X86_REG_ESP, sp)
        cpu.reg_write(UC_X86_REG_EFLAGS, 2)
        writes, interactions, boundary = [], Counter(), []

        def require_fixture_write(_machine, _access, address, size, value, _data):
            if POOL <= address and address+size <= POOL+pool_bytes:
                actor, offset = divmod(address-POOL, stride)
                assert actor in (OWNER, PET) and size == 4
                writes.append([actor, offset, get(address)[0], struct.unpack("<i", struct.pack("<I", value&0xffffffff))[0]])
            elif not STACK <= address <= STACK+0x10000-size:
                raise ValueError(f"native write outside follow fixture at {address:#x}")

        def dispatch(machine, address, size, _data):
            if any(lo <= address and address+size <= hi for lo, hi in windows):
                return
            cur = machine.reg_read(UC_X86_REG_ESP)
            ret, = get(cur)
            name = direct_calls.get((address, ret))
            if name in ("MAP_walkAbleFromPoint", "MAP_getTopObj") or (name == "initObjectOne" and object_result is not None):
                interactions[name] += 1
                result = object_result if name == "initObjectOne" else int(name == "MAP_walkAbleFromPoint")
                machine.reg_write(UC_X86_REG_EAX, result & 0xffffffff)
                machine.reg_write(UC_X86_REG_ESP, cur+4)
                machine.reg_write(UC_X86_REG_EIP, ret)
                return
            if name not in ("initObjectOne", "CHAR_sendCToArroundCharacter"):
                raise ValueError(f"unadmitted placement dependency at {address:#x} from {ret:#x}")
            boundary.append(name)
            machine.emu_stop()

        cpu.hook_add(UC_HOOK_CODE, dispatch)
        cpu.hook_add(UC_HOOK_MEM_WRITE, require_fixture_write)
        cpu.emu_start(START, STOP, count=50000)
        returned = cpu.reg_read(UC_X86_REG_EIP) == STOP and cpu.reg_read(UC_X86_REG_ESP) == sp+4
        assert returned or len(boundary) == 1
        changed = bytes(cpu.mem_read(POOL, pool_bytes)) != before
        return {"native_return": cpu.reg_read(UC_X86_REG_EAX) if returned else None,
                "stopped_before": boundary[0] if boundary else None, "writes": writes,
                "controlled_dependencies": dict(interactions), "owner_roster": list(get(owner+ROSTER, 5)),
                "pet_floor_and_position": list(get(pet+0x14, 3)), "character_pool_changed": changed}

    cases = {"battle": trial(battle=1), "missing_pet": trial(has_pet=False), "before_object_creation": trial(),
             "object_failure": trial(object_result=-1), "object_success": trial(object_result=7)}
    for case in (cases["battle"], cases["missing_pet"], cases["object_failure"]):
        assert case["native_return"] == 0 and not case["writes"] and not case["character_pool_changed"]
    assert cases["before_object_creation"]["stopped_before"] == "initObjectOne"
    assert not cases["before_object_creation"]["writes"]
    success = cases["object_success"]
    assert success["stopped_before"] == "CHAR_sendCToArroundCharacter" and success["character_pool_changed"]
    assert success["writes"][:2] == [[PET, work+0x46*4, 0, 7], [OWNER, ROSTER+ROSTER_SLOT*4, PET, -1]]
    assert success["owner_roster"] == [-1]*5 and success["pet_floor_and_position"] == [20, 121, 122]
    return {"schema": "stoneage.pet.recovered25.native_follow_placement.r1", "archive_sha256": capture.ARCHIVE_SHA,
            "executable_sha256": capture.EXE_SHA, "native_window": [START, END], "window_sha256": window_sha,
            "cases": cases, "native_character_record_writes_executed": True,
            "map_query_and_object_creation_controlled": True, "actual_world_object_created": False,
            "original_notification_executed": False, "historical_official_deployment_verified": False,
            "official_closures": 0, "npc_locked": True}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--exe", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(derive(args.archive, args.exe), sort_keys=True))
