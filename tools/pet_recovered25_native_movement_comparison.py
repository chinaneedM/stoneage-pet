"""Replay the two pinned original movement comparison blocks only.

The register is a controlled input at the comparison instruction; this is not
an invocation of CHAR_walk, a movement increment, or a live-world observation.
"""
import argparse
import json
from hashlib import sha256
from pathlib import Path

from tools import stoneage_capture_roster_source as capture
from tools import pet_recovered25_follow_lifecycle_static as static

SITES = ((4612963, 4612257, 4612974), (4613937, 4613637, 4613948))
VALUES = (-2147483648, -1, 0, 999, 1000, 1001, 2147483647)


def observe(archive, executable):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_32
    from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EIP, UC_X86_REG_EFLAGS
    prior = static.derive(archive, executable)
    raw = executable.read_bytes()
    _, take, *_ = capture.original_image(raw, capture.SYMBOLS)
    cs = Cs(CS_ARCH_X86, CS_MODE_32)
    outcomes = []
    for site, skip, enter in SITES:
        block = take(site, enter - site)
        ins = list(cs.disasm(block, site))
        assert [i.mnemonic for i in ins] == ["cmp", "jle"]
        assert ins[0].op_str == "eax, 0x3e8" and int(ins[1].op_str, 16) == skip
        for value in VALUES:
            cpu = Uc(UC_ARCH_X86, UC_MODE_32)
            start_page = min(site, skip) & ~4095
            end_page = (max(enter, skip) & ~4095) + 4096
            cpu.mem_map(start_page, end_page - start_page)
            cpu.mem_write(site, block)
            cpu.reg_write(UC_X86_REG_EAX, value & 0xffffffff)
            cpu.reg_write(UC_X86_REG_EFLAGS, 2)
            cpu.emu_start(site, enter, count=2)
            destination = cpu.reg_read(UC_X86_REG_EIP)
            assert destination == (enter if value > 1000 else skip)
            assert cpu.reg_read(UC_X86_REG_EAX) == value & 0xffffffff
            outcomes.append({"site": site, "controlled_counter": value,
                             "destination": destination, "pickup_branch_entered": destination == enter,
                             "block_sha256": sha256(block).hexdigest()})
    return {"schema": "stoneage.pet.recovered25.native_movement_comparison.r1",
            "archive_sha256": capture.ARCHIVE_SHA, "executable_sha256": capture.EXE_SHA,
            "walk_window_sha256": prior["windows"]["walk"]["sha256"],
            "cases": outcomes, "scope": "Two original cmp/jle blocks executed with controlled signed EAX; no full movement, reset, pickup or logout execution.",
            "official_closures": 0, "npc_locked": True}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive", type=Path, required=True)
    p.add_argument("--exe", type=Path, required=True)
    a = p.parse_args()
    print(json.dumps(observe(a.archive, a.exe), sort_keys=True))
