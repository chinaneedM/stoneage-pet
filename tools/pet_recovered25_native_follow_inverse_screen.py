"""Bounded same-executable source screen for follow recovery / map unlink.

No inverse operation is claimed executed. Retain named symbols, spans, hashes
and direct-call relations, not original binary bytes.
"""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re

from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_wild_birth_preflight import code_symbols

PATTERN = re.compile(r"^(?:PET_.*(?:follow|pickup|recover|return|take|get|del)|MAP_.*(?:del|remove|unlink).*obj|(?:end|del|delete|remove)Object.*)$", re.I)


def derive(archive, executable):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    raw = executable.read_bytes()
    capture.verify_archive(archive, json.loads(capture.REPORT.read_bytes())["source_member"], raw)
    _, take, *_ = capture.original_image(raw, capture.SYMBOLS)
    names, starts, rows = {}, defaultdict(set), []
    for name, addr, kind, storage, section in code_symbols(raw):
        if name != ".text":
            names[addr] = name.lstrip("_")
        if name.startswith("_") and (kind & 32 or storage in (2, 3)):
            starts[section].add(addr)
            if PATTERN.search(name.lstrip("_")):
                rows.append((name.lstrip("_"), addr, section))
    assert any(name == "PET_dropPetFollow" for name, _, _ in rows)
    assert len(rows) <= 80
    cs = Cs(CS_ARCH_X86, CS_MODE_32)
    cs.detail = True
    result = []
    for name, addr, section in sorted(set(rows), key=lambda r: (r[1], r[0])):
        successors = [x for x in starts[section] if x > addr]
        if not successors:
            result.append({"symbol": name, "address": addr, "excluded": "no next symbol"})
            continue
        end = min(successors)
        if end-addr > 0x4000:
            result.append({"symbol": name, "address": addr, "end": end, "excluded": "span over bounded limit"})
            continue
        body = take(addr, end-addr)
        instructions = list(cs.disasm(body, addr))
        calls = [{"site": i.address, "target": i.operands[0].imm,
                  "symbol": names.get(i.operands[0].imm)}
                 for i in instructions if i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM]
        result.append({"symbol": name, "address": addr, "end": end,
                       "window_sha256": sha256(body).hexdigest(),
                       "decoded_bytes": instructions[-1].address+instructions[-1].size-addr if instructions else 0,
                       "direct_calls": calls})
    return {"schema": "stoneage.pet.recovered25.native_follow_inverse_source_screen.r1",
            "archive_sha256": capture.ARCHIVE_SHA, "executable_sha256": capture.EXE_SHA,
            "scope_regex": PATTERN.pattern, "candidates": result,
            "inverse_function_executed": False, "live_world_map_link_created": False,
            "official_closures": 0, "npc_locked": True}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--exe", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(derive(args.archive, args.exe), sort_keys=True))
