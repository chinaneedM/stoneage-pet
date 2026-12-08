"""Trace the starter selector's actual table references and configuration.
No inferred hometown mapping or actual grant claim; no original files emitted.
"""
import argparse
from bisect import bisect_right
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import struct

from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_wild_birth_preflight import code_symbols, describe_operand
from tools.pet_recovered25_wild_birth_replay import map_image
from tools.stoneage_recovered25_enemy_exp_binary_preflight import sections

ROOT = Path(__file__).resolve().parents[1]
TABLE = 0x61cf28
SELECTOR = 0x405c50


def derive(archive, exe):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_AC_WRITE
    from capstone.x86_const import X86_OP_MEM, X86_OP_IMM
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE
    from unicorn.x86_const import UC_X86_REG_ESP, UC_X86_REG_EAX, UC_X86_REG_EIP
    raw = exe.read_bytes()
    prior = json.loads(capture.REPORT.read_bytes())
    capture.verify_archive(archive, prior["source_member"], raw)
    receipt_path = ROOT / "evidence/source-screen/recovered25-starter-lookup-replay-receipt.json"
    receipt = json.loads(receipt_path.read_bytes())
    report_bytes = receipt_path.with_name("recovered25-starter-lookup-replay.json").read_bytes()
    assert sha256(report_bytes).hexdigest() == receipt["raw_sha256"]
    report = json.loads(report_bytes)
    assert report["exe_sha256"] == sha256(raw).hexdigest()
    assert report["selector"]["address"] == hex(SELECTOR)
    assert report["selector"]["operand_trace"][3]["operands"][1]["displacement"] == TABLE
    base, rows = sections(raw)
    syms = code_symbols(raw)
    starts = defaultdict(set)
    labels = defaultdict(set)
    for name, addr, kind, storage, section in syms:
        labels[addr].add(name)
        if name.startswith("_") and (kind & 0x20 or storage in (2, 3)):
            starts[section].add(addr)
    cs = Cs(CS_ARCH_X86, CS_MODE_32)
    cs.detail = True
    needle = struct.pack("<I", TABLE)
    references, unresolved = [], []
    for sec, (_, rva, size, offset, flags) in enumerate(rows, 1):
        if not flags & 0x20000000 or not size:
            continue
        payload = raw[offset:offset+size]
        addresses = sorted(starts[sec])
        groups = defaultdict(list)
        pos = payload.find(needle)
        while pos >= 0:
            addr = base+rva+pos
            idx = bisect_right(addresses, addr)-1
            if idx < 0:
                unresolved.append(hex(addr))
            else:
                groups[idx].append(addr)
            pos = payload.find(needle, pos+1)
        for idx, occurrences in groups.items():
            begin = addresses[idx]
            end = addresses[idx+1] if idx+1 < len(addresses) else base+rva+size
            block = payload[begin-base-rva:end-base-rva]
            decoded = list(cs.disasm(block, begin))
            for addr in occurrences:
                ins = next((x for x in decoded if x.address <= addr and addr+4 <= x.address+x.size), None)
                if ins is None:
                    unresolved.append(hex(addr))
                    continue
                operands = [op for op in ins.operands if (op.type == X86_OP_MEM and op.mem.disp == TABLE)
                            or (op.type == X86_OP_IMM and op.imm == TABLE)]
                if not operands:
                    unresolved.append(hex(addr))
                    continue
                references.append(dict(function=sorted(labels[begin]), function_address=hex(begin),
                    instruction_address=hex(ins.address), operation=ins.mnemonic,
                    operands=[describe_operand(op, ins) for op in ins.operands],
                    direct_memory_write=any(op.type == X86_OP_MEM and op.access & CS_AC_WRITE for op in operands),
                    instruction_sha256=sha256(bytes(ins.bytes)).hexdigest()))
    assert any(x["instruction_address"] == hex(SELECTOR+6) for x in references)
    # Only report explicit starter-related keys and numeric configuration tokens.
    setup = (exe.parent/"setup.cf").read_bytes()
    config = []
    for ordinal, line in enumerate(setup.splitlines(), 1):
        clean = line.strip()
        if not clean or clean.startswith((b"#", b";", b"//")):
            continue
        match = re.match(rb"([A-Za-z_][A-Za-z_0-9]*)[\s=,]+(.*)", clean)
        if match and re.search(rb"givepet|starterpet|newplayer.*pet|newchar.*pet", match[1], re.I):
            numeric = re.fullmatch(rb"[\s,;+-0-9]+", match[2])
            config.append(dict(line=ordinal, key=match[1].decode("ascii"),
                               numeric_tokens=[int(x) for x in re.findall(rb"[+-]?\d+", match[2])] if numeric else None,
                               line_sha256=sha256(line).hexdigest()))
    # Execute the actual selector for controlled table cells; no source initialization claim.
    cpu = Uc(UC_ARCH_X86, UC_MODE_32)
    map_image(cpu, raw)
    scratch = 0x20000000
    cpu.mem_map(scratch, 0x10000)
    original = bytes(cpu.mem_read(TABLE, 4))
    cases = []
    def guard(machine, address, size, data):
        if not SELECTOR <= address < SELECTOR+26:
            raise ValueError(f"unexpected selector instruction {address:#x}")
    hook = cpu.hook_add(UC_HOOK_CODE, guard)
    for value in (1, 2, 3, 4, 0, -1, -2147483648, 2147483647):
        cpu.mem_write(TABLE, struct.pack("<i", value))
        sp = scratch+0x8000
        cpu.mem_write(sp, struct.pack("<Ii", scratch+0x100, 0))
        cpu.reg_write(UC_X86_REG_ESP, sp)
        cpu.emu_start(SELECTOR, scratch+0x100, count=32)
        actual = struct.unpack("<i", struct.pack("<I", cpu.reg_read(UC_X86_REG_EAX)))[0]
        assert cpu.reg_read(UC_X86_REG_EIP) == scratch+0x100
        assert actual == (value if value > 0 else -1)
        cases.append(dict(controlled_cell=value, index=0, returned=actual))
    cpu.hook_del(hook)
    cpu.mem_write(TABLE, original)
    return dict(schema="stoneage.pet.recovered25.starter_selector_origin.r1",
        archive_sha256=capture.ARCHIVE_SHA, exe_sha256=sha256(raw).hexdigest(),
        prior_lookup_raw_sha256=receipt["raw_sha256"], table_address=hex(TABLE),
        direct_references=references, unresolved_literal_occurrences=unresolved,
        setup_sha256=sha256(setup).hexdigest(), starter_config_candidates=config,
        selector_cases=cases, actual_selector_executed=True, controlled_table=True,
        initialization_executed=False, indirect_writers_excluded=False,
        hometown_rule_verified=False, actual_grant_executed=False,
        full_original_process_started=False, historical_official_deployment_verified=False,
        original_assets_published=False, official_closures=0, npc_locked=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--archive", type=Path, required=True)
    p.add_argument("--exe", type=Path, required=True)
    a = p.parse_args()
    print(json.dumps(derive(a.archive, a.exe), sort_keys=True))
