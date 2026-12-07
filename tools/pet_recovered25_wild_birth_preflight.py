"""Locate the exact recovered25 ordinary enemy creator and its source operands.

Read only authenticated PE bytes; no raw executable, disassembly listing, or
original asset is emitted. Static address/field candidates are not execution.
The existing descendant-source creator and capture receipts are not rerun.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture
from tools.stoneage_recovered25_enemy_exp_binary_preflight import sections

FIELDS = {"level":8, "vital":12, "strength":13, "toughness":14,
          "dexterity":15, "modai":17, "variable_ai":18,
          "template":53, "allocpoint":61, "petrank":65}
CREATOR = "_ENEMY_createEnemy"
ALLOCATOR = "_CHAR_initCharOneArray"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def code_symbols(raw):
    base, rows = sections(raw)
    pe = struct.unpack_from("<I", raw, 60)[0]
    ptr, count = struct.unpack_from("<II", raw, pe + 12)
    strings = ptr + 18 * count
    result = []
    i = 0
    while i < count:
        p = ptr + 18 * i
        name = raw[p:p+8]
        if name[:4] == b"\0"*4:
            start = strings + struct.unpack_from("<I", name, 4)[0]
            name = raw[start:raw.index(b"\0", start)]
        name = name.rstrip(b"\0").decode("ascii", "strict")
        value, section, typ, storage, aux = struct.unpack_from("<IhHBB", raw, p+8)
        if 0 < section <= len(rows):
            _, rva, size, _, flags = rows[section-1]
            if flags & 0x20000000 and 0 <= value < size:
                result.append((name, base+rva+value, typ, storage, section))
        i += 1 + aux
    return result


def describe_operand(op, insn):
    from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
    if op.type == X86_OP_IMM:
        return {"immediate":op.imm}
    if op.type == X86_OP_REG:
        return {"register":insn.reg_name(op.reg)}
    if op.type == X86_OP_MEM:
        return {"base":insn.reg_name(op.mem.base) if op.mem.base else None,
                "index":insn.reg_name(op.mem.index) if op.mem.index else None,
                "scale":op.mem.scale, "displacement":op.mem.disp,
                "width":op.size}
    return {"type":op.type}


def derive(archive, exe):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_AC_WRITE
    from capstone.x86_const import X86_OP_MEM, X86_OP_IMM, X86_REG_EBP
    raw = exe.read_bytes()
    _, take, _, _, _ = capture.original_image(raw, capture.SYMBOLS)
    prior = json.loads(capture.REPORT.read_bytes())
    capture.verify_archive(archive, prior["source_member"], raw)
    syms = code_symbols(raw)
    creator = [s for s in syms if s[0] == CREATOR]
    allocator = [s for s in syms if s[0] == ALLOCATOR]
    if len(creator) != 1 or len(allocator) != 1:
        raise ValueError("exact creator/allocator symbol missing or ambiguous")
    _, start, _, _, sec = creator[0]
    end_candidates = sorted({s[1] for s in syms if s[4] == sec and s[1] > start
                            and (s[2] & 0x20 or (s[3] in (2,3) and s[0].startswith("_")))})
    if not end_candidates or not 0 < end_candidates[0]-start <= 16384:
        raise ValueError("creator boundary unresolved")
    end = end_candidates[0]
    data = take(start, end-start)
    cs = Cs(CS_ARCH_X86, CS_MODE_32)
    cs.detail = True
    insns = list(cs.disasm(data, start))
    if not insns or insns[-1].address+insns[-1].size != end:
        raise ValueError("creator linear decode incomplete")
    names = {}
    for name, va, *_ in syms:
        names.setdefault(va, []).append(name)
    calls = []
    alloc_indices = []
    for i, insn in enumerate(insns):
        if insn.mnemonic == "call" and len(insn.operands) == 1 and insn.operands[0].type == X86_OP_IMM:
            target = insn.operands[0].imm
            calls.append({"va":insn.address,"target":target,
                          "symbols":sorted(set(names.get(target,[]))),
                          "sha256":sha(bytes(insn.bytes))})
            if target == allocator[0][1]:
                alloc_indices.append(i)
    if len(alloc_indices) != 1:
        raise ValueError("unique direct allocator call not found")
    ai = alloc_indices[0]
    # Candidate local record address must be taken immediately before allocator.
    # EBP-relative stores are only a static candidate, not dataflow proof.
    frame_bases = sorted({op.mem.disp for insn in insns[max(0,ai-16):ai]
                         if insn.mnemonic == "lea" for op in insn.operands
                         if op.type == X86_OP_MEM and op.mem.base == X86_REG_EBP
                         and not op.mem.index and op.mem.disp < 0})
    field_candidates = []
    for frame in frame_bases:
        fields = {}
        for name, number in FIELDS.items():
            disp = frame+4+number*4
            writes = []
            for insn in insns[:ai]:
                if not insn.operands:
                    continue
                op = insn.operands[0]
                if (op.type == X86_OP_MEM and op.mem.base == X86_REG_EBP
                        and not op.mem.index and op.mem.disp == disp
                        and op.access & CS_AC_WRITE):
                    writes.append({"va":insn.address,"mnemonic":insn.mnemonic,
                                   "operands":[describe_operand(v,insn) for v in insn.operands],
                                   "sha256":sha(bytes(insn.bytes))})
            fields[name] = writes
        field_candidates.append({"frame_displacement":frame,
                                 "fields_with_direct_write":sum(bool(v) for v in fields.values()),
                                 "direct_write_candidates":fields})
    return {"schema":"stoneage.pet.recovered25.wild_birth_preflight.r1",
            "exe_sha256":sha(raw),"archive_sha256":capture.ARCHIVE_SHA,
            "creator":{"va":start,"end_candidate_va":end,"bytes":len(data),
                       "sha256":sha(data),"instruction_count":len(insns)},
            "direct_calls":calls,"allocator_call":calls[[v["va"] for v in calls].index(insns[ai].address)],
            "allocator_argument_setup":[{"va":i.address,"mnemonic":i.mnemonic,
                                         "operands":[describe_operand(o,i) for o in i.operands]}
                                        for i in insns[max(0,ai-8):ai]],
            "local_record_candidates":field_candidates,
            "original_cpu_execution":False,"natural_birth_verified":False,
            "historical_official_deployment_verified":False,
            "original_assets_published":False,"official_closures":0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive",type=Path,required=True)
    parser.add_argument("--exe",type=Path,required=True)
    args = parser.parse_args()
    print(json.dumps(derive(args.archive,args.exe),indent=2,sort_keys=True))


if __name__ == "__main__":
    main()
