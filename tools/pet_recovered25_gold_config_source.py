"""Read only the exact archived setup member and inspect static provider references.

No whole archive download; no original config publication, runtime loader claim,
or new gameplay default. Reuse the already qualified original executable getter.
"""
import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path

from tools.pet_recovered25_exact_member_recovery import (
    ARCHIVE_SHA, PARTS, fetcher_factory, isolated_rar, validate_extent,
    validate_member, acquire,
)

SETUP = {
    "target": "gmsv/setup.cf", "header_offset": 360516773,
    "header_bytes": 154, "packed_bytes": 4172, "unpacked_bytes": 9715,
    "header_sha256": "c953d11775fa19c279f71ef4380f11a6c40de5eb296e6caf785a12bc1b6d8730",
    "packed_sha256": "1ba77f491e170a41407062159d72c184f02b240b794cedb6ba90d3832fab0918",
    "member_crc32": 914480129,
    "member_sha256": "b4936c103efb7b3cad359e5c85c7965187306883a68c0be712ece6c374e3b12d",
}
ADDRESS = 0x61d088


def setup_rows(raw):
    """Return only candidate key occurrences, not other config contents."""
    rows = []
    for line_no, row in enumerate(raw.splitlines(), 1):
        line = row.split(b"#", 1)[0].strip()
        match = re.fullmatch(rb"(?i)(battlegold)\s*=\s*([+-]?\d+)\s*", line)
        if match:
            rows.append({"line": line_no, "value": int(match.group(2)), "numeric": True})
        elif re.match(rb"(?i)battlegold(?:\s|=|$)", line):
            rows.append({"line": line_no, "numeric": False})
    return rows


def data_provider_candidates(pe, cs, syms):
    """Find exact key strings and initialized data pointers, then code users.

    A descriptor is only a static candidate until the actual parser and
    loader are qualified. No guessed offset or adjacent-value semantics.
    """
    base = pe.OPTIONAL_HEADER.ImageBase
    regions = []
    for sec in pe.sections:
        data = sec.get_data()
        regions.append((base + sec.VirtualAddress, data,
                        bool(sec.Characteristics & 0x20000000),
                        sec.Name.rstrip(b"\0").decode("ascii", "replace")))
    key_sites = []
    for begin, data, executable, name in regions:
        if executable:
            continue
        for m in re.finditer(rb"(?i)battlegold\x00", data):
            if m.start() == 0 or data[m.start()-1] == 0:
                key_sites.append({"address": begin+m.start(), "section": name,
                                  "spelling": m.group()[:-1].decode("ascii")})
    key_addresses = {k["address"] for k in key_sites}

    def slots(target):
        found = []
        needle = target.to_bytes(4, "little")
        for begin, data, executable, name in regions:
            if executable:
                continue
            for offset in range((-begin) % 4, len(data)-3, 4):
                if data[offset:offset+4] == needle:
                    found.append({"address": begin+offset, "section": name})
        return found

    gold_slots = slots(ADDRESS)
    key_slots = [{"key_address": a, **v}
                 for a in sorted(key_addresses) for v in slots(a)]
    pairs = []
    for g in gold_slots:
        for k in key_slots:
            if g["section"] == k["section"] and abs(g["address"]-k["address"]) <= 32:
                pairs.append({"target_slot": g["address"], "key_slot": k["address"],
                              "key_address": k["key_address"],
                              "distance": g["address"]-k["address"]})
    targets = key_addresses | {x["address"] for x in gold_slots+key_slots}
    # Scan complete code windows with exact operand matches, no inference
    # about unobserved writes via indexed pointers or a native file parser.
    refs = []
    from capstone.x86_const import X86_OP_MEM, X86_OP_IMM
    for section, starts in sorted(syms.items()):
        sec = pe.sections[section-1]
        begin = base + sec.VirtualAddress
        data = sec.get_data()
        addresses = sorted(starts)
        for lo, hi in zip(addresses, addresses[1:]):
            if not 0 < hi-lo <= 65536 or not begin <= lo < hi <= begin+len(data):
                continue
            body = data[lo-begin:hi-begin]
            if not any(t.to_bytes(4, "little") in body for t in targets):
                continue
            instructions = list(cs.disasm(body, lo))
            if not instructions or instructions[-1].address + instructions[-1].size != hi:
                continue
            for inst in instructions:
                for i, op in enumerate(inst.operands):
                    if op.type == X86_OP_IMM:
                        target = op.imm & 0xffffffff
                    elif op.type == X86_OP_MEM and not op.mem.base and not op.mem.index:
                        target = op.mem.disp & 0xffffffff
                    else:
                        continue
                    if target in targets:
                        refs.append({"function": sorted(starts[lo]), "site": inst.address,
                                     "mnemonic": inst.mnemonic, "operand": i,
                                     "target": target, "access": int(op.access)})
    return {"key_strings": key_sites, "gold_pointer_slots": gold_slots,
            "key_pointer_slots": key_slots, "nearby_pointer_pairs": pairs,
            "static_code_references": refs,
            "scope": "Aligned initialized data pointers and bounded exact code operands; adjacency is not parser execution."}


def inline_descriptor_screen(pe, cs, syms, image, provider):
    """Qualify the inline key/target record and locate candidate table users.

    Only derived addresses and structural booleans leave the runner. Do not
    emit neighboring config keys, their values, original data, or raw code.
    """
    import struct
    from capstone.x86_const import X86_OP_MEM, X86_OP_IMM
    base = pe.OPTIONAL_HEADER.ImageBase
    key, = provider["key_strings"]
    slot, = provider["gold_pointer_slots"]
    assert key["address"] == 5626816 and slot["address"] == 5626856
    assert slot["address"] - key["address"] == 40
    sec, = [s for s in pe.sections
            if base+s.VirtualAddress <= key["address"] < base+s.VirtualAddress+len(s.get_data())]
    begin = base + sec.VirtualAddress
    data = sec.get_data()
    offset = key["address"] - begin
    assert data[offset:offset+11].lower() == b"battlegold\0"
    assert int.from_bytes(data[offset+40:offset+44], "little") == ADDRESS
    # COFF data symbols, not only the executable symbols used by R1/R2.
    ptr = pe.FILE_HEADER.PointerToSymbolTable
    count = pe.FILE_HEADER.NumberOfSymbols
    strings = ptr + 18*count
    assert ptr and strings+4 <= len(image)
    data_symbols = []
    i = 0
    section_no = list(pe.sections).index(sec)+1
    while i < count:
        pos = ptr+18*i
        name = image[pos:pos+8]
        if name[:4] == b"\0"*4:
            start = strings+struct.unpack_from("<I", name, 4)[0]
            assert strings+4 <= start < len(image)
            name = image[start:image.index(b"\0", start)]
        value, section, typ, storage, aux = struct.unpack_from("<IhHBB", image, pos+8)
        if section == section_no and storage in (2, 3) and 0 <= value < len(data):
            address = begin+value
            if abs(address-key["address"]) <= 65536:
                data_symbols.append({"name": name.rstrip(b"\0").decode("ascii", "replace"),
                                     "address": address})
        i += 1+aux
    # Test candidate strides without attributing meanings to unknown fields.
    # A neighboring record must contain a plausible ASCII inline key and
    # an aligned 32-bit pointer inside the original mapped image.
    def shape(off):
        if not 0 <= off <= len(data)-44:
            return False
        name = data[off:off+32].split(b"\0",1)[0]
        target = int.from_bytes(data[off+40:off+44], "little")
        return (bool(re.fullmatch(rb"[A-Za-z][A-Za-z0-9_]{0,30}", name))
                and base <= target < base+pe.OPTIONAL_HEADER.SizeOfImage)
    strides = []
    for stride in range(44, 81, 4):
        left=right=0
        while left < 128 and shape(offset-(left+1)*stride):
            left += 1
        while right < 128 and shape(offset+(right+1)*stride):
            right += 1
        if left or right:
            strides.append({"stride":stride,"left":left,"right":right,
                            "first":key["address"]-left*stride,
                            "last":key["address"]+right*stride})
    nearest = sorted(data_symbols, key=lambda s: (abs(s["address"]-key["address"]),s["address"],s["name"]))[:12]
    targets = {s["address"] for s in nearest}
    for row in strides:
        if row["left"]+row["right"] >= 2:
            targets.add(row["first"])
    targets |= {key["address"],slot["address"]}
    refs = []
    for section, starts in sorted(syms.items()):
        code = pe.sections[section-1]
        cb = base+code.VirtualAddress
        cd = code.get_data()
        addresses = sorted(starts)
        for lo,hi in zip(addresses,addresses[1:]):
            if not 0 < hi-lo <= 65536 or not cb <= lo < hi <= cb+len(cd):
                continue
            body=cd[lo-cb:hi-cb]
            if not any(t.to_bytes(4,"little") in body for t in targets):
                continue
            instructions=list(cs.disasm(body,lo))
            if not instructions or instructions[-1].address+instructions[-1].size != hi:
                continue
            for ins in instructions:
                for k,op in enumerate(ins.operands):
                    if op.type == X86_OP_IMM:
                        target=op.imm & 0xffffffff
                        addressing="immediate"
                    elif op.type == X86_OP_MEM:
                        target=op.mem.disp & 0xffffffff
                        addressing="indexed" if op.mem.base or op.mem.index else "absolute"
                    else:
                        continue
                    if target in targets:
                        refs.append({"function":sorted(starts[lo]),"site":ins.address,
                                     "target":target,"mnemonic":ins.mnemonic,
                                     "operand":k,"addressing":addressing,"access":int(op.access)})
    return {"key_address":key["address"],"target_slot":slot["address"],
            "target_value":ADDRESS,"target_offset":40,
            "inline_key_terminated":True,"zero_padding_to_offset_32":not any(data[offset+11:offset+32]),
            "candidate_strides":strides,"nearby_data_symbols":nearest,
            "code_reference_count":len(refs),"code_references":refs[:80],
            "references_truncated":len(refs)>80,
            "scope":"Verified inline bytes and pointer; stride, symbols and static code users are candidates, not execution.",
            "loader_executed":False}


def derive(work, *, provider_stage=False, descriptor_stage=False):
    if descriptor_stage:
        provider_stage = True
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from capstone.x86_const import X86_OP_MEM, X86_OP_IMM
    from tools.pet_recovered25_wild_birth_preflight import code_symbols
    import pefile

    work = Path(work)
    work.mkdir(parents=True, exist_ok=True)
    fetch, pages = fetcher_factory()
    start = SETUP["header_offset"] - PARTS[0][1]
    end = start + SETUP["header_bytes"] + SETUP["packed_bytes"] - 1
    assert 0 <= start <= end < PARTS[1][1]
    extent = fetch(1, start, end)
    header, packed, flags = validate_extent(extent, SETUP)
    carrier = work / "setup.rar"
    carrier.write_bytes(isolated_rar(header, packed, flags))
    out = work / "setup"
    out.mkdir()
    subprocess.run(["unar", "-f", "-o", str(out), str(carrier)],
                   check=True, capture_output=True, timeout=90)
    files = [p for p in out.rglob("*") if p.is_file()]
    assert len(files) == 1 and files[0].name.lower() == "setup.cf"
    raw = files[0].read_bytes()
    validate_member(raw, SETUP)
    rows = setup_rows(raw)

    exe, receipt = acquire(work / "exe")
    image = exe.read_bytes()
    pe = pefile.PE(data=image)
    base = pe.OPTIONAL_HEADER.ImageBase
    syms = {}
    for name, address, typ, storage, section in code_symbols(image):
        if name.startswith("_") and (typ & 32 or storage in (2, 3)):
            syms.setdefault(section, {}).setdefault(address, set()).add(name)
    # Identify references in complete symbol-bounded disassembly windows only.
    cs = Cs(CS_ARCH_X86, CS_MODE_32)
    cs.detail = True
    refs = []
    for section, starts in sorted(syms.items()):
        sec = pe.sections[section - 1]
        if not sec.Characteristics & 0x20000000:
            continue
        begin = base + sec.VirtualAddress
        data = sec.get_data()
        addresses = sorted(starts)
        for lo, hi in zip(addresses, addresses[1:]):
            if not 0 < hi - lo <= 65536 or not begin <= lo < hi <= begin + len(data):
                continue
            body = data[lo-begin:hi-begin]
            if ADDRESS.to_bytes(4, "little") not in body:
                continue
            instructions = list(cs.disasm(body, lo))
            if not instructions or instructions[-1].address + instructions[-1].size != hi:
                continue
            for inst in instructions:
                for index, op in enumerate(inst.operands):
                    hit = (op.type == X86_OP_MEM and not op.mem.base and not op.mem.index
                           and op.mem.disp & 0xffffffff == ADDRESS)
                    hit = hit or (op.type == X86_OP_IMM and op.imm & 0xffffffff == ADDRESS)
                    if hit:
                        refs.append({"function": sorted(starts[lo]), "site": inst.address,
                                     "mnemonic": inst.mnemonic, "operand": index,
                                     "kind": "absolute_memory" if op.type == X86_OP_MEM else "immediate",
                                     "access": int(op.access)})
    assert any(any(n.lstrip("_") == "getBattleGold" for n in r["function"]) for r in refs)
    provider = data_provider_candidates(pe, cs, syms) if provider_stage else None
    return {
        "schema": "stoneage.pet.recovered25.gold_config_source.r3" if descriptor_stage else ("stoneage.pet.recovered25.gold_config_source.r2" if provider_stage else "stoneage.pet.recovered25.gold_config_source.r1"),
        **({"provider_candidates": provider} if provider_stage else {}),
        **({"inline_descriptor": inline_descriptor_screen(pe, cs, syms, image, provider)} if descriptor_stage else {}),
        "historical_archive_sha256": ARCHIVE_SHA,
        "full_archive_verified_this_run": False,
        "setup_witness": SETUP, "setup_member_verified": True,
        "setup_range_bytes": len(extent), "setup_extent_sha256": hashlib.sha256(extent).hexdigest(),
        "setup_range": [start, end], "setup_pages": pages,
        "battlegold_rows": rows, "candidate_unique_numeric": len(rows) == 1 and rows[0]["numeric"],
        "exe_source": receipt, "config_address": ADDRESS, "static_references": refs,
        "reference_scope": "Complete decoded adjacent-symbol windows only; not an exhaustive xref proof.",
        "natural_loader_executed": False, "full_native_payout": False,
        "official_closures": 0, "original_assets_published": False, "npc_locked": True,
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--work", required=True)
    p.add_argument("--provider-stage", action="store_true")
    p.add_argument("--descriptor-stage", action="store_true")
    args = p.parse_args()
    print(json.dumps(derive(args.work, provider_stage=args.provider_stage, descriptor_stage=args.descriptor_stage), indent=2, sort_keys=True))
