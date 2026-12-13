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


def derive(work):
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
    return {
        "schema": "stoneage.pet.recovered25.gold_config_source.r1",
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
    args = p.parse_args()
    print(json.dumps(derive(args.work), indent=2, sort_keys=True))
