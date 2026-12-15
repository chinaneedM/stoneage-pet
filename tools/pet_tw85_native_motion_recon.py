"""Bounded static reconnaissance of the hash-pinned preserved TW85 PC carrier.

Candidate locations only: no original program execution, no inferred animation
semantics from proximity, no original executable bytes or disassembly published.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
from collections import Counter

PACKED = '26fc70c376a3432dd0f78ca6064c9fa75bf965e06217e7c9bb9a3b5b9e45f3cd'
UNPACKED = '188e37b8f1ec4c1f4c04d9e59186de6907df8cda56f2fe89b4ee8705c5cc5a33'
SOURCE = {
    'sa.exe': PACKED,
    'spr_137.bin': 'cf046548a0ed73ebbdd7d148400fcba3a0ff8d57d835d7b67ed90864d4975ce9',
    'spradrn_137.bin': 'f31c00789321c948cde8c60769023567d8f89657231860e6ba730bc4a719206d',
}
TIMER = {'timegettime', 'gettickcount', 'gettickcount64', 'queryperformancecounter',
         'queryperformancefrequency', 'timesetevent', 'settimer', 'getmessagetime'}
AUDIO = re.compile(r'^(waveout|mci|directsound|playsound|sndplaysound|midiout)', re.I)
SPR_NAME = re.compile(rb'(?<![a-zA-Z0-9_])(?:spradrn|spr)_?\d*\.bin\x00', re.I)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def source_files(root):
    result = {}
    for name, expected in SOURCE.items():
        candidates = [p for p in root.rglob('*') if p.is_file() and p.name.lower() == name]
        matches = [p for p in candidates if sha(p.read_bytes()) == expected]
        if len(matches) != 1:
            raise ValueError(f'expected one exact hash-pinned {name}, got {len(matches)}')
        result[name] = matches[0]
    return result

def scan_code(body, va, image_base, imports, strings):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from capstone.x86_const import X86_OP_IMM, X86_OP_MEM
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    md.skipdata = True
    out = {'import_indirect_sites': [], 'sprite_filename_reference_sites': [],
           'uint32_max_compare_candidates': []}
    for ins in md.disasm(body, va):
        if not ins.id:
            continue
        ops = ins.operands
        rva = ins.address - image_base
        absolute = [o.mem.disp & 0xffffffff for o in ops
                    if o.type == X86_OP_MEM and not o.mem.base and not o.mem.index]
        if ins.mnemonic in ('call', 'jmp'):
            for addr in absolute:
                if addr in imports:
                    out['import_indirect_sites'].append({'rva': rva, 'import': imports[addr], 'kind': ins.mnemonic})
        if ins.mnemonic in ('push', 'mov', 'lea'):
            refs = set(absolute + [o.imm & 0xffffffff for o in ops if o.type == X86_OP_IMM])
            for addr in sorted(refs & strings.keys()):
                out['sprite_filename_reference_sites'].append({'rva': rva, 'name': strings[addr], 'kind': ins.mnemonic})
        if (ins.mnemonic == 'cmp' and len(ops) == 2 and ops[0].size == 4
                and ops[1].type == X86_OP_IMM and ops[1].imm & 0xffffffff == 0xffffffff):
            out['uint32_max_compare_candidates'].append({
                'rva': rva, 'operand_kind': 'memory' if ops[0].type == X86_OP_MEM else 'register'})
    return out

def inspect(raw):
    import pefile
    if sha(raw) != UNPACKED:
        raise ValueError('unpacked source drift')
    pe = pefile.PE(data=raw, fast_load=False)
    if pe.FILE_HEADER.Machine != 0x14c or pe.OPTIONAL_HEADER.Magic != 0x10b:
        raise ValueError('expected PE32 x86')
    base = pe.OPTIONAL_HEADER.ImageBase
    imports = {}
    for dll in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', []):
        for imp in dll.imports:
            if imp.name:
                name = imp.name.decode('ascii', errors='replace')
                if name.lower() in TIMER or AUDIO.match(name):
                    imports[imp.address] = name
    strings = {}
    for sec in pe.sections:
        body = sec.get_data()
        for match in SPR_NAME.finditer(body):
            strings[base + sec.VirtualAddress + match.start()] = match.group()[:-1].decode('ascii')
    all_sites = {'import_indirect_sites': [], 'sprite_filename_reference_sites': [],
                 'uint32_max_compare_candidates': []}
    executable_sections = []
    for sec in pe.sections:
        if sec.Characteristics & 0x20000000:
            body = sec.get_data()
            executable_sections.append({'rva': sec.VirtualAddress, 'bytes': len(body), 'sha256': sha(body)})
            sites = scan_code(body, base + sec.VirtualAddress, base, imports, strings)
            for key, rows in sites.items():
                all_sites[key].extend(rows)
    if not executable_sections:
        raise ValueError('no executable sections')
    return {'source_unpacked_sha256': sha(raw), 'source_packed_sha256': PACKED,
            'same_carrier_sprite_pair': {k:v for k,v in SOURCE.items() if k != 'sa.exe'},
            'source_scope': 'PRESERVED_CLASSIC_PC_COMMUNITY_CARRIER_NOT_PUBLISHER_CERTIFIED',
            'executable_sections': executable_sections,
            'timer_audio_import_names': sorted(set(imports.values())),
            'sprite_filename_candidates': sorted(set(strings.values())),
            'candidate_counts': {k:len(v) for k,v in all_sites.items()},
            **all_sites, 'scan_limit': 'linear section decoding, not verified function boundaries or data flow',
            'sentinel_behavior_verified': False, 'timer_units_verified': False,
            'sound_word_semantics_verified': False, 'original_executable_executed': False,
            'new_pixels_recovered': 0, 'official_species_count': None}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('source_root', type=Path)
    p.add_argument('output', type=Path)
    args = p.parse_args()
    files = source_files(args.source_root)
    plain = args.output.parent / 'tw85-sa-static-temp.exe'
    if plain.exists():
        raise ValueError('temporary unpack path already exists')
    try:
        subprocess.run(['upx','-d','-q','-o',str(plain),str(files['sa.exe'])], check=True, timeout=120)
        report = inspect(plain.read_bytes())
        args.output.write_text(json.dumps(report, sort_keys=True, indent=2)+'\n', encoding='utf-8')
        print('TW85_NATIVE_MOTION_RECON='+json.dumps({k:report[k] for k in
              ('candidate_counts','timer_audio_import_names','sprite_filename_candidates',
               'source_unpacked_sha256','sentinel_behavior_verified','timer_units_verified')}, sort_keys=True))
        print('DERIVED_SHA256='+sha(args.output.read_bytes()))
    finally:
        plain.unlink(missing_ok=True)

if __name__ == '__main__':
    main()
