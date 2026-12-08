"""Trace caller and configuration provenance for the native starter setter.
The report does not certify a complete call graph, initialized table or grant.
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
from tools.stoneage_recovered25_enemy_exp_binary_preflight import sections
from tools.pet_recovered25_starter_selector_origin import TABLE, SELECTOR

ROOT = Path(__file__).resolve().parents[1]
SETTER = 0x405c90
SOURCE_PATTERN = re.compile(rb"newplayergivepet|setnewplayergivepet|getnewplayergivepet|starter[_ ]?pet", re.I)


def derive(archive, exe):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    raw = exe.read_bytes()
    prior = json.loads(capture.REPORT.read_bytes())
    capture.verify_archive(archive, prior["source_member"], raw)
    rp = ROOT / "evidence/source-screen/recovered25-starter-selector-origin-receipt.json"
    receipt = json.loads(rp.read_bytes())
    previous = rp.with_name("recovered25-starter-selector-origin.json").read_bytes()
    assert sha256(previous).hexdigest() == receipt["raw_sha256"]
    report = json.loads(previous)
    assert report["exe_sha256"] == sha256(raw).hexdigest()
    assert any(x["direct_memory_write"] and x["function_address"] == hex(SETTER)
               for x in report["direct_references"])
    base, rows = sections(raw)
    syms = code_symbols(raw)
    starts, labels = defaultdict(set), defaultdict(set)
    for name, address, kind, storage, section in syms:
        labels[address].add(name)
        if name.startswith("_") and (kind & 0x20 or storage in (2, 3)):
            starts[section].add(address)
    assert "_setNewplayergivepet" in labels[SETTER]
    cs = Cs(CS_ARCH_X86, CS_MODE_32)
    cs.detail = True
    calls, pointer_candidates, unresolved = [], [], []
    setter_instructions = None
    for sec, (name, rva, size, offset, flags) in enumerate(rows, 1):
        if not size:
            continue
        payload = raw[offset:offset+size]
        begin = base+rva
        for target in (SETTER, SELECTOR):
            needle = struct.pack("<I", target)
            pos = payload.find(needle)
            while pos >= 0:
                pointer_candidates.append(dict(section=sec, address=hex(begin+pos),
                                               target=hex(target)))
                pos = payload.find(needle, pos+1)
        if not flags & 0x20000000:
            continue
        addresses = sorted(starts[sec])
        groups = defaultdict(list)
        pos = payload.find(b"\xe8")
        while pos >= 0:
            if pos+5 <= len(payload):
                target = (begin+pos+5+struct.unpack_from("<i", payload, pos+1)[0]) & 0xffffffff
                if target in (SETTER, SELECTOR):
                    addr = begin+pos
                    idx = bisect_right(addresses, addr)-1
                    if idx < 0:
                        unresolved.append(hex(addr))
                    else:
                        groups[idx].append((addr,target))
            pos = payload.find(b"\xe8", pos+1)
        if SETTER in addresses:
            idx = addresses.index(SETTER)
            end = addresses[idx+1] if idx+1 < len(addresses) else begin+size
            assert 0 < end-SETTER <= 512
            setter_instructions = [dict(offset=x.address-SETTER, operation=x.mnemonic,
                                        operands=[describe_operand(op,x) for op in x.operands])
                                   for x in cs.disasm(payload[SETTER-begin:end-begin], SETTER)]
        for idx, positions in groups.items():
            start = addresses[idx]
            end = addresses[idx+1] if idx+1 < len(addresses) else begin+size
            decoded = list(cs.disasm(payload[start-begin:end-begin], start))
            by_address = {x.address:i for i,x in enumerate(decoded)}
            for address,target in positions:
                i = by_address.get(address)
                if i is None:
                    unresolved.append(hex(address))
                    continue
                x = decoded[i]
                if x.mnemonic != "call" or len(x.operands)!=1 or x.operands[0].type!=X86_OP_IMM or x.operands[0].imm!=target:
                    unresolved.append(hex(address))
                    continue
                calls.append(dict(caller=sorted(labels[start]), caller_address=hex(start),
                                  call_address=hex(address), target=hex(target),
                                  argument_window=[dict(offset=y.address-start, operation=y.mnemonic,
                                                    operands=[describe_operand(op,y) for op in y.operands])
                                                  for y in decoded[max(0,i-8):i]]))
    assert setter_instructions is not None
    assert any(x["target"]==hex(SELECTOR) for x in calls)
    # Bounded source scan: only text-like files in this exact executable's tree.
    # Publish fingerprints and token counts, not original file contents.
    matches, scanned, skipped = [], 0, 0
    suffixes = {".cf",".cfg",".ini",".lua",".txt",".c",".h",".dat",".conf"}
    for file in sorted(exe.parent.rglob("*")):
        if not file.is_file() or file.suffix.lower() not in suffixes:
            continue
        if file.stat().st_size > 4*1024*1024:
            skipped += 1
            continue
        data = file.read_bytes()
        if b"\0" in data[:4096]:
            skipped += 1
            continue
        scanned += 1
        hits=[]
        for n,line in enumerate(data.splitlines(),1):
            if SOURCE_PATTERN.search(line):
                hits.append(dict(line=n,sha256=sha256(line).hexdigest(),
                                 token_count=len(SOURCE_PATTERN.findall(line))))
        if hits:
            matches.append(dict(path=file.relative_to(exe.parent).as_posix(),
                                sha256=sha256(data).hexdigest(),hits=hits))
    return dict(schema="stoneage.pet.recovered25.starter_setter_source.r1",
        archive_sha256=capture.ARCHIVE_SHA,exe_sha256=sha256(raw).hexdigest(),
        prior_selector_sha256=receipt["raw_sha256"],setter_address=hex(SETTER),
        setter_instructions=setter_instructions,direct_calls=calls,
        unresolved_relative_call_candidates=unresolved,absolute_pointer_candidates=pointer_candidates,
        text_files_scanned=scanned,text_files_skipped=skipped,source_text_candidates=matches,
        source_initialization_executed=False,complete_call_graph_verified=False,
        hometown_rule_verified=False,actual_grant_executed=False,
        historical_official_deployment_verified=False,full_original_process_started=False,
        original_assets_published=False,official_closures=0,npc_locked=True)


if __name__ == "__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe),sort_keys=True))
