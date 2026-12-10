"""Bounded static screen of recovered25 PE normal AI option reader.

Compare direct option-reader call-site arguments with positive controls at,
gu, ma, es, wa. Absence of a literal is not proof of absent macro or behavior.
No original executable or raw disassembly is published.
"""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_wild_birth_preflight import code_symbols
from tools.stoneage_recovered25_enemy_exp_binary_preflight import sections

def derive(archive,exe):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from capstone.x86_const import X86_OP_IMM, X86_OP_MEM
    raw=exe.read_bytes()
    capture.verify_archive(archive,json.loads(capture.REPORT.read_bytes())["source_member"],raw)
    _,take,*_=capture.original_image(raw,capture.SYMBOLS)
    base,section_rows=sections(raw)
    names=defaultdict(set)
    starts=defaultdict(set)
    index={}
    for name,address,kind,storage,section in code_symbols(raw):
        if name==".text": continue
        names[address].add(name.lstrip("_"))
        index[address]=section
        if name.startswith("_") and (kind&32 or storage in (2,3)):
            starts[section].add(address)
    entries=[a for a,n in names.items() if "BATTLE_ai_normal" in n]
    assert len(entries)==1, ("normal AI symbol missing or ambiguous",entries)
    lo=entries[0]
    hi=min(a for a in starts[index[lo]] if a>lo)
    assert 0<hi-lo<=65536
    body=take(lo,hi-lo)
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    ins=list(cs.disasm(body,lo))
    assert ins and ins[-1].address+ins[-1].size==hi
    tags=("at","gu","ma","es","wa","rn","tn")
    # Only NUL-terminated literal bytes in mapped data sections, and only
    # exact absolute instruction operands; no arbitrary byte matches.
    literal_va=defaultdict(list)
    for section,rva,size,ptr,flags in section_rows:
        if flags&0x20000000 or not size: continue
        data=raw[ptr:ptr+size]
        for tag in tags:
            needle=tag.encode()+b"\0"
            pos=0
            while True:
                off=data.find(needle,pos)
                if off<0:break
                pos=off+1
                literal_va[base+rva+off].append(tag)
    refs=[]
    calls=[]
    for pos,i in enumerate(ins):
        for operand in i.operands:
            va=(operand.imm if operand.type==X86_OP_IMM else
                operand.mem.disp if operand.type==X86_OP_MEM and not operand.mem.base and not operand.mem.index else None)
            if va in literal_va:
                refs.append({"position":pos,"site":i.address,"tags":literal_va[va],"literal_va":va,
                    "instruction_sha256":sha256(bytes(i.bytes)).hexdigest()})
        if i.mnemonic=="call" and i.operands and i.operands[0].type==X86_OP_IMM:
            dest=i.operands[0].imm
            calls.append({"position":pos,"site":i.address,"target":dest,"names":sorted(names[dest])})
    readers=[]
    for call in calls:
        if "NPC_Util_GetStrFromStrWithDelim" not in call["names"]:continue
        prior=[v for v in refs if 0<call["position"]-v["position"]<=20]
        # Exclude literals before an earlier call to the same option reader.
        earlier=[c["position"] for c in readers]
        if earlier:prior=[v for v in prior if v["position"]>earlier[-1]]
        readers.append({**call,"nearby_literal_refs":prior})
    seen=sorted({tag for reader in readers for ref in reader["nearby_literal_refs"] for tag in ref["tags"]})
    controls=all(tag in seen for tag in ("at","gu","ma","es","wa"))
    return {"schema":"stoneage.pet.recovered25.ai_rn_native_preflight.r1",
        "archive_sha256":capture.ARCHIVE_SHA,"exe_sha256":sha256(raw).hexdigest(),
        "normal_ai_window":{"start":lo,"end":hi,"bytes":len(body),"sha256":sha256(body).hexdigest(),"instructions":len(ins)},
        "option_reader_calls":readers,"direct_literal_refs":refs,
        "all_direct_call_name_counts":dict(__import__("collections").Counter(n for c in calls for n in c["names"])),
        "positive_controls_present":controls,"reader_candidate_tags":seen,
        "rn_reader_candidate":("rn" in seen),"rn_any_direct_literal_ref":any("rn" in r["tags"] for r in refs),
        "extension_helper_symbols":[{"address":a,"names":sorted(n)} for a,n in sorted(names.items()) if "GetSubdueAttribute" in n],
        "descendant_source_pins":[{"repository":"gavinlinasd/StoneAge","commit":"1f90cb6cb57c1df70f39cde77a5a8ccd98b66c56","path":"gmsv/src/battle/battle_ai.c","rn_read_lines":[291,305],"rn_target_branch_lines":[412,421]},{"repository":"iriselia/StoneAge","commit_prefix":"9e6c8ce2","path":"Source/gmsv/battle/battle_ai.c"}],
        "original_cpu_execution":False,"compile_gate_resolved":False,"runtime_rules_changed":False,
        "official_closures":0,"npc_locked":True}
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True);p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe),sort_keys=True))
