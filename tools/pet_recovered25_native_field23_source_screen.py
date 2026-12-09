"""Bounded static semantic witnesses for recovered25 owner integer field 23.

The native placement matrix proves conditional numeric writes, not the name.
Search exact COFF function windows for KS receive, battle-pet selection and
relevant lifecycle/item callers. Constant stack-slot witnesses are local
linear candidates, not reaching-definition or executed behavior.
"""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re

from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_wild_birth_preflight import code_symbols, describe_operand
from tools.pet_recovered25_native_follow_callers import raw_rel32_sites

ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "evidence/source-screen/recovered25-native-follow-field23-matrix.json"
MATRIX_SHA = "2edc08b8527818d27c6e6c00f8cb6b235a06327df5a78da693bfbae496ce8f1a"
FIELD = 23
PATTERN = re.compile(r"(?:^lssproto_KS_recv$|^PET_.*(?:follow|pickup)|^CHAR_.*(?:defaultpet|battlepet|logout|warp|walk|watch|petfollow)|^BATTLE_.*(?:pet|entry)|^ITEM_.*(?:petfollow|useitem|use)|^lssproto_.*(?:pet|KS)_recv$)", re.I)
ACCESSORS = {"CHAR_getInt", "CHAR_getIntStrict", "CHAR_setInt"}
INTEREST = ACCESSORS | {"CHAR_getCharPet", "CHAR_setCharPet", "lssproto_KS_send",
    "PET_dropPetFollow", "PET_pickupPet", "PET_pickupPetFollow", "ITEM_endExistItemsOne",
    "ITEM_endExistItemsOneCheck", "CHAR_delItem", "ITEM_petFollow", "CHAR_setItemIndex"}


def local_field_store(insns, at, incoming):
    """Nearest unambiguous immediate write to outgoing [esp+12].

    Stop at a control transfer, incoming branch, stack-pointer mutation, or
    overlapping stack store. This deliberately misses register/push cases.
    The file/line/actor/field accessor ABI was observed in the native matrix.
    """
    from capstone.x86_const import X86_OP_MEM, X86_OP_IMM, X86_REG_ESP
    from capstone import CS_AC_WRITE
    if insns[at].address in incoming:
        return None
    for i in reversed(insns[max(0, at-20):at]):
        if i.mnemonic.startswith(("j", "call", "ret", "loop", "push", "pop", "leave", "enter")):
            return None
        try:
            _, written = i.regs_access()
        except Exception:
            return None
        if X86_REG_ESP in written:
            return None
        for o in i.operands:
            if o.type == X86_OP_MEM and o.mem.base == X86_REG_ESP and not o.mem.index and o.access & CS_AC_WRITE:
                d = o.mem.disp
                if d < 16 and d+o.size > 12:
                    if i.mnemonic == "mov" and d == 12 and o.size == 4 and len(i.operands) == 2 and i.operands[1].type == X86_OP_IMM:
                        return {"site":i.address,"value":i.operands[1].imm,
                                "instruction_sha256":sha256(bytes(i.bytes)).hexdigest()}
                    return None
        if i.address in incoming:
            return None
    return None


def selftest(cs):
    # Four distinct synthetic boundary tests: direct constant, overwrite,
    # call clobber, incoming jump into the call site.
    cases = [
        (bytes.fromhex("c744240c17000000e800000000"), 23),
        (bytes.fromhex("c744240c170000008944240ce800000000"), None),
        (bytes.fromhex("c744240c17000000e800000000e800000000"), None),
        (bytes.fromhex("c744240c17000000e800000000"), None),
    ]
    for n,(raw,want) in enumerate(cases):
        insns=list(cs.disasm(raw,0x1000))
        result=local_field_store(insns,len(insns)-1,{insns[-1].address} if n==3 else set())
        assert (result["value"] if result else None)==want,(n,result)
    return len(cases)


def derive(archive, executable):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    matrix_raw=MATRIX.read_bytes()
    assert sha256(matrix_raw).hexdigest()==MATRIX_SHA
    matrix=json.loads(matrix_raw)
    assert all(matrix["gates"].values()) and not matrix["source_field_name_verified"]
    raw=executable.read_bytes()
    capture.verify_archive(archive,json.loads(capture.REPORT.read_bytes())["source_member"],raw)
    _,take,*_=capture.original_image(raw,capture.SYMBOLS)
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    tests=selftest(cs)
    names,starts=defaultdict(set),defaultdict(set)
    for name,address,kind,storage,section in code_symbols(raw):
        if name==".text":
            continue
        names[address].add(name.lstrip("_"))
        if name.startswith("_") and (kind & 32 or storage in (2,3)):
            starts[section].add(address)
    targets={a for a,n in names.items() if n & INTEREST}
    accessor_targets={a for a,n in names.items() if n & ACCESSORS}
    required={4381936:"CHAR_setInt",4355808:"lssproto_KS_send",4625712:"PET_dropPetFollow"}
    assert all(n in names[a] for a,n in required.items())
    selected=[];unavailable=[]
    # The dedicated named windows are bounded; also include any direct native
    # KS receive/notification caller using a raw rel32 prefilter, then decode.
    ks_targets={a for a,n in names.items() if n & {"lssproto_KS_recv","lssproto_KS_send"}}
    for section, addresses in sorted(starts.items()):
        ordered=sorted(addresses)
        for lo,hi in zip(ordered,ordered[1:]):
            named=any(PATTERN.search(n) for n in names[lo])
            if not 0<hi-lo<=65536:
                if named:unavailable.append({"start":lo,"end":hi,"names":sorted(names[lo]),"reason":"span limit"})
                continue
            try:body=take(lo,hi-lo)
            except ValueError:
                if named:unavailable.append({"start":lo,"end":hi,"names":sorted(names[lo]),"reason":"raw section unavailable"})
                continue
            prefilter=raw_rel32_sites(body,lo,ks_targets)
            if not named and not prefilter:
                continue
            insns=list(cs.disasm(body,lo))
            if not insns:continue
            incoming={i.operands[0].imm for i in insns if i.mnemonic.startswith(("j","loop")) and i.operands and i.operands[0].type==X86_OP_IMM}
            edges=[];ks_decoded=set()
            for pos,i in enumerate(insns):
                if i.mnemonic not in ("call","jmp") or not i.operands or i.operands[0].type!=X86_OP_IMM:
                    continue
                target=i.operands[0].imm
                if target in ks_targets:ks_decoded.add(i.address)
                if target not in targets:
                    # Include named direct calls from KS receive and item/follow
                    # windows to support bounded next-hop selection.
                    if not any("KS_recv" in n or "petFollow" in n for n in names[lo]):
                        continue
                    if target not in names:continue
                field=local_field_store(insns,pos,incoming) if target in accessor_targets and i.mnemonic=="call" else None
                if target in accessor_targets and (field is None or field["value"]!=FIELD):
                    continue
                edges.append({"site":i.address,"target":target,"names":sorted(names[target]),
                    "kind":i.mnemonic,"instruction_sha256":sha256(bytes(i.bytes)).hexdigest(),
                    "field23_local_stack_store":field})
            if not named and not ks_decoded:
                continue
            selected.append({"start":lo,"end":hi,"names":sorted(names[lo]),"window_sha256":sha256(body).hexdigest(),
                "decoded_end":insns[-1].address+insns[-1].size,"unconfirmed_ks_rel32_sites":sorted(prefilter-ks_decoded),
                "edges":edges})
    assert any("PET_dropPetFollow" in w["names"] for w in selected)
    return {"schema":"stoneage.pet.recovered25.native_field23_source_screen.r1",
        "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,"matrix_sha256":MATRIX_SHA,
        "synthetic_boundary_checks":tests,"selected_windows":selected,"unavailable_named_windows":unavailable,
        "ks_receive_symbols":[{"address":a,"names":sorted(n)} for a,n in sorted(names.items()) if "lssproto_KS_recv" in n],
        "source_field_name_verified":False,"original_cpu_execution":False,"official_closures":0,"npc_locked":True,
        "scope":"Bounded COFF linear decode. Direct local outgoing field immediate candidates only; absence does not establish no field access. No name, lifecycle, item consumption or protocol delivery promoted."}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe),sort_keys=True))
