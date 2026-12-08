"""Same-image pickup caller boundary and isolated CHAR_getChar replay.

The pickup screen is static. The string getter executes in an isolated actor
fixture, with diagnostics controlled and no original world or server running.
"""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_wild_birth_preflight import code_symbols, describe_operand
from tools.pet_recovered25_wild_birth_replay import map_image
from tools.pet_recovered25_native_follow_callers import raw_rel32_sites, decoded_edges, MAX_WINDOW

PICKUP = (0x475e90, 0x4764f0, "34880f6a0f34a641899028de1910005d6e760435d239eb2518d4c4b391567a53")
GETCHAR = (0x42dc30, 0x42dcf0, "57e2e5b4e4b4cf151a0dfb670e09da802c3baa1784f415f910c09531b7983aa1")
DELETE = (0x43c540, 0x43c610, "5016cdada0ed4624be5536e444b6ded06c412500c57d39243e1831131259bc63")
ENDOBJECT = (0x416cb0, 0x416d20, "66dd2ff0980712ac826e88ae9d58e58aae504cccaaca7930916eaaf1969e973b")
STACK, POOL, ACTORS = 0x2B000000, 0x2A000000, 4
STACK_SIZE, STOP = 0x10000, STACK+0x100


def setup(archive, executable):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    raw = executable.read_bytes()
    capture.verify_archive(archive, json.loads(capture.REPORT.read_bytes())["source_member"], raw)
    _, take, *_ = capture.original_image(raw, capture.SYMBOLS)
    names, starts = defaultdict(set), defaultdict(set)
    for name, address, kind, storage, section in code_symbols(raw):
        if name == ".text":
            continue
        names[address].add(name.lstrip("_"))
        if name.startswith("_") and (kind & 32 or storage in (2, 3)):
            starts[section].add(address)
    cs = Cs(CS_ARCH_X86, CS_MODE_32)
    cs.detail = True
    for spec, name in ((PICKUP, "CHAR_pickupFollowPet"), (GETCHAR, "CHAR_getChar"),
                       (DELETE, "CHAR_ObjectDelete"), (ENDOBJECT, "endObjectOne")):
        lo, hi, fingerprint = spec
        assert name in names[lo] and sha256(take(lo, hi-lo)).hexdigest() == fingerprint
    return raw, take, names, starts, cs


def summarize(ins):
    return {"site": ins.address, "mnemonic": ins.mnemonic,
            "operands": [describe_operand(op, ins) for op in ins.operands],
            "instruction_sha256": sha256(bytes(ins.bytes)).hexdigest()}


def context_rows(insns, edge_sites, before=10, after=2):
    return [{"site": ins.address,
             "preceding": [summarize(i) for i in insns[max(0,n-before):n]],
             "following": [summarize(i) for i in insns[n+1:n+1+after]]}
            for n, ins in enumerate(insns) if ins.address in edge_sites]


def pickup_screen(archive, executable):
    from capstone.x86_const import X86_OP_MEM, X86_REG_EBP
    _, take, names, starts, cs = setup(archive, executable)
    lo, hi, fingerprint = PICKUP
    insns, decoded_end, edges = decoded_edges(cs, take(lo, hi-lo), lo, set(names))
    assert decoded_end == hi
    for e in edges:
        e["target_symbols"] = sorted(names[e["target"]])
    critical = {"CHAR_setCharPet", "CHAR_getCharPetElement", "CHAR_ObjectDelete", "CHAR_setWorkInt",
                "CHAR_getWorkInt", "CHAR_CHECKINDEX", "CHAR_getCharPet", "CHAR_getInt"}
    sites = {e["site"] for e in edges if critical.intersection(e["target_symbols"])}
    assert any(e["target"] == 0x432230 for e in edges) and any(e["target"] == DELETE[0] for e in edges)
    frame_refs = [{"site": i.address, "displacement": op.mem.disp, "width": op.size}
                  for i in insns for op in i.operands if op.type == X86_OP_MEM
                  and op.mem.base == X86_REG_EBP and not op.mem.index and op.mem.disp >= 8]
    incoming, unconfirmed, unavailable = [], [], []
    for section, addrs in sorted(starts.items()):
        ordered = sorted(addrs)
        if ordered:
            unavailable.append({"section": section, "start": ordered[-1], "reason": "last symbol without successor"})
        for a,b in zip(ordered,ordered[1:]):
            if not 0 < b-a <= MAX_WINDOW:
                unavailable.append({"section": section, "start": a, "end": b, "reason": "window limit"})
                continue
            try:
                body = take(a,b-a)
            except ValueError:
                unavailable.append({"section": section, "start": a, "end": b, "reason": "outside raw section"})
                continue
            possible = raw_rel32_sites(body,a,{lo})
            if not possible:
                continue
            ops, end, found = decoded_edges(cs,body,a,{lo})
            if end != b or possible-{e["site"] for e in found}:
                unconfirmed.append({"start": a, "end": b, "decoded_end": end,
                                    "unconfirmed_sites": sorted(possible-{e["site"] for e in found})})
            if found:
                incoming.append({"start": a, "end": b, "decoded_end": end, "aliases": sorted(names[a]),
                                 "window_sha256": sha256(body).hexdigest(), "edges": found,
                                 "argument_context_candidates": context_rows(ops,{e["site"] for e in found},before=14)})
    deletion = []
    for spec,target in ((DELETE,ENDOBJECT[0]),(ENDOBJECT,0x4f5150)):
        a,b,digest = spec
        ops,end,found = decoded_edges(cs,take(a,b-a),a,{target})
        assert end == b and found
        deletion.append({"start": a, "end": b, "window_sha256": digest, "edges": found,
                         "argument_context_candidates": context_rows(ops,{e["site"] for e in found},before=14)})
    return {"schema": "stoneage.pet.recovered25.native_pickup_boundary.r1",
            "archive_sha256": capture.ARCHIVE_SHA, "executable_sha256": capture.EXE_SHA,
            "pickup_window": [lo,hi], "window_sha256": fingerprint, "decoded_end": decoded_end,
            "positive_ebp_references": frame_refs, "direct_edges": edges,
            "critical_call_context_candidates": context_rows(insns,sites),
            "incoming_direct_calls": incoming, "incoming_unconfirmed": unconfirmed,
            "incoming_unavailable": unavailable, "delete_chain_context_candidates": deletion,
            "scope": "Linear-decoded direct edges and nearby instructions are static witnesses, not proven reaching definitions, path feasibility or a verified ABI.",
            "native_pickup_executed": False, "actual_map_removal_executed": False,
            "official_closures": 0, "npc_locked": True}


def accessor_replay(archive, executable):
    from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
    from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_EFLAGS
    raw,take,names,_,cs = setup(archive,executable)
    lo,hi,fingerprint = GETCHAR
    ops,end,edges = decoded_edges(cs,take(lo,hi-lo),lo,set(names))
    assert end == hi
    admitted = {i.address for i in ops}
    callsites = {(e["target"], e["site"]+5): names[e["target"]] for e in edges if e["kind"] == "call"}
    prior = json.loads((Path(__file__).resolve().parents[1]/"evidence/source-screen/recovered25-native-follow-post-notice.json").read_bytes())
    assert prior["archive_sha256"] == capture.ARCHIVE_SHA and prior["executable_sha256"] == capture.EXE_SHA
    boundary = prior["cases"]["empty_notice0"]["next_dependencies"][0]
    assert boundary["address"] == lo and boundary["symbol"] == "CHAR_getChar"
    file_arg,line = boundary["raw_stack_words"][:2]
    stride,strings = capture.CHAR_STRIDE,capture.STRINGS_OFFSET
    assert strings+7*64 < stride

    def trial(actor,field):
        cpu = Uc(UC_ARCH_X86,UC_MODE_32)
        map_image(cpu,raw)
        cpu.mem_map(STACK,STACK_SIZE)
        cpu.mem_map(POOL,(ACTORS*stride+4095)&~4095)
        def put(addr,*words):
            cpu.mem_write(addr,struct.pack("<"+"I"*len(words),*(v&0xffffffff for v in words)))
        def get(addr,count=1):
            return struct.unpack("<"+"I"*count,cpu.mem_read(addr,4*count))
        put(0x5AB500,ACTORS)
        put(0x6C63F0,POOL)
        for a in (1,2):
            put(POOL+a*stride,1)
        for a in range(ACTORS):
            for f in range(7):
                cpu.mem_write(POOL+a*stride+strings+64*f,f"A{a}F{f}".encode()+b"\0")
        before = bytes(cpu.mem_read(POOL,ACTORS*stride))
        sp = STACK+0xD000
        put(sp,STOP,file_arg,line,actor,field)
        cpu.reg_write(UC_X86_REG_ESP,sp)
        cpu.reg_write(UC_X86_REG_EFLAGS,2)
        controlled,blocked = [],[]
        def write(_machine,_access,addr,size,_value,_data):
            if not STACK <= addr <= STACK+STACK_SIZE-size:
                raise ValueError(f"getter wrote outside stack: {addr:#x}")
        def dispatch(machine,addr,size,_data):
            if addr in admitted and addr+size <= hi:
                return
            cur = machine.reg_read(UC_X86_REG_ESP)
            if not STACK <= cur <= STACK+STACK_SIZE-4:
                raise ValueError("getter dependency stack outside fixture")
            ret, = get(cur)
            aliases = callsites.get((addr,ret),set())
            if "getreent" in aliases:
                name,value = "getreent",STACK+0x200
            elif "fprintf" in aliases:
                name,value = "fprintf",0
            else:
                blocked.append({"address": addr, "return_site": ret, "aliases": sorted(aliases)})
                machine.emu_stop()
                return
            controlled.append({"name": name, "return_site": ret})
            machine.reg_write(UC_X86_REG_EAX,value)
            machine.reg_write(UC_X86_REG_ESP,cur+4)
            machine.reg_write(UC_X86_REG_EIP,ret)
        cpu.hook_add(UC_HOOK_CODE,dispatch)
        cpu.hook_add(UC_HOOK_MEM_WRITE,write)
        error = None
        try:
            cpu.emu_start(lo,STOP,count=10000)
        except UcError as e:
            error = str(e)
        returned = cpu.reg_read(UC_X86_REG_EIP)==STOP and cpu.reg_read(UC_X86_REG_ESP)==sp+4 and error is None
        ptr = cpu.reg_read(UC_X86_REG_EAX) if returned else None
        location = None
        if ptr is not None and POOL <= ptr <= POOL+ACTORS*stride-64:
            who,offset = divmod(ptr-POOL,stride)
            location = {"actor":who,"record_offset":offset,
                        "fixture_text_hex":bytes(cpu.mem_read(ptr,64)).split(b"\0",1)[0].hex()}
        return {"actor":actor,"field":field,"returned":returned,"return_pointer":ptr,
                "fixture_location":location,"controlled_diagnostics":controlled,
                "unadmitted_dependencies":blocked,"emulator_error":error,
                "record_pool_unchanged":bytes(cpu.mem_read(POOL,ACTORS*stride))==before}

    valid = [(a,f) for a in (1,2) for f in (0,2,3,4,6)]
    invalid_or_inactive = [(0,0),(3,6),(-1,0),(ACTORS,0),(2,-1),(2,0x7fffffff)]
    cases = [trial(a,f) for a,f in valid+invalid_or_inactive]
    checks = []
    for case in cases[:len(valid)]:
        a,f = case["actor"],case["field"]
        checks.append(case["returned"] and case["record_pool_unchanged"]
                      and case["fixture_location"] == {"actor":a,"record_offset":strings+64*f,
                                                       "fixture_text_hex":f"A{a}F{f}".encode().hex()})
    return {"schema": "stoneage.pet.recovered25.native_char_getchar_fixture.r1",
            "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
            "window":[lo,hi],"window_sha256":fingerprint,"observed_caller_file_and_line":[file_arg,line],
            "source_qualified_record_stride":stride,"source_qualified_string_base":strings,
            "cases":cases,"valid_fixture_checks":checks,"all_valid_checks":all(checks),
            "invalid_and_inactive_cases_observational_only":True,
            "original_diagnostics_controlled":True,"forward_follow_joined":False,
            "native_pickup_executed":False,"official_closures":0,"npc_locked":True}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive",type=Path,required=True)
    parser.add_argument("--exe",type=Path,required=True)
    parser.add_argument("--accessor",action="store_true")
    args=parser.parse_args()
    result=(accessor_replay if args.accessor else pickup_screen)(args.archive,args.exe)
    print(json.dumps(result,sort_keys=True),flush=True)
    if args.accessor:
        assert result["all_valid_checks"], "valid source string access differential failed"
