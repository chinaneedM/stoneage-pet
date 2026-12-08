"""Execute the authenticated recovered25 ordinary enemy creator to allocation.

The original creator, including its RNG arithmetic, is executed under Unicorn.
Controlled master/variant records and scripted raw rand values are inputs, not
historical deployment data. Default-record and string/memory library boundaries
are explicit adapters; no allocation, equipment, networking or world start.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture
from tools.stoneage_recovered25_enemy_exp_binary_preflight import sections
from tools.stoneage_pet_growth_model import project_pet_birth
from tools.pet_recovered25_wild_birth_preflight import FIELDS as STATIC_FIELD_CANDIDATES

# Independently admitted numbered internal stats from the native rebirth
# write set and existing shared session adapter. Keep the earlier static
# receipt intact: its four candidate labels were shifted by one.
FIELDS = {**STATIC_FIELD_CANDIDATES, "vital":13, "strength":14,
          "toughness":15, "dexterity":16}

CREATOR = 0x46beb0
ALLOCATOR = 0x42f630
ALLOCATOR_CALL = 0x46c3f3
END = 0x46c930
DEFAULT = 0x448df0
MEMSET = 0x55af60
RAND = 0x55b030
STRCOPY = 0x4062a0
STACK_HELPER = (0x55ad60, 0x55ad8d)
GLOBALS = ("ENEMY_enemy", "ENEMY_enemynum", "ENEMYTEMP_enemy", "ENEMYTEMP_enemynum")
RAW_RAND_SCALE = 1 << 31
RAW_ROLLS = (0, 1 << 29, 1 << 30, 3 << 29, RAW_RAND_SCALE - 1)


def random_scale_witness(take):
    """Inspect floating constants used by the exact compiled creator.

    Report only matched constants and their instruction locations; do not
    treat any unrelated constant as proof of RNG behavior. The differential
    cases exercise the mapping against the independent model.
    """
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from capstone.x86_const import X86_OP_MEM
    cs = Cs(CS_ARCH_X86, CS_MODE_32)
    cs.detail = True
    matches = []
    for insn in cs.disasm(take(CREATOR, END-CREATOR), CREATOR):
        if not 0x46bfc9 <= insn.address <= 0x46c200 or not insn.mnemonic.startswith(("fdiv","fmul","fld")):
            continue
        for operand in insn.operands:
            if operand.type != X86_OP_MEM or operand.mem.base or operand.mem.index or operand.size not in (4,8):
                continue
            address = operand.mem.disp & 0xffffffff
            raw = take(address, operand.size)
            value = struct.unpack("<f" if operand.size==4 else "<d",raw)[0]
            if value in (float(RAW_RAND_SCALE), 1.0/RAW_RAND_SCALE):
                matches.append({"va":insn.address,"mnemonic":insn.mnemonic,
                                "constant_va":address,"constant":value,
                                "constant_sha256":hashlib.sha256(raw).hexdigest()})
    # A compiler may encode the factor differently. Do not invent an
    # address/constant or discard the differential evidence in that case.
    return matches


def symbols(raw):
    base, rows = sections(raw)
    pe = struct.unpack_from("<I",raw,60)[0]
    ptr,count = struct.unpack_from("<II",raw,pe+12)
    strings = ptr+18*count
    found = {name: set() for name in GLOBALS}
    i = 0
    while i < count:
        p = ptr+18*i
        name = raw[p:p+8]
        if name[:4] == b"\0"*4:
            at = strings+struct.unpack_from("<I",name,4)[0]
            name = raw[at:raw.index(b"\0",at)]
        name = name.rstrip(b"\0").decode("ascii","strict").lstrip("_")
        value, sec = struct.unpack_from("<Ih",raw,p+8)
        if name in found and 0 < sec <= len(rows):
            found[name].add(base+rows[sec-1][1]+value)
        i += 1+raw[p+17]
    if any(len(v)!=1 for v in found.values()):
        raise ValueError(f"original enemy global symbols unresolved: {found}")
    return {k:next(iter(v)) for k,v in found.items()}


def map_image(cpu, raw):
    base, rows = sections(raw)
    pe = struct.unpack_from("<I",raw,60)[0]
    optional = pe+24
    image_size = struct.unpack_from("<I",raw,optional+56)[0]
    if not 0 < image_size <= 0x2000000:
        raise ValueError("unexpected original PE image size")
    cpu.mem_map(base,(image_size+4095)&~4095)
    for _,rva,size,offset,_ in rows:
        if size:
            cpu.mem_write(base+rva,raw[offset:offset+size])


def replay(raw, globals_, case, *, continuation=None, loaded=None):
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE, UcError
    from unicorn.x86_const import (UC_X86_REG_EAX, UC_X86_REG_EBP, UC_X86_REG_ESP,
        UC_X86_REG_EIP, UC_X86_REG_EFLAGS, UC_X86_REG_FPCW)
    if loaded is None:
        cpu=Uc(UC_ARCH_X86,UC_MODE_32)
        map_image(cpu,raw)
        enemy_index,template_id=0,88
    else:
        if continuation is not None and not getattr(continuation,"supports_loaded_master",False):
            raise ValueError("continuation is not admitted for loaded masters")
        cpu,enemy_index,template_id=loaded
    scratch=0x20000000
    cpu.mem_map(scratch,0x40000)
    variant,template,sp=scratch+0x1000,scratch+0x3000,scratch+0x3e000
    def put(addr,*values):
        cpu.mem_write(addr,struct.pack("<"+"i"*len(values),*values))
    def get(addr,n=1):
        return struct.unpack("<"+"i"*n,cpu.mem_read(addr,4*n))
    if loaded is None:
        # Single variant at index 0; zeroed tail supplies resolved template index 0.
        put(variant,1,88,case["level_min"],case["level_max"],1,1,0,37,0)
        put(template,88,case["init_num"],case["lvup_point"],*case["base"],case["modai"])
        put(template+29*4,5,100250)
        for name,value in (("ENEMY_enemy",variant),("ENEMYTEMP_enemy",template),
                           ("ENEMY_enemynum",1),("ENEMYTEMP_enemynum",1)):
            put(globals_[name],value)
    put(sp,scratch+0x100,enemy_index,case["baselevel"])
    cpu.reg_write(UC_X86_REG_ESP,sp)
    cpu.reg_write(UC_X86_REG_EFLAGS,2)
    cpu.reg_write(UC_X86_REG_FPCW,0x037f)
    roll_iter=iter(case["raw_rand"])
    consumed=[]
    tail_rng=[]
    calls=Counter()
    snapshot={}
    if continuation is not None:
        continuation.initialize(cpu,scratch,case,get,put)
    def hook(machine,address,size,_):
        esp=machine.reg_read(UC_X86_REG_ESP)
        if continuation is not None and continuation.observe(machine,address,size,esp,get,put):
            return
        if address==ALLOCATOR:
            ret,record=get(esp,2)
            if ret!=ALLOCATOR_CALL+5 or not scratch<=record<=scratch+0x40000-0x2000:
                raise ValueError("allocator argument outside fixture")
            snapshot.update({name:get(record+4+4*key)[0] for name,key in FIELDS.items()})
            snapshot["allocpoint"] &= 0xffffffff
            if continuation is None:
                machine.emu_stop()
            else:
                continuation.preallocation(record,snapshot)
            return
        if address in (DEFAULT,MEMSET,RAND,STRCOPY):
            calls[address]+=1
            ret=get(esp)[0]
            if not CREATOR<=ret<END:
                raise ValueError("unexpected adapter caller")
            if address==RAND:
                if snapshot and loaded is not None and continuation is not None:
                    # The exact preflight records two direct rand call sites
                    # after allocation. Keep them outside the birth fixture.
                    site=ret-5
                    if (site not in (0x46c428,0x46c7f0)
                            or len(consumed)!=len(case["raw_rand"])
                            or len(tail_rng)>=16):
                        raise ValueError(f"unadmitted post-allocation RNG at {site:#x}; trace={tail_rng}")
                    value=RAW_RAND_SCALE-1
                    tail_rng.append({"call_va":site,"raw_value":value})
                    import sys
                    print(f"loaded-master post-allocation RNG {site:#x}: {value}",file=sys.stderr,flush=True)
                else:
                    try:
                        value=next(roll_iter)
                    except StopIteration as exc:
                        raise ValueError(f"more native birth RNG calls than fixture input at {ret-5:#x}; allocated={bool(snapshot)}") from exc
                    consumed.append(value)
            elif address==DEFAULT:
                record,ident=get(esp+4,2)
                if ident!=31010 or not scratch<=record<scratch+0x40000:
                    raise ValueError("unexpected default-record request")
                if continuation is not None:
                    # The extended lane executes the authenticated default
                    # record routine, unlike the accepted bounded prior lane.
                    return
                # Already zeroed by the caller. Unresolved default values stay
                # outside this numeric write witness, not a native default claim.
                value=1
            elif address==MEMSET:
                dest,byte,count=get(esp+4,3)
                if not scratch<=dest<=scratch+0x40000-count or not 0<count<=0x4000:
                    raise ValueError("unexpected memset bounds")
                machine.mem_write(dest,bytes([byte&255])*count)
                value=dest
            else:
                dest,count,source=get(esp+4,3)
                if not scratch<=dest<scratch+0x40000 or not 0<count<=256:
                    raise ValueError("unexpected name copy bounds")
                machine.mem_write(dest,b"\0")
                value=dest
            machine.reg_write(UC_X86_REG_EAX,value)
            machine.reg_write(UC_X86_REG_ESP,esp+4)
            machine.reg_write(UC_X86_REG_EIP,ret)
            return
        if continuation is not None and continuation.allowed(address,size):
            return
        if not (CREATOR<=address<END or STACK_HELPER[0]<=address<STACK_HELPER[1]):
            raise ValueError(f"original creator escaped authorized code at {address:#x}")
    cpu.hook_add(UC_HOOK_CODE,hook)
    try:
        cpu.emu_start(CREATOR,scratch+0x100,count=30000)
    except UcError as exc:
        raise ValueError(f"native creator fault at {cpu.reg_read(UC_X86_REG_EIP):#x}") from exc
    if not snapshot:
        raise AssertionError(f"allocator not reached: pc={cpu.reg_read(UC_X86_REG_EIP):#x}, rng={consumed}, calls={dict(calls)}")
    if consumed!=case["raw_rand"] or any(calls[x]!=1 for x in (DEFAULT,MEMSET,STRCOPY)):
        raise AssertionError(f"native adapter/RNG boundary drift: {dict(calls)} {consumed}")
    raw_rng=iter(consumed)
    level=case["baselevel"] or case["level_min"]+next(raw_rng)*(case["level_max"]-case["level_min"]+1)//RAW_RAND_SCALE
    offsets=tuple(next(raw_rng)*5//RAW_RAND_SCALE-2 for _ in range(4))
    allocation=tuple(next(raw_rng)*4//RAW_RAND_SCALE for _ in range(10))
    model=project_pet_birth(template_base=case["base"],init_num=case["init_num"],
          lvup_point=case["lvup_point"],level=level,offsets=offsets,birth_rolls=allocation)
    expected={"level":level,"template":template_id,"modai":case["modai"],"variable_ai":0,
              "allocpoint":model.packed_alloc_point,"petrank":model.rank,
              **dict(zip(("vital","strength","toughness","dexterity"),model.internal_stats))}
    if snapshot!=expected:
        raise AssertionError(f"original birth/model mismatch {case}: native={snapshot}, expected={expected}")
    result={"inputs":case,"offsets":offsets,"allocation":allocation,"native":snapshot}
    if continuation is not None:
        result["creation"]=continuation.result()
        if loaded is not None:
            result["creation"]["post_allocation_rng"] = tail_rng
            result["creation"]["post_allocation_rng_policy"] = "bounded scripted maximum; no distribution claim"
    return result


def derive(archive,exe):
    raw=exe.read_bytes()
    _,take,_,_,_=capture.original_image(raw,capture.SYMBOLS|{"_ENEMY_createEnemy":CREATOR})
    capture.verify_archive(archive,json.loads(capture.REPORT.read_bytes())["source_member"],raw)
    if hashlib.sha256(take(CREATOR,END-CREATOR)).hexdigest()!="272ea96beb6b4209879d853a08d75d1331726c501dff585b2d858c1e7579dc0b":
        raise ValueError("original creator bytes drift")
    globals_=symbols(raw)
    constant_witnesses=random_scale_witness(take)
    rows=[]
    # Distinct bases around all six rank thresholds, fixed and randomly
    # chosen levels, zero/negative and positive MODAI, varied raw RNG lanes.
    for rankbase in ((25,25,25,25),(20,25,25,25),(20,20,25,25),
                     (20,20,20,25),(20,20,20,20),(11,17,23,19)):
        for index,level in enumerate((1,20,130,0)):
            rolls=[RAW_ROLLS[(i+index)%5] for i in range(14)]
            case={"base":rankbase,"baselevel":level,"level_min":1,"level_max":5,
                  "init_num":20,"lvup_point":4,"modai":(-7,0,100,200)[index],
                  "raw_rand":([RAW_RAND_SCALE-1] if level==0 else [])+rolls}
            rows.append(replay(raw,globals_,case))
    # Boundary-focused cases deliberately exercise every offset bin and
    # allocation destination, including immediately adjacent raw values.
    for raw_roll in (0, (RAW_RAND_SCALE+4)//5-1, (RAW_RAND_SCALE+4)//5,
                     RAW_RAND_SCALE//4-1, RAW_RAND_SCALE//4,
                     RAW_RAND_SCALE//2-1, RAW_RAND_SCALE//2,
                     3*RAW_RAND_SCALE//4-1, 3*RAW_RAND_SCALE//4,
                     RAW_RAND_SCALE-1):
        rows.append(replay(raw,globals_,{"base":(21,23,25,27),
            "baselevel":1,"level_min":1,"level_max":5,"init_num":20,
            "lvup_point":4,"modai":100,"raw_rand":[raw_roll]*14}))
    return {"schema":"stoneage.pet.recovered25.wild_birth_preallocation.r1",
        "field_numbers":FIELDS,"raw_rand_scale_candidate":RAW_RAND_SCALE,
        "raw_rand_constant_witnesses":constant_witnesses,
        "exe_sha256":capture.EXE_SHA,"archive_sha256":capture.ARCHIVE_SHA,
        "globals":globals_,"cases":rows,"case_count":len(rows),
        "native_preallocation_execution":True,"native_allocation_executed":False,
        "default_and_libc_adapters":True,"controlled_master_records":True,
        "natural_rng_distribution_verified":False,"historical_official_deployment_verified":False,
        "original_assets_published":False,"official_closures":0}


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--archive",type=Path,required=True)
    ap.add_argument("--exe",type=Path,required=True)
    args=ap.parse_args()
    print(json.dumps(derive(args.archive,args.exe),indent=2,sort_keys=True))


if __name__=="__main__":
    main()
