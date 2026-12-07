"""Replay the distinct preserved PETTRANS_PetTransManStatus body.

The first pet operand supplies the weighted array AND denominator contribution.
The second supplies the unweighted array, level, rank, count and template ID.
Do not infer game-facing availability or substitute the ordinary NPC formula.
All external callbacks are synthetic; GetNewPet is separately verified.
"""
import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

from tools.pet_recovered25_rebirth_binary_screen import EXE_SHA
from tools.pet_recovered25_rebirth_total_replay import sections, model
from tools.pet_recovered25_rebirth_distribution_replay import distribute

OWNER,FIRST,SECOND=7,12,11
DEFAULT=(50,)*4


def pack(parts):
    return sum(v<<s for v,s in zip(parts,(24,16,8,0)))


def expected(f,constants):
    weighted=f["first"] if f["first_valid"] else DEFAULT
    unweighted=f["second"] if f["second_valid"] else DEFAULT
    m=min(sum(weighted),150) if f["first_valid"] else 200
    p=min(sum(unweighted),150) if f["second_valid"] else 200
    rank=f["rank"] if f["second_valid"] else 1
    total=model(m,p,f["level"],rank,f["prior"],64,constants)
    # Unlike the ordinary NPC path, the first operand supplies both the
    # fourfold weighting and the denominator's additional contribution.
    allocation=distribute(weighted,unweighted,m,total)
    return total,allocation


def fixtures():
    for first,second in (
        ((43,7,19,3),(11,23,37,41)),
        ((11,23,37,41),(43,7,19,3)),
        ((50,50,50,50),(25,25,25,25)),
        ((1,0,0,0),(10,20,30,40)),
        ((25,25,25,25),(50,50,50,50)),
    ):
        for first_valid,second_valid,prior,level,rank in product(
                (True,False),(True,False),(0,1),(80,130,140),(0,5)):
            yield dict(first=first,second=second,first_valid=first_valid,
                       second_valid=second_valid,prior=prior,level=level,rank=rank,
                       template=True,creation=True)
    for template,creation in ((False,True),(True,False)):
        yield dict(first=(43,7,19,3),second=(11,23,37,41),
                   first_valid=True,second_valid=True,prior=0,level=130,rank=0,
                   template=template,creation=creation)


def replay(data):
    from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
    from unicorn.x86_const import (UC_X86_REG_EAX,UC_X86_REG_EBP,UC_X86_REG_ESP,
        UC_X86_REG_EIP,UC_X86_REG_EFLAGS,UC_X86_REG_FPCW,UC_X86_REG_FPSW)
    if hashlib.sha256(data).hexdigest()!=EXE_SHA:
        raise ValueError("preserved executable fingerprint mismatch")
    base,rows=sections(data)
    pe,=struct.unpack_from("<I",data,0x3c)
    image_size,=struct.unpack_from("<I",data,pe+24+56)
    cpu=Uc(UC_ARCH_X86,UC_MODE_32)
    cpu.mem_map(base,(image_size+4095)&~4095)
    for rva,size,ptr in rows:
        if size:
            cpu.mem_write(base+rva,data[ptr:ptr+size])
    constants=(struct.unpack("<f",cpu.mem_read(0x595ce8,4))[0],
               struct.unpack("<d",cpu.mem_read(0x595cf0,8))[0],
               struct.unpack("<d",cpu.mem_read(0x595cf8,8))[0])
    if constants!=(100.,1.3,1.2):
        raise AssertionError(f"alternate caller constants differ: {constants}")
    scratch=0x20000000
    cpu.mem_map(scratch,0x10000)
    sp,sentinel=scratch+0xc000,scratch+0xe000
    def read_i(addr):
        return struct.unpack("<i",cpu.mem_read(addr,4))[0]
    events=[]
    current={}
    def hook(cpu,address,size,_):
        if 0x44b280<=address<0x44b6b0:
            return
        esp=cpu.reg_read(UC_X86_REG_ESP)
        def arg(i):
            return read_i(esp+4+4*i)
        ret=0
        if address==0x42d960:
            who=arg(2)
            assert who in (FIRST,SECOND)
            ret=int(current["first_valid"] if who==FIRST else current["second_valid"])
            events.append(("check",who,ret))
        elif address==0x42db90:
            who,key=arg(0),arg(1)
            assert who in (FIRST,SECOND)
            if who==FIRST:
                ret={61:pack(current["first"]),65:2}[key]
            else:
                ret={61:pack(current["second"]),65:current["rank"],8:current["level"],
                     79:current["prior"],53:100}[key]
            events.append(("get",who,key))
        elif address==0x55ad30:
            ret=scratch+0x100
        elif address==0x55af50:
            events.append(("total",arg(2)))
        elif address==0x46a210:
            ret=2
        elif address==0x46a100:
            assert arg(1)==1 and arg(0) in (0,1)
            ret=100 if current["template"] and arg(0)==1 else 101
        elif address==0x46e190:
            assert (arg(0),arg(1),arg(2))==(OWNER,SECOND,1)
            vals=tuple(read_i(arg(3)+4*i) for i in range(4))
            events.append(("create",OWNER,SECOND,1,vals))
            ret=SECOND if current["creation"] else -1
        else:
            raise AssertionError(f"unexpected alternate caller callback {address:#x}")
        ret_va,=struct.unpack("<I",cpu.mem_read(esp,4))
        cpu.reg_write(UC_X86_REG_EAX,ret&0xffffffff)
        cpu.reg_write(UC_X86_REG_ESP,esp+4)
        cpu.reg_write(UC_X86_REG_EIP,ret_va)
    cpu.hook_add(UC_HOOK_CODE,hook)
    cases=0
    fallbacks=0
    rejected=0
    witnesses=[]
    for current in fixtures():
        events.clear()
        total,allocation=expected(current,constants)
        cpu.mem_write(sp,struct.pack("<I3i",sentinel,OWNER,FIRST,SECOND))
        for reg,val in ((UC_X86_REG_ESP,sp),(UC_X86_REG_EBP,0),
                        (UC_X86_REG_EFLAGS,2),(UC_X86_REG_FPCW,0x037f),
                        (UC_X86_REG_FPSW,0)):
            cpu.reg_write(reg,val)
        cpu.emu_start(0x44b280,sentinel,count=10000)
        expected_events=[("check",FIRST,int(current["first_valid"]))]
        if current["first_valid"]:
            expected_events.extend([("get",FIRST,61),("get",FIRST,65)])
        expected_events.append(("check",SECOND,int(current["second_valid"])))
        if current["second_valid"]:
            expected_events.extend([("get",SECOND,61),("get",SECOND,65)])
        expected_events.extend([("get",SECOND,8),("get",SECOND,79),
                                ("total",total),("get",SECOND,53)])
        if current["template"]:
            expected_events.append(("create",OWNER,SECOND,1,allocation))
        expected_result=SECOND if current["template"] and current["creation"] else 0xffffffff
        if (cpu.reg_read(UC_X86_REG_EIP)!=sentinel
                or cpu.reg_read(UC_X86_REG_EAX)!=expected_result
                or cpu.reg_read(UC_X86_REG_FPCW)!=0x037f
                or events!=expected_events):
            raise AssertionError(f"alternate case {cases} {current}: expected {expected_events}, got {events}")
        cases+=1
        fallbacks+=int(not current["first_valid"] or not current["second_valid"])
        rejected+=int(expected_result==0xffffffff)
        if len(witnesses)<8 and current["level"]==130 and current["rank"]==0:
            witnesses.append({"inputs":current,"total":total,"allocation":allocation})
    return {"schema":"stoneage.pet.recovered25.rebirth_alternate_caller_replay.r1",
            "exe_sha256":EXE_SHA,"compiled_constants":constants,
            "cases":cases,"invalid_index_fallback_cases":fallbacks,
            "template_or_creation_rejection_cases":rejected,"witnesses":witnesses,
            "weighted_operand_also_supplies_denominator_contribution":True,
            "native_alternate_caller_executed":True,"external_callbacks_stubbed":True,
            "native_creation_body_executed_in_this_replay":False,
            "actual_invalid_index_getter_semantics_verified":False,
            "historical_entry_availability_verified":False,
            "full_native_rebirth_execution_verified":False,"official_closures":0,
            "original_assets_published":False}


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--exe",type=Path,required=True)
    args=ap.parse_args()
    print(json.dumps(replay(args.exe.read_bytes()),indent=2,sort_keys=True))


if __name__=="__main__":
    main()
