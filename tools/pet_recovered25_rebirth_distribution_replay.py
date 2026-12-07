"""Isolated original x86 four-component rebirth distribution replay.

Two distinct caller blocks are exercised with explicitly supplied frame inputs.
The NPC block receives the already computed total and clamped helper sum.
The alternate block is labeled by weighted/unweighted arrays, not assumed
NPC roles or eligibility. No external function executes in either block.
"""
import argparse
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

from tools.pet_recovered25_rebirth_binary_screen import EXE_SHA
from tools.pet_recovered25_rebirth_total_replay import sections, model


def distribute(weighted, unweighted, denominator_contribution, total):
    values=(*weighted,*unweighted)
    if (len(weighted)!=4 or len(unweighted)!=4
            or any(type(v) is not int or not 0<=v<=255 for v in values)
            or type(denominator_contribution) is not int
            or not 0<=denominator_contribution<=1020
            or type(total) is not int or not 0<=total<=200):
        raise ValueError("outside bounded distribution domain")
    denominator=4*sum(weighted)+denominator_contribution
    if denominator<=0:
        raise ValueError("zero denominator is not normalized")
    return tuple(total*(4*a+b)//denominator for a,b in zip(weighted,unweighted))


def fixtures():
    pairs=[
        ((25,25,25,25),(25,25,25,25)),
        ((11,23,37,41),(43,7,19,3)),
        ((41,37,23,11),(3,19,7,43)),
        ((25,25,25,25),(50,50,50,50)),
        ((1,0,0,0),(0,0,0,0)),
        ((0,0,0,0),(1,2,3,4)),
        ((0,1,254,255),(255,254,1,0)),
        ((50,1,2,3),(0,0,0,0)),
    ]
    for weighted,unweighted in pairs:
        actual=sum(unweighted)
        for contribution in sorted({actual,min(actual,150)}):
            for total in (0,1,80,99,103,150,200):
                yield weighted,unweighted,contribution,total
    # Chain the previously validated GetAns model with asymmetric ordinary
    # NPC components across both caps. These are controlled calculation
    # inputs, not assertions about legitimately acquired pets.
    for weighted,unweighted in pairs[:4]:
        contribution=min(sum(unweighted),150)
        for level,rank,prior in product((80,100,130,140),(0,5),(0,1)):
            total=model(contribution,sum(weighted),level,rank,prior,64,(100.,1.3,1.2))
            if 0<=total<=200:
                yield weighted,unweighted,contribution,total


def replay(data):
    from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
    from unicorn.x86_const import (
        UC_X86_REG_EAX,UC_X86_REG_EBP,UC_X86_REG_ESP,UC_X86_REG_EIP,
        UC_X86_REG_EFLAGS,UC_X86_REG_EDX,UC_X86_REG_ECX,UC_X86_REG_EDI,
    )
    if hashlib.sha256(data).hexdigest()!=EXE_SHA:
        raise ValueError("preserved executable fingerprint mismatch")
    base,rows=sections(data)
    end=max(rva+size for rva,size,_ in rows)
    cpu=Uc(UC_ARCH_X86,UC_MODE_32)
    cpu.mem_map(base,(end+4095)&~4095)
    for rva,size,ptr in rows:
        if size:
            cpu.mem_write(base+rva,data[ptr:ptr+size])
    scratch=0x20000000
    cpu.mem_map(scratch,0x5000)
    frame,sp=scratch+0x2000,scratch+0x4000
    allowed=None
    def hook(cpu,addr,size,_):
        if not allowed[0]<=addr<allowed[1]:
            raise AssertionError(f"unexpected instruction outside distribution block: {addr:#x}")
    cpu.hook_add(UC_HOOK_CODE,hook)
    def put(offset,val):
        cpu.mem_write(frame-offset,struct.pack("<i",val))
    def get(offset):
        return struct.unpack("<i",cpu.mem_read(frame-offset,4))[0]
    def setup():
        cpu.mem_write(frame-0x200,b"\0"*0x200)
        for reg,val in ((UC_X86_REG_EBP,frame),(UC_X86_REG_ESP,sp),
                        (UC_X86_REG_EFLAGS,2),(UC_X86_REG_EAX,0),
                        (UC_X86_REG_ECX,0),(UC_X86_REG_EDX,0),(UC_X86_REG_EDI,0)):
            cpu.reg_write(reg,val)
    cases=0
    clamp_witnesses=[]
    for weighted,unweighted,contribution,total in sorted(set(fixtures())):
        expected=distribute(weighted,unweighted,contribution,total)
        setup()
        for i,(a,b) in enumerate(zip(weighted,unweighted)):
            put(0xf0+4*i,a)
            put(0xe0+4*i,b)
        put(0x100,sum(weighted))
        put(0x164,contribution)
        cpu.reg_write(UC_X86_REG_EAX,total)
        allowed=(0x4c1d4d,0x4c1de8)
        cpu.emu_start(*allowed,count=100)
        npc=tuple(get(0xa8-4*i) for i in range(4))
        if cpu.reg_read(UC_X86_REG_EIP)!=allowed[1] or npc!=expected:
            raise AssertionError(f"NPC distribution mismatch: {npc} != {expected}")
        setup()
        for i,(a,b) in enumerate(zip(weighted,unweighted)):
            put(0x28-4*i,a)
            put(0x38-4*i,b)
        put(0x50,contribution)
        cpu.reg_write(UC_X86_REG_EDI,total)
        allowed=(0x44b420,0x44b45a)
        cpu.emu_start(*allowed,count=150)
        alt=tuple(get(0x38-4*i) for i in range(4))
        scaled=tuple(get(0x28-4*i) for i in range(4))
        if (cpu.reg_read(UC_X86_REG_EIP)!=allowed[1] or alt!=expected
                or scaled!=tuple(4*a for a in weighted)):
            raise AssertionError(f"alternate distribution mismatch: {alt} != {expected}")
        if contribution<sum(unweighted) and total==150:
            clamp_witnesses.append({"weighted":weighted,"unweighted":unweighted,
                "denominator_contribution":contribution,"total":total,
                "output":expected,"output_sum":sum(expected)})
        cases+=1
    return {"schema":"stoneage.pet.recovered25.rebirth_distribution_replay.r1",
        "exe_sha256":EXE_SHA,"npc_cases":cases,"alternate_cases":cases,
        "npc_block":[0x4c1d4d,0x4c1de8],"alternate_block":[0x44b420,0x44b45a],
        "zero_denominator_rejected_by_reference_domain":True,
        "clamped_denominator_witnesses":clamp_witnesses,
        "external_calls_executed":0,"alternate_array_roles_verified":False,
        "full_native_rebirth_execution_verified":False,
        "official_closures":0,"original_assets_published":False}


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--exe",type=Path,required=True)
    args=ap.parse_args()
    print(json.dumps(replay(args.exe.read_bytes()),indent=2,sort_keys=True))


if __name__=="__main__":
    main()
