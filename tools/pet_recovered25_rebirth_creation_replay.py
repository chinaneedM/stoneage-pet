"""Execute preserved GetNewPet with explicit RNG and external state stubs.

The original function and its branches execute; no full server, real RNG,
actual character setter implementation or historical eligibility is claimed.
"""
import argparse
from fractions import Fraction
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

from tools.pet_recovered25_rebirth_binary_screen import EXE_SHA
from tools.pet_recovered25_rebirth_total_replay import sections,round_binary


def replay(data):
    from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
    from unicorn.x86_const import (
        UC_X86_REG_EAX,UC_X86_REG_EBP,UC_X86_REG_ESP,UC_X86_REG_EIP,
        UC_X86_REG_EFLAGS,UC_X86_REG_FPCW,UC_X86_REG_FPSW,
    )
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
    def read_i(addr):
        return struct.unpack("<i",cpu.mem_read(addr,4))[0]
    def write_i(addr,val):
        cpu.mem_write(addr,struct.pack("<I",val&0xffffffff))
    thresholds=tuple(read_i(0x575040+8*i) for i in range(6))
    if thresholds!=(130,100,95,85,80,0):
        raise AssertionError(f"rebirth rank table mismatch {thresholds}")
    offset_constants=tuple(struct.unpack("<d",cpu.mem_read(a,8))[0]
                           for a in (0x597e78,0x597e80))
    allocation_constants=tuple(struct.unpack("<f",cpu.mem_read(a,4))[0]
                               for a in (0x597e70,0x597e6c))
    if any(not 0<c<10 for c in (*offset_constants,*allocation_constants)):
        raise AssertionError("unexpected RNG constants")
    def bucket(raw,constants):
        first=round_binary(Fraction(raw)*Fraction.from_float(constants[0]),64)
        return int(round_binary(first*Fraction.from_float(constants[1]),64))
    # Use deterministic midpoint and endpoint values in the signed rand
    # domain; require observed coverage rather than assuming a modulus RNG.
    raw_candidates=sorted({0,1,2**31-1,*[i*(2**31)//100 for i in range(100)]})
    offsets={}
    allocations={}
    for raw in raw_candidates:
        v=bucket(raw,offset_constants)-2
        if -2<=v<=2:
            offsets.setdefault(v,raw)
        k=bucket(raw,allocation_constants)
        if 0<=k<=3:
            allocations.setdefault(k,raw)
    if set(offsets)!=set(range(-2,3)) or set(allocations)!=set(range(4)):
        raise AssertionError(f"RNG bucket coverage mismatch: {offsets}, {allocations}")
    scratch=0x20000000
    cpu.mem_map(scratch,0x10000)
    enemy,template,work,sp,sentinel=(scratch+x for x in (0x1000,0x3000,0x5000,0xc000,0xe000))
    owner,pet=7,11
    write_i(0x5d37c8,1)
    write_i(0x5d37b8,enemy)
    write_i(0x5d37e8,1)
    write_i(0x5d37d8,template)
    write_i(enemy+0x13c,0)
    # Unique sentinel pointers for owner character fields; no raw strings
    # or external server getters are executed.
    owner_key,owner_name=scratch+0x7000,scratch+0x7100
    events=[]
    stream=[]
    state={}
    def hook(cpu,address,size,_):
        if 0x46e190<=address<0x46e7e0:
            return
        esp=cpu.reg_read(UC_X86_REG_ESP)
        def arg(i):
            return read_i(esp+4+4*i)
        ret=0
        if address==0x55b030:
            if not stream:
                raise AssertionError("unexpected random draw")
            ret=stream.pop(0)
            events.append(("rand",ret))
        elif address==0x42dcf0:
            assert arg(2)==pet
            events.append(("set_int",arg(3),arg(4)))
        elif address==0x4337d0:
            events.append(("max_exp",arg(0),arg(1)))
        elif address==0x438840:
            assert arg(0)==pet
            events.append(("compliance",pet))
        elif address==0x42ddc0:
            assert (arg(2),arg(3))==(pet,13)
            events.append(("get_work",13))
            ret=state["maxhp"]
        elif address==0x42d960:
            assert arg(2)==owner
            events.append(("owner_check",owner))
            ret=int(state["owner_valid"])
        elif address==0x42de30:
            assert (arg(2),arg(3),arg(4))==(pet,83,owner)
            events.append(("set_work",83,owner))
        elif address==0x42dc30:
            assert arg(2)==owner and arg(3) in (0,2)
            events.append(("get_char",arg(3)))
            ret=owner_key if arg(3)==2 else owner_name
        elif address==0x42df10:
            assert arg(2)==pet
            events.append(("set_char",arg(3),arg(4)))
        elif address==0x42db90:
            assert (arg(0),arg(1))==(pet,79)
            events.append(("get_int",79))
            ret=state["prior"]
        else:
            raise AssertionError(f"unexpected GetNewPet callback {address:#x}")
        ret_va,=struct.unpack("<I",cpu.mem_read(esp,4))
        cpu.reg_write(UC_X86_REG_EAX,ret&0xffffffff)
        cpu.reg_write(UC_X86_REG_ESP,esp+4)
        cpu.reg_write(UC_X86_REG_EIP,ret_va)
    cpu.hook_add(UC_HOOK_CODE,hook)
    def setup(values,idx=0):
        events.clear()
        stream.clear()
        cpu.mem_write(work,struct.pack("<4i",*values))
        cpu.mem_write(sp,struct.pack("<I4i",sentinel,owner,pet,idx,work))
        for reg,val in ((UC_X86_REG_ESP,sp),(UC_X86_REG_EBP,0),
                        (UC_X86_REG_EFLAGS,2),(UC_X86_REG_FPCW,0x037f),
                        (UC_X86_REG_FPSW,0)):
            cpu.reg_write(reg,val)
    cases=0
    rank_coverage=set()
    # Hit both sides of every threshold while varying offsets and distribution.
    for total,pattern,owner_valid,prior,initnum in product(
            (79,80,84,85,94,95,99,100,129,130),
            (0,1,2),(False,True),(0,1),(20,31)):
        q,r=divmod(total,4)
        post=tuple(q+int(i<r) for i in range(4))
        off=((0,0,0,0),(-2,2,-1,1),(2,-2,1,-1))[pattern]
        pre=tuple(v-d for v,d in zip(post,off))
        dest=((0,)*10, (0,1,2,3,0,1,2,3,0,1), (3,)*10)[pattern]
        random_values=[offsets[v] for v in off]+[allocations[v] for v in dest]
        setup(pre)
        state.update(owner_valid=owner_valid,prior=prior,maxhp=321)
        write_i(template+4,initnum)
        stream.extend(random_values)
        rank=next(i for i,v in enumerate(thresholds) if total>=v)
        rank_coverage.add(rank)
        packed=sum(v<<s for v,s in zip(post,(24,16,8,0)))
        allocated=tuple(v+dest.count(i) for i,v in enumerate(post))
        expected=[("rand",v) for v in random_values[:4]]
        expected.extend([("set_int",61,packed),("set_int",65,rank)])
        expected.extend(("rand",v) for v in random_values[4:])
        expected.extend(("set_int",13+i,v*initnum) for i,v in enumerate(allocated))
        expected.extend([("max_exp",pet,0),("set_int",8,1),("set_int",23,7),
                         ("compliance",pet),("get_work",13),("set_int",10,321),
                         ("owner_check",owner)])
        if owner_valid:
            expected.extend([("set_work",83,owner),("get_char",2),
                             ("set_char",3,owner_key),("get_char",0),
                             ("set_char",4,owner_name)])
        expected.extend([("set_int",54,3),("get_int",79),("set_int",79,prior+1)])
        cpu.emu_start(0x46e190,sentinel,count=5000)
        if (cpu.reg_read(UC_X86_REG_EIP)!=sentinel or cpu.reg_read(UC_X86_REG_EAX)!=pet
                or stream or events!=expected or tuple(read_i(work+4*i) for i in range(4))!=allocated
                or cpu.reg_read(UC_X86_REG_FPCW)!=0x037f):
            raise AssertionError(f"creation mismatch case {cases}, expected {expected}, got {events}")
        cases+=1
    rejected=0
    for idx,template_idx in ((-1,0),(1,0),(0,-1),(0,1)):
        setup((25,)*4,idx)
        write_i(enemy+0x13c,template_idx)
        cpu.emu_start(0x46e190,sentinel,count=500)
        if (cpu.reg_read(UC_X86_REG_EIP)!=sentinel or cpu.reg_read(UC_X86_REG_EAX)!=0xffffffff
                or events or tuple(read_i(work+4*i) for i in range(4))!=(25,)*4):
            raise AssertionError("invalid template rejection mismatch")
        rejected+=1
    return {"schema":"stoneage.pet.recovered25.rebirth_creation_replay.r1",
            "exe_sha256":EXE_SHA,"creation_cases":cases,"rejection_cases":rejected,
            "rank_thresholds":thresholds,"rank_coverage":sorted(rank_coverage),
            "offset_constants":offset_constants,"allocation_constants":allocation_constants,
            "random_draws_per_success":14,"offset_buckets_exercised":sorted(offsets),
            "allocation_buckets_exercised":sorted(allocations),
            "rng_stubbed":True,"external_character_callbacks_stubbed":True,
            "native_full_rebirth_execution_verified":False,
            "official_closures":0,"original_assets_published":False}


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--exe",type=Path,required=True)
    args=ap.parse_args()
    print(json.dumps(replay(args.exe.read_bytes()),indent=2,sort_keys=True))


if __name__=="__main__":
    main()
