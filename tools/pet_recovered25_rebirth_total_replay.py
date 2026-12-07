"""Replay the exact preserved GetAns function with explicit x87 precision.

Only logging callbacks are stubbed. Compare compiled execution against an
independent rational, nearest-even x87 model and the retained descendant
comparison. Process-wide historical x87 control word is not yet authenticated.
"""
import argparse
from fractions import Fraction
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
import importlib.util

from tools.pet_recovered25_rebirth_binary_screen import EXE_SHA


def round_binary(x, precision):
    if not x:
        return Fraction(0)
    if x<0:
        return -round_binary(-x,precision)
    exp=x.numerator.bit_length()-x.denominator.bit_length()
    scale=Fraction(2)**exp
    if x<scale:
        exp-=1
    unit=Fraction(2)**(exp-precision+1)
    return round(x/unit)*unit


def model(m,p,lv,rank,prior,precision,constants):
    divisor,multiplier,rank_multiplier=map(Fraction.from_float,constants)
    x=round_binary(Fraction(m)/divisor,precision)
    power=x
    for _ in range(4):
        power=round_binary(power*x,precision)
    bonus=0 if power<1 else int(round_binary(
        round_binary(power*multiplier,precision),24))
    factor=int(round_binary((5-rank)*rank_multiplier,precision))+5
    raw=bonus+p+int(Fraction(min(lv,130)-100,factor))
    return min(raw,200 if prior else 150)


def sections(data):
    pe,=struct.unpack_from("<I",data,0x3c)
    if data[:2]!=b"MZ" or data[pe:pe+4]!=b"PE\0\0":
        raise ValueError("not a PE")
    machine,count=struct.unpack_from("<HH",data,pe+4)
    optsize,=struct.unpack_from("<H",data,pe+20)
    opt=pe+24
    if machine!=0x14c or struct.unpack_from("<H",data,opt)[0]!=0x10b:
        raise ValueError("not x86 PE32")
    base,=struct.unpack_from("<I",data,opt+28)
    rows=[]
    for i in range(count):
        _,rva,size,ptr=struct.unpack_from("<IIII",data,opt+optsize+40*i+8)
        if size and ptr+size>len(data):
            raise ValueError("section exceeds PE")
        rows.append((rva,size,ptr))
    return base,rows


def descendant_answer():
    path=Path(__file__).resolve().parents[1]/"tests/test_pet_descendant_rebirth.py"
    spec=importlib.util.spec_from_file_location("pet_descendant_comparison",path)
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.answer


def replay(data):
    from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
    from unicorn.x86_const import (
        UC_X86_REG_ESP,UC_X86_REG_EIP,UC_X86_REG_EAX,UC_X86_REG_EBP,
        UC_X86_REG_EFLAGS,UC_X86_REG_FPCW,UC_X86_REG_FPSW,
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
    constants=(
        struct.unpack("<f",cpu.mem_read(0x595cd4,4))[0],
        struct.unpack("<d",cpu.mem_read(0x595cd8,8))[0],
        struct.unpack("<d",cpu.mem_read(0x595ce0,8))[0],
    )
    if constants!=(100.,1.3,1.2):
        raise ValueError(f"native rebirth constant mismatch {constants!r}")
    scratch=0x20000000
    cpu.mem_map(scratch,0x4000)
    sp,sentinel=scratch+0x3000,scratch+0x3800
    # Replay only the original startup prefix, stopping before the external
    # Cygwin handoff. Test that precision and rounding are explicitly reset,
    # without assuming the pre-entry CW or later process state.
    startup_cases=[]
    for initial_cw in (0x037f,0x027f,0x007f,0x0f7f,0x0a7f,0x0060):
        cpu.reg_write(UC_X86_REG_ESP,sp)
        cpu.reg_write(UC_X86_REG_EBP,0)
        cpu.reg_write(UC_X86_REG_EFLAGS,2)
        cpu.reg_write(UC_X86_REG_FPCW,initial_cw)
        cpu.emu_start(0x401000,0x40103a,count=100)
        actual_cw=cpu.reg_read(UC_X86_REG_FPCW)
        expected_cw=(initial_cw & 0xf0c0)|0x033f
        if (cpu.reg_read(UC_X86_REG_EIP)!=0x40103a
                or (actual_cw&0x1fff)!=(expected_cw&0x1fff)):
            raise AssertionError(f"startup control word mismatch: {initial_cw:#x} -> {actual_cw:#x}")
        startup_cases.append({"initial":hex(initial_cw),"handoff":hex(actual_cw)})
    calls=[]
    def hook(cpu,address,size,_):
        if 0x44b170<=address<0x44b280:
            return
        if address not in (0x55ad30,0x55af50):
            raise AssertionError(f"unexpected external call {address:#x}")
        calls.append(address)
        esp=cpu.reg_read(UC_X86_REG_ESP)
        ret,=struct.unpack("<I",cpu.mem_read(esp,4))
        cpu.reg_write(UC_X86_REG_EAX,scratch if address==0x55ad30 else 0)
        cpu.reg_write(UC_X86_REG_ESP,esp+4)
        cpu.reg_write(UC_X86_REG_EIP,ret)
    cpu.hook_add(UC_HOOK_CODE,hook)
    comparison=descendant_answer()
    fixtures=sorted(set(
        [(m,100,130,rank,prior) for m,rank,prior in product(range(151),range(6),(0,1))]
        + list(product((0,99,100,101,120,150),(0,80,149,199),
                       (80,99,100,101,129,130,131,200),range(6),(0,1)))
    ))
    results=[]
    for cw,precision in ((0x037f,64),(0x027f,53),(0x007f,24)):
        differences=0
        examples=[]
        for inputs in fixtures:
            cpu.mem_write(sp,struct.pack("<I5i",sentinel,*inputs))
            for reg,val in ((UC_X86_REG_ESP,sp),(UC_X86_REG_EBP,0),
                            (UC_X86_REG_EFLAGS,2),(UC_X86_REG_FPCW,cw),
                            (UC_X86_REG_FPSW,0)):
                cpu.reg_write(reg,val)
            calls.clear()
            cpu.emu_start(0x44b170,sentinel,count=300)
            actual=cpu.reg_read(UC_X86_REG_EAX)
            if actual>=2**31:
                actual-=2**32
            expected=model(*inputs,precision,constants)
            if (cpu.reg_read(UC_X86_REG_EIP)!=sentinel or actual!=expected
                    or cpu.reg_read(UC_X86_REG_FPCW)!=cw
                    or calls!=[0x55ad30,0x55af50]):
                raise AssertionError(f"native total mismatch cw={cw:#x} inputs={inputs}: {actual} != {expected}, calls={calls}")
            old=comparison(*inputs)[2]
            if old!=actual:
                differences+=1
                if len(examples)<12:
                    examples.append({"inputs":inputs,"native":actual,"descendant":old})
        results.append({"x87_control_word":hex(cw),"precision_bits":precision,
                        "cases":len(fixtures),"descendant_disagreements":differences,
                        "disagreement_examples":examples})
    return {"schema":"stoneage.pet.recovered25.rebirth_total_replay.r1",
            "exe_sha256":EXE_SHA,"compiled_constants":constants,
            "startup_prefix_replay_cases":startup_cases,
            "startup_pre_external_handoff_precision_bits":64,
            "precision_results":results,"logging_callbacks_stubbed":True,
            "historical_process_control_word_verified":False,
            "native_full_rebirth_execution_verified":False,
            "official_closures":0,"original_assets_published":False}


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--exe",type=Path,required=True)
    args=ap.parse_args()
    print(json.dumps(replay(args.exe.read_bytes()),sort_keys=True,indent=2))


if __name__=="__main__":
    main()
