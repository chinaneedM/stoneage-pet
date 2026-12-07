"""Execute the actual recovered25 CHAR_setMaxExp helper on bounded live records.

The existing GetNewPet replay proved that the native caller passes zero but
stubbed this helper. This probe executes the compiled helper, index check and
character integer setter. No threshold table, original process, equipment,
or historical deployment claim is made.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess

from tools.pet_recovered25_rebirth_total_replay import sections
from tools.pet_recovered25_rebirth_binary_screen import parse_disassembly, normalized
from tools.stoneage_capture_roster_source import (
    EXE_SHA, ARCHIVE_SHA, CHAR_STRIDE, original_image, REPORT,
    verify_archive,
)

ENTRY = 0x4337d0
CHAR_TABLE = 0x20000000
STACK = 0x21000000
STOP = STACK + 0x7000
EXP_FIELD = 58


def derive(archive, exe):
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE, UcError
    from unicorn.x86_const import (
        UC_X86_REG_EAX, UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_EBP,
        UC_X86_REG_EFLAGS, UC_X86_REG_FPCW,
    )
    raw = exe.read_bytes()
    _, take, _, _, symbols = original_image(raw, {"_CHAR_setMaxExp": ENTRY})
    old = json.loads(REPORT.read_bytes())
    if old["archive_sha256"] != ARCHIVE_SHA:
        raise ValueError("capture source archive mismatch")
    verify_archive(archive, old["source_member"], raw)
    functions = parse_disassembly(subprocess.check_output(
        ["objdump","-d","-Mintel","--no-show-raw-insn",str(exe)],
        text=True,errors="replace"))
    f, = [x for x in functions if x["va"] == ENTRY
          and normalized(x["symbol"]) == "CHAR_setMaxExp"]
    # Derive exact entry boundary from decoded function labels. Known
    # character index/getter/setter windows are reused from WORLD34/36.
    end = min(x["va"] for x in functions if x["va"] > ENTRY)
    if not ENTRY < end <= ENTRY + 0x180:
        raise ValueError("unexpected native helper extent")
    windows = ((ENTRY,end),(0x42d960,0x42da60),(0x42db90,0x42dbac),
               (0x42dc30,0x42dcf0),(0x42dcf0,0x42ddc0),
               (0x42ddc0,0x42de30),(0x42de30,0x42deda))
    base, rows = sections(raw)
    pe, = struct.unpack_from("<I",raw,0x3c)
    size, = struct.unpack_from("<I",raw,pe+24+56)
    cases = []
    for index in (0, 1, 4):
        for before, value in ((321,0),(98765,0),(0,0),(321,17),(17,98765)):
            cpu = Uc(UC_ARCH_X86,UC_MODE_32)
            cpu.mem_map(base,(size+4095)&~4095)
            for rva,n,ptr in rows:
                if n:
                    cpu.mem_write(base+rva,raw[ptr:ptr+n])
            cpu.mem_map(CHAR_TABLE,0x10000)
            cpu.mem_map(STACK,0x8000)

            def put(addr, *v):
                cpu.mem_write(addr,struct.pack("<"+"I"*len(v),*(x&0xffffffff for x in v)))
            def get(addr):
                return struct.unpack("<i",cpu.mem_read(addr,4))[0]

            # Same bounded native character-array pointers used by WORLD36.
            put(0x5ab500,5)
            put(0x6c63f0,CHAR_TABLE)
            for j in range(5):
                start=CHAR_TABLE+j*CHAR_STRIDE
                put(start,1)
                put(start+4+54*4,3)
                put(start+4+8*4,130)
                put(start+4+EXP_FIELD*4,before if j==index else 111+j)
                put(start+4+79*4,1)
            record=CHAR_TABLE+index*CHAR_STRIDE
            original=bytes(cpu.mem_read(CHAR_TABLE,5*CHAR_STRIDE))
            calls=set()
            def hook(machine,addr,n,_):
                if not any(lo<=addr and addr+n<=hi for lo,hi in windows):
                    raise ValueError(f"native EXP setter left approved windows at {addr:#x}")
                if addr in (ENTRY,0x42d960,0x42dcf0):
                    calls.add(addr)
            cpu.hook_add(UC_HOOK_CODE,hook)
            sp=STACK+0x4000
            put(sp,STOP,index,value)
            for reg,val in ((UC_X86_REG_ESP,sp),(UC_X86_REG_EBP,0),
                            (UC_X86_REG_EFLAGS,2),(UC_X86_REG_FPCW,0x037f)):
                cpu.reg_write(reg,val)
            try:
                cpu.emu_start(ENTRY,STOP,count=2000)
            except UcError as exc:
                raise ValueError(f"native EXP setter fault at {cpu.reg_read(UC_X86_REG_EIP):#x}") from exc
            if cpu.reg_read(UC_X86_REG_EIP)!=STOP or cpu.reg_read(UC_X86_REG_ESP)!=sp+4:
                raise AssertionError("native setter did not return through expected frame")
            expected=bytearray(original)
            struct.pack_into("<i",expected,index*CHAR_STRIDE+4+EXP_FIELD*4,value)
            if bytes(cpu.mem_read(CHAR_TABLE,5*CHAR_STRIDE))!=expected:
                raise AssertionError("unexpected character record writes")
            if get(record+4+EXP_FIELD*4)!=value or cpu.reg_read(UC_X86_REG_EAX)!=value:
                raise AssertionError("EXP field or setter return differs")
            cases.append({"index":index,"before":before,"argument":value,
                          "after":value,"returned":value,
                          "all_other_character_bytes_unchanged":True,
                          "executed_entries":sorted(calls)})
    return {"schema":"stoneage.pet.recovered25.native_exp_setter.r1",
            "source_exe_sha256":EXE_SHA,"archive_sha256":ARCHIVE_SHA,
            "symbol":symbols,"function_window":[ENTRY,end],
            "function_sha256":hashlib.sha256(take(ENTRY,end-ENTRY)).hexdigest(),
            "current_exp_field":EXP_FIELD,"cases":cases,"case_count":len(cases),
            "current_exp_reset_verified":True,"native_exp_setter_executed":True,
            "next_level_table_not_modified_or_tested":True,
            "historical_official_deployment_verified":False,
            "full_original_process_started":False,"official_closures":0,
            "original_assets_published":False}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe),indent=2,sort_keys=True))


if __name__=="__main__":
    main()
