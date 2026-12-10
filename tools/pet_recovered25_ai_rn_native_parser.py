"""Bounded original CPU replay of recovered25 AI option-reader and tokenizer.

The fixture calls original named functions directly, never substitutes a Python
parser. Unknown code/write boundaries are recorded, not emulated or ignored.
No battle result or RNG semantics is promoted from helper-only execution.
"""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import struct
from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_wild_birth_preflight import code_symbols
from tools.pet_recovered25_wild_birth_replay import map_image
from tools.pet_recovered25_ai_rn_native_preflight import derive as static_preflight
from tools.stoneage_encount_chain_probe import parse_enemy, parse_tactics_option

SCRATCH=0x26000000
SIZE=0x10000
STOP=SCRATCH+0x100
TEXT=SCRATCH+0x1000
TAG=SCRATCH+0x2000
OUTPUT=SCRATCH+0x3000
FILE=SCRATCH+0x4000
SP=SCRATCH+0xf000
# Only actual text/token helpers and their C string primitives; unknown
# executable targets fail closed. No fake return values or external stubs.
ALLOWED={"NPC_Util_GetStrFromStrWithDelim","getStringFromIndexWithDelim_body",
    "ScanOneByte","strcpysafe","strncpysafe","memset","strlen","strstr",
    "strcpy","strncpy","memcpy","memmove","strchr","strcmp","strncmp",
    "atoi","strtol","_strtol_r","strtol_r","getreent","_getreent",
    "isalpha","isdigit","isspace","__ctype_ptr__"}

def derive(archive,exe,enemy_path):
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
    from unicorn.x86_const import UC_X86_REG_ESP,UC_X86_REG_EAX,UC_X86_REG_EIP,UC_X86_REG_EFLAGS
    raw=exe.read_bytes()
    static=static_preflight(archive,exe)
    assert static["positive_controls_present"] and static["rn_reader_candidate"]
    assert static["normal_ai_window"]["sha256"]=="6b6d77f2984f72194e8a546bdeb24139f7c4cf5a1640130f4dea32f361da9ada"
    assert sha256(enemy_path.read_bytes()).hexdigest()=="cc7418d3b6726f1c458fef9e44a24696d05f076b67c62a56ed2293e26ae63bb6"
    _,rows,bad,_,_=parse_enemy(enemy_path)
    assert not bad and len(rows)==2087
    names=defaultdict(set);starts=defaultdict(set);sections={}
    for name,address,kind,storage,section in code_symbols(raw):
        if name==".text":continue
        names[address].add(name.lstrip("_"));sections[address]=section
        if name.startswith("_") and (kind&32 or storage in (2,3)):
            starts[section].add(address)
    def entry(name):
        matches=[a for a,n in names.items() if name in n]
        assert len(matches)==1,(name,matches)
        return matches[0]
    reader=entry("NPC_Util_GetStrFromStrWithDelim")
    tokenizer=entry("getStringFromIndexWithDelim_body")
    assert reader==4780992
    admitted={}
    for address,labels in names.items():
        if not labels&ALLOWED:continue
        later=[v for v in starts[sections[address]] if v>address]
        if later and 0<min(later)-address<=65536:
            admitted[address]=min(later)
    assert reader in admitted and tokenizer in admitted
    def run(kind,text,tag,index=1):
        cpu=Uc(UC_ARCH_X86,UC_MODE_32);map_image(cpu,raw)
        cpu.mem_map(SCRATCH,SIZE)
        cpu.mem_write(TEXT,text.encode("ascii")+b"\0")
        cpu.mem_write(TAG,tag.encode("ascii")+b"\0")
        cpu.mem_write(OUTPUT,b"\xA5"*256)
        cpu.mem_write(FILE,b"isolated-ai-parser-fixture\0")
        function=reader if kind=="reader" else tokenizer
        args=(TEXT,TAG,OUTPUT,256) if kind=="reader" else (TEXT,TAG,index,OUTPUT,256,FILE,1)
        cpu.mem_write(SP,struct.pack("<"+"I"*(len(args)+1),STOP,*args))
        cpu.reg_write(UC_X86_REG_ESP,SP);cpu.reg_write(UC_X86_REG_EFLAGS,2)
        calls=[];boundary=[]
        def dispatch(machine,address,size,_):
            if address==STOP:
                machine.emu_stop();return
            if address in admitted:
                calls.append({"address":address,"names":sorted(names[address])})
            if not any(lo<=address and address+size<=hi for lo,hi in admitted.items()):
                boundary.append({"kind":"unadmitted_code","address":address,"names":sorted(names[address])})
                machine.emu_stop()
        def write(machine,access,address,size,value,_):
            if SCRATCH<=address and address+size<=SCRATCH+SIZE:return
            boundary.append({"kind":"unadmitted_write","address":address,"size":size})
            raise RuntimeError("outside isolated fixture")
        cpu.hook_add(UC_HOOK_CODE,dispatch);cpu.hook_add(UC_HOOK_MEM_WRITE,write)
        error=None
        try:cpu.emu_start(function,STOP,count=200000)
        except Exception as exc:error=type(exc).__name__+": "+str(exc)
        eax=cpu.reg_read(UC_X86_REG_EAX)
        returned=cpu.reg_read(UC_X86_REG_EIP)==STOP and not boundary and error is None
        buf=bytes(cpu.mem_read(OUTPUT,256))
        zero=buf.find(b"\0")
        value=buf[:zero].decode("ascii","replace") if zero>=0 else None
        return {"kind":kind,"text":text,"tag":tag,"index":index,"returned":returned,
            "eax":eax,"output":value,"reader_pointer_matches":eax==OUTPUT if kind=="reader" else None,
            "boundary":boundary,"error":error,
            "executed_helpers":sorted({n for call in calls for n in call["names"]})}
    cases={}
    for name,opt in {"absent":"at:20;1;1|gu:0","empty":"at:20;1;1|rn:|gu:0",
                     "trailing_empty":"at:20;1;1|rn:","semicolon":"at:20;1;1|rn:;|gu:0",
                     "zero":"at:20;1;1|rn:0|gu:0","two":"at:20;1;1|rn:2|gu:0",
                     "three":"at:20;1;1|rn:3|gu:0"}.items():
        cases["reader:"+name]=run("reader",opt,"rn")
    cases["reader:positive_at"]=run("reader","at:20;1;1|rn:","at")
    for name,payload in {"empty":"","semicolon":";","zero":"0","two":"2","three":"3","multiple":"2;3"}.items():
        cases["tokenizer:"+name]=run("tokenizer",payload,";")
    source_ids={}
    for row in rows:
        meta=parse_tactics_option(row["tactics_option"])
        if not meta["rn_present"]:continue
        label="nonempty" if meta["rn_nonempty"] else "empty"
        if label in source_ids:continue
        source_ids[label]=row["id"]
        cases["source:"+label]=run("reader",row["tactics_option"],"rn")
    assert set(source_ids)=={"empty","nonempty"}
    return {"schema":"stoneage.pet.recovered25.ai_rn_native_parser.r1",
        "source_enemy_sha256":sha256(enemy_path.read_bytes()).hexdigest(),
        "exe_sha256":sha256(raw).hexdigest(),"reader_entry":reader,"tokenizer_entry":tokenizer,
        "cases":cases,"case_count":len(cases),"normal_returns":sum(x["returned"] for x in cases.values()),
        "source_sample_ids":source_ids,"no_external_stubs":True,
        "native_normal_ai_caller_verified":False,"rn_gate_relaxed":False,
        "official_closures":0,"npc_locked":True}
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("archive","exe","enemy"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe,a.enemy),sort_keys=True))
