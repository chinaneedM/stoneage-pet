"""Execute the original normal AI caller through the rn parsing prefix.

Verified external libc adapters and an explicit isolated character work-string
fixture are used; original normal AI, reader and tokenizer instructions run
unchanged. Stop before action-condition handling or target selection.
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

def derive(archive,exe,enemy_path,*,libc_adapters=True):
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
    normal=entry("BATTLE_ai_normal")
    workchar=entry("CHAR_getWorkChar")
    prefix_stop=5535490
    rn_reader_site=5535351
    assert normal==5534224 and static["normal_ai_window"]["end"]==5538656
    assert normal<rn_reader_site<prefix_stop
    assert any(x["site"]==rn_reader_site and x["target"]==reader for x in static["option_reader_calls"])
    assert any(x["site"]==prefix_stop and "tn" in x["tags"] for x in static["direct_literal_refs"])
    admitted[normal]=static["normal_ai_window"]["end"]
    import_entries={}
    if libc_adapters:
        import pefile
        from capstone import Cs, CS_ARCH_X86, CS_MODE_32
        from capstone.x86_const import X86_OP_MEM
        pe=pefile.PE(data=raw)
        iat={int(v.address):(v.name or b"").decode("ascii","replace").lstrip("_")
             for lib in getattr(pe,"DIRECTORY_ENTRY_IMPORT",[]) for v in lib.imports}
        _,take,*_=capture.original_image(raw,capture.SYMBOLS)
        cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
        primitives={"memset","strlen","strstr","strcpy","strncpy","memcpy","memmove","strchr","strcmp","strncmp","atoi"}
        for address,labels in names.items():
            eligible=labels&primitives
            if not eligible:continue
            first=next(cs.disasm(take(address,16),address,count=1),None)
            if first is None or first.mnemonic!="jmp" or len(first.operands)!=1:continue
            op=first.operands[0]
            if op.type!=X86_OP_MEM or op.mem.base or op.mem.index:continue
            name=iat.get(op.mem.disp)
            if name in eligible:
                import_entries[address]={"name":name,"iat":op.mem.disp,
                    "thunk_sha256":sha256(bytes(first.bytes)).hexdigest()}
    def run(kind,text,tag,index=1):
        cpu=Uc(UC_ARCH_X86,UC_MODE_32);map_image(cpu,raw)
        cpu.mem_map(SCRATCH,SIZE)
        cpu.mem_write(TEXT,text.encode("ascii")+b"\0")
        cpu.mem_write(TAG,tag.encode("ascii")+b"\0")
        cpu.mem_write(OUTPUT,b"\xA5"*256)
        cpu.mem_write(FILE,b"isolated-ai-parser-fixture\0")
        function=normal
        args=(2,1,FILE+0x100,OUTPUT)
        cpu.mem_write(SP,struct.pack("<"+"I"*(len(args)+1),STOP,*args))
        cpu.reg_write(UC_X86_REG_ESP,SP);cpu.reg_write(UC_X86_REG_EFLAGS,2)
        calls=[];boundary=[];adapter_calls=[];fixture_calls=[];rn_conversions=[];rn_writes=[];rn_reader_returns=[];prefix_reached=False
        def cstr(address,limit=4096):
            out=bytearray()
            for i in range(limit):
                ch=bytes(cpu.mem_read(address+i,1))
                if ch==b"\0":return bytes(out)
                out.extend(ch)
            raise ValueError("unterminated bounded C string")
        def put(address,data):
            if not SCRATCH<=address<=SCRATCH+SIZE or address+len(data)>SCRATCH+SIZE or len(data)>4096:
                raise ValueError("adapter write outside isolated scratch")
            cpu.mem_write(address,data)
        def external(machine,address):
            name=import_entries[address]["name"]
            sp=machine.reg_read(UC_X86_REG_ESP)
            ret,a,b,n=struct.unpack("<IIII",bytes(machine.mem_read(sp,16)))
            if not any(lo<=ret<hi for lo,hi in admitted.items()):
                raise ValueError("external return outside original admitted helper")
            if name in {"memset","memcpy","memmove","strncpy","strncmp"} and n>4096:
                raise ValueError("adapter count exceeds fixture bounds")
            if name=="memset":
                put(a,bytes([b&255])*n);value=a
            elif name=="strlen":value=len(cstr(a))
            elif name=="atoi":
                import re
                token=cstr(a).decode("ascii","strict")
                match=re.match(r"^\s*([+-]?\d+)",token)
                value=int(match.group(1)) if match else 0
                if rn_reader_site<ret<prefix_stop:
                    rn_conversions.append({"input":token,"value":value,"return_site":ret})
            elif name=="strstr":
                offset=cstr(a).find(cstr(b));value=0 if offset<0 else a+offset
            elif name=="strchr":
                offset=(cstr(a)+b"\0").find(bytes([b&255]));value=0 if offset<0 else a+offset
            elif name=="strcpy":put(a,cstr(b)+b"\0");value=a
            elif name=="strncpy":put(a,cstr(b)[:n].ljust(n,b"\0"));value=a
            elif name in {"memcpy","memmove"}:put(a,bytes(cpu.mem_read(b,n)));value=a
            elif name in {"strcmp","strncmp"}:
                left,right=cstr(a),cstr(b)
                if name=="strncmp":left,right=left[:n],right[:n]
                value=(left>right)-(left<right)
            else:raise ValueError("unadmitted libc primitive")
            adapter_calls.append({"name":name,"thunk":address,"return_site":ret})
            machine.reg_write(UC_X86_REG_EAX,value&0xffffffff)
            machine.reg_write(UC_X86_REG_ESP,sp+4)
            machine.reg_write(UC_X86_REG_EIP,ret)
        def dispatch(machine,address,size,_):
            nonlocal prefix_reached
            if address==prefix_stop:
                prefix_reached=True
                machine.emu_stop();return
            if address==STOP:
                machine.emu_stop();return
            if address==rn_reader_site+5:
                rn_reader_returns.append(machine.reg_read(UC_X86_REG_EAX))
            if address==workchar:
                sp=machine.reg_read(UC_X86_REG_ESP)
                ret,*argv=struct.unpack("<IIII",bytes(machine.mem_read(sp,16)))
                if not normal<ret<prefix_stop:
                    boundary.append({"kind":"unadmitted_workchar_caller","return_site":ret})
                    machine.emu_stop();return
                fixture_calls.append({"return_site":ret,"raw_stack_arguments":argv})
                machine.reg_write(UC_X86_REG_EAX,TEXT)
                machine.reg_write(UC_X86_REG_ESP,sp+4)
                machine.reg_write(UC_X86_REG_EIP,ret)
                return
            if address in import_entries:
                try:external(machine,address)
                except Exception as exc:
                    boundary.append({"kind":"adapter_rejected","address":address,"error":str(exc)})
                    machine.emu_stop()
                return
            if address in admitted:
                calls.append({"address":address,"names":sorted(names[address])})
            if not any(lo<=address and address+size<=hi for lo,hi in admitted.items()):
                boundary.append({"kind":"unadmitted_code","address":address,"names":sorted(names[address])})
                machine.emu_stop()
        def write(machine,access,address,size,value,_):
            if SCRATCH<=address and address+size<=SCRATCH+SIZE:
                ip=machine.reg_read(UC_X86_REG_EIP)
                if rn_reader_site<ip<prefix_stop and size==4:
                    rn_writes.append({"site":ip,"address":address,
                        "before":struct.unpack("<I",bytes(machine.mem_read(address,4)))[0],
                        "after":value&0xffffffff})
                return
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
            "boundary":boundary,"error":error,"external_adapter_calls":adapter_calls,
            "prefix_reached":prefix_reached,"workchar_fixture_calls":fixture_calls,
            "rn_reader_returns":rn_reader_returns,"rn_conversions":rn_conversions,"rn_caller_stack_writes":rn_writes,
            "executed_helpers":sorted({n for call in calls for n in call["names"]})}
    cases={}
    for name,opt in {"absent":"at:20;1;1|gu:0","empty":"at:20;1;1|rn:|gu:0",
                     "trailing_empty":"at:20;1;1|rn:","semicolon":"at:20;1;1|rn:;|gu:0",
                     "zero":"at:20;1;1|rn:0|gu:0","two":"at:20;1;1|rn:2|gu:0",
                     "three":"at:20;1;1|rn:3|gu:0"}.items():
        cases["reader:"+name]=run("reader",opt,"rn")

    source_ids={}
    for row in rows:
        meta=parse_tactics_option(row["tactics_option"])
        if not meta["rn_present"]:continue
        label="nonempty" if meta["rn_nonempty"] else "empty"
        if label in source_ids:continue
        source_ids[label]=row["id"]
        cases["source:"+label]=run("reader",row["tactics_option"],"rn")
    assert set(source_ids)=={"empty","nonempty"}
    return {"schema":"stoneage.pet.recovered25.ai_rn_native_caller_prefix.r1",
        "source_enemy_sha256":sha256(enemy_path.read_bytes()).hexdigest(),
        "exe_sha256":sha256(raw).hexdigest(),"reader_entry":reader,"tokenizer_entry":tokenizer,
        "cases":cases,"case_count":len(cases),"normal_returns":sum(x["returned"] for x in cases.values()),
        "source_sample_ids":source_ids,"no_external_stubs":False,
        "prefix_reached_count":sum(x["prefix_reached"] for x in cases.values()),
        "normal_entry":normal,"prefix_stop":prefix_stop,"workchar_fixture_entry":workchar,
        "libc_adapters_enabled":libc_adapters,"admitted_import_thunks":import_entries,
        "original_parser_and_tokenizer_instructions":True,
        "native_normal_ai_caller_verified":False,"target_selection_verified":False,"rn_gate_relaxed":False,
        "official_closures":0,"npc_locked":True}
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("archive","exe","enemy"):p.add_argument("--"+k,type=Path,required=True)
    p.add_argument("--libc-adapters",action="store_true")
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe,a.enemy,libc_adapters=a.libc_adapters),sort_keys=True))
