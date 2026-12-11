"""Execute original normal AI target decisions on isolated battle-entry fixtures.

Original AI instructions and option helpers execute unchanged. Character
accessor results are explicitly fixture-supplied and recorded, with controlled
named rand import draws. Unrecognized fields or call sites stop the case.
This is not an original game session or full battle execution.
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

def derive(archive,exe,enemy_path,*,libc_adapters=True,loaded_skill_session=None):
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_READ
    from unicorn.x86_const import UC_X86_REG_ESP,UC_X86_REG_EAX,UC_X86_REG_EIP,UC_X86_REG_EFLAGS,UC_X86_REG_FPCW,UC_X86_REG_FPSW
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
    fixture_entries={entry(name):name for name in ("CHAR_getWorkChar","CHAR_CHECKINDEX","CHAR_getFlg","CHAR_getWorkInt","CHAR_getInt")}
    # Descendant BATTLE_ENTRY: six scalar ints + three getitem ints, 10 slots.
    # Source-native target scan is observed through actual accessor arguments.
    entry_stride=36
    actor_hp={2:40,3:20}
    entry_base=FILE+0x100
    empty_string=TAG+0x800
    prefix_stop=5535490
    rn_reader_site=5535351
    assert normal==5534224 and static["normal_ai_window"]["end"]==5538656
    assert normal<rn_reader_site<prefix_stop
    assert any(x["site"]==rn_reader_site and x["target"]==reader for x in static["option_reader_calls"])
    assert any(x["site"]==prefix_stop and "tn" in x["tags"] for x in static["direct_literal_refs"])
    admitted[normal]=static["normal_ai_window"]["end"]
    skill_functions={"PETSKILL_Use","PETSKILL_getPetskillArray","hashpjw",
                     "PETSKILL_None","PETSKILL_NormalAttack","PETSKILL_NormalGuard"}
    if loaded_skill_session is not None:
        for label in skill_functions:
            a=entry(label)
            b=min(v for v in starts[sections[a]] if v>a)
            assert 0<b-a<=65536
            admitted[a]=b
        for label in ("CHAR_getPetSkill","CHAR_setWorkInt"):
            fixture_entries[entry(label)]=label
        loaded_cpu,skill_cases=loaded_skill_session
        loaded_cpu.mem_map(SCRATCH,SIZE)
        if any("outer" in c for c in skill_cases.values()):
            for label,lo,hi in (("BATTLE_ai_all",5532096,5533568),("BATTLE_ai_one",5533568,5533952)):
                assert entry(label)==lo
                admitted[lo]=hi
            for label in ("BATTLE_IsCharge","BATTLE_CanMoveCheck"):
                fixture_entries[entry(label)]=label
            assert struct.unpack("<I",bytes(loaded_cpu.mem_read(5829056+4,4)))[0]==normal
            if any(c.get("outer",{}).get("native_status_fields") is not None for c in skill_cases.values()):
                move_entry=entry("BATTLE_CanMoveCheck")
                assert move_entry==5376080
                from hashlib import sha256
                assert sha256(bytes(loaded_cpu.mem_read(move_entry,192))).hexdigest()=="a4fde3612b86af397e022aa852d38c97669a621b0d4ed908f6ab5ebbca54316c"
                admitted[move_entry]=5376272
    import_entries={}
    if libc_adapters:
        import pefile
        from capstone import Cs, CS_ARCH_X86, CS_MODE_32
        from capstone.x86_const import X86_OP_MEM
        pe=pefile.PE(data=raw)
        iat={int(v.address):(v.name or b"").decode("ascii","replace").lstrip("_")
             for lib in getattr(pe,"DIRECTORY_ENTRY_IMPORT",[]) for v in lib.imports}
        iat_dll={int(v.address):lib.dll.decode("ascii","replace")
                 for lib in getattr(pe,"DIRECTORY_ENTRY_IMPORT",[]) for v in lib.imports}
        _,take,*_=capture.original_image(raw,capture.SYMBOLS)
        cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
        primitives={"memset","strlen","strstr","strcpy","strncpy","memcpy","memmove","strchr","strcmp","strncmp","atoi","rand"}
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
                    "thunk_sha256":sha256(bytes(first.bytes)).hexdigest(),"dll":iat_dll[op.mem.disp]}
    # Static numeric operand evidence at the actual RAND call windows.
    # No raw executable instructions or disassembly are published.
    rng_windows=[]
    if libc_adapters:
        for site in (5535758,5537126,5537451,5537955):
            window=list(cs.disasm(take(site,96),site))
            numeric=[]
            for insn in window:
                for op in insn.operands:
                    if op.type!=X86_OP_MEM or op.mem.base or op.mem.index or op.size not in (4,8):continue
                    try:
                        data=take(op.mem.disp,op.size)
                        if len(data)!=op.size:continue
                        if insn.mnemonic.startswith(("fld","fdiv","fmul","fadd","fsub")):
                            value=struct.unpack("<f" if op.size==4 else "<d",data)[0]
                            if __import__("math").isfinite(value):
                                numeric.append({"site":insn.address,"operation":insn.mnemonic,
                                                "address":op.mem.disp,"width":op.size,"float":value})
                    except (ValueError,AssertionError,struct.error):pass
            rng_windows.append({"return_site":site,"numeric_operands":numeric,
                "floating_operations":[{"site":i.address,"operation":i.mnemonic,
                    "operand_widths":[op.size for op in i.operands]} for i in window if i.mnemonic.startswith("f")]})
    def run(kind,text,tag,index=1,*,draws=(),wide_rand=False,fpcw=None,skill_id=None,skill_slot=None,outer=None):
        if loaded_skill_session is None:
            cpu=Uc(UC_ARCH_X86,UC_MODE_32);map_image(cpu,raw)
            cpu.mem_map(SCRATCH,SIZE)
        else:
            cpu=loaded_cpu
            cpu.mem_write(SCRATCH,bytes(SIZE))
        work={};skill_trace=[];use_returns=[]
        outer_trace=[];normal_calls=[];saved_globals={};mobility_calls=[];mobility_reads=[]
        active_entry_base=entry_base
        cpu.mem_write(TEXT,text.encode("ascii")+b"\0")
        cpu.mem_write(TAG,tag.encode("ascii")+b"\0")
        cpu.mem_write(OUTPUT,b"\xA5"*256)
        cpu.mem_write(FILE,b"isolated-ai-target-fixture\0")
        cpu.mem_write(empty_string,b"\0")
        for slot in range(10):
            actor={0:2,5:3}.get(slot,-1)
            cpu.mem_write(entry_base+entry_stride*slot,struct.pack("<i8I",actor,*([0]*8)))
        function=normal
        args=(2,1,FILE+0x100,OUTPUT)
        if outer is not None:
            assert loaded_skill_session is not None
            side=outer["side"]
            assert side in (0,1) and outer["function"] in ("one","all")
            battle=SCRATCH+0x6000
            # Actual layout from PR648; host fixture only, no native creation claim.
            for s in (0,1):
                off=battle+s*372
                cpu.mem_write(off+160,struct.pack("<II",1 if s==side else 0,
                    int(outer.get("surprise",False) and s==side)))
                for slot in range(10):
                    actor=({0:1}.get(slot,-1) if s==side else {0:2,5:3}.get(slot,-1))
                    cpu.mem_write(off+172+36*slot,struct.pack("<i8I",actor,*([0]*8)))
            for address,value in ((33752080,1),(33757840,battle)):
                saved_globals[address]=bytes(cpu.mem_read(address,4))
                cpu.mem_write(address,struct.pack("<I",value))
            active_entry_base=battle+(side^1)*372+172
            function=entry("BATTLE_ai_"+outer["function"])
            args=(1,0,side,2) if outer["function"]=="one" else (0,side,2)
            work.update({int(k):v for k,v in outer["initial_work"].items()})
            status_fields=outer.get("native_status_fields")
            if status_fields is not None:
                assert outer["function"]=="all" and set(status_fields)<={"42","43","44","49"}
                assert all(type(v) is int and 0<=v<=3 for v in status_fields.values())
                work.update({int(k):v for k,v in status_fields.items()})
        else:status_fields=None
        cpu.mem_write(SP,struct.pack("<"+"I"*(len(args)+1),STOP,*args))
        cpu.reg_write(UC_X86_REG_ESP,SP);cpu.reg_write(UC_X86_REG_EFLAGS,2)
        if fpcw is not None:cpu.reg_write(UC_X86_REG_FPCW,fpcw)
        fp_before={"control":cpu.reg_read(UC_X86_REG_FPCW),"status":cpu.reg_read(UC_X86_REG_FPSW)}
        calls=[];boundary=[];adapter_calls=[];fixture_calls=[];rn_conversions=[];rn_writes=[];rn_reader_returns=[];prefix_reached=False;rand_calls=[];entry_reads=[]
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
            elif name=="rand":
                if len(rand_calls)>=len(draws):raise ValueError("controlled RAND draw exhausted")
                value=draws[len(rand_calls)]
                if not 0<=value<=(2147483647 if wide_rand else 32767):raise ValueError("raw rand outside declared fixture domain")
                rand_calls.append({"return_site":ret,"raw":value})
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
            if address==STOP:
                machine.emu_stop();return
            if address==rn_reader_site+5:
                rn_reader_returns.append(machine.reg_read(UC_X86_REG_EAX))
            if status_fields is not None and address==5376080:
                sp=machine.reg_read(UC_X86_REG_ESP)
                ret,who=struct.unpack("<2I",bytes(machine.mem_read(sp,8)))
                if ret!=5532944 or who!=1:
                    boundary.append({"kind":"native_mobility_abi_mismatch","arguments":[ret,who]})
                    machine.emu_stop();return
                mobility_calls.append({"return_site":ret,"actor":who})
            if status_fields is not None and address==5532944:
                for v in mobility_calls:
                    if "eax" not in v:v["eax"]=machine.reg_read(UC_X86_REG_EAX)
            if address in fixture_entries and not (status_fields is not None and address==5376080):
                try:
                    name=fixture_entries[address]
                    sp=machine.reg_read(UC_X86_REG_ESP)
                    ret,*argv=struct.unpack("<IIIII",bytes(machine.mem_read(sp,20)))
                    in_normal=normal<ret<static["normal_ai_window"]["end"]
                    in_skill=loaded_skill_session is not None and any(entry(n)<ret<admitted[entry(n)] for n in skill_functions)
                    in_outer=outer is not None and function<ret<admitted[function]
                    in_mobility=status_fields is not None and ret in (5376124,5376178,5376218,5376258)
                    if not (in_normal or in_skill or in_outer or in_mobility):
                        raise ValueError("fixture call outside original normal AI or admitted skill/outer")
                    if in_mobility:
                        field_by_site={5376124:42,5376178:44,5376218:43,5376258:49}
                        if name!="CHAR_getWorkInt" or argv[2:]!=[1,field_by_site[ret]]:
                            raise ValueError("native mobility getter mismatch")
                        result=work.get(argv[3],0)
                        mobility_reads.append({"field":argv[3],"value":result,"return_site":ret})
                    elif in_outer:
                        if name=="CHAR_getWorkInt" and ret in (5532390,5533738) and argv[2:]==[1,84]:
                            result=1
                        elif name=="CHAR_CHECKINDEX" and ret==5532346:
                            actor=struct.unpack("<i",struct.pack("<I",argv[2]))[0]
                            if actor not in (-1,1):raise ValueError("unexpected outer actor")
                            result=int(actor==1)
                        elif name=="BATTLE_IsCharge" and ret==5532415 and argv[0]==1:
                            result=int(outer.get("charge",False))
                        elif name=="BATTLE_CanMoveCheck" and ret==5532944 and argv[0]==1:
                            result=int(outer.get("can_move",True))
                        elif name=="CHAR_setWorkInt" and ret in (5532547,5532609,5532650,5532854,5533837,5533886,5533949) and argv[2]==1 and argv[3] in (0,3,4):
                            value=struct.unpack("<I",bytes(machine.mem_read(sp+20,4)))[0]
                            work[argv[3]]=value
                            outer_trace.append({"field":argv[3],"value":value,"return_site":ret})
                            result=1
                        else:raise ValueError("unadmitted outer fixture call: "+name)
                    elif loaded_skill_session is not None and name=="CHAR_getPetSkill":
                        if not in_skill or ret!=5575292 or argv[2:]!=[1,skill_slot]:
                            raise ValueError("unexpected native skill-slot getter")
                        result=skill_id
                    elif loaded_skill_session is not None and name=="CHAR_setWorkInt":
                        if not in_skill or argv[2]!=1 or argv[3] not in (0,3,4):
                            raise ValueError("unexpected native skill work setter")
                        result=1
                        value=struct.unpack("<I",bytes(machine.mem_read(sp+20,4)))[0]
                        work[argv[3]]=value
                        skill_trace.append({"field":argv[3],"value":value,"return_site":ret})
                    elif loaded_skill_session is not None and name=="CHAR_getInt" and in_skill:
                        if ret!=5575369 or argv[:2]!=[1,54]:
                            raise ValueError("unexpected native role getter")
                        result=2
                    elif loaded_skill_session is not None and name=="CHAR_getWorkInt" and in_normal and argv[2]==1 and argv[3]==3 and 3 in work:
                        result=work[3]
                    elif name=="CHAR_getInt":
                        actor,field=argv[:2]
                        if actor not in actor_hp or field!=10:raise ValueError("unexpected HP getter arguments")
                        result=actor_hp[actor]
                    else:
                        actor=struct.unpack("<i",struct.pack("<I",argv[2]))[0]
                        field=argv[3]
                        if name=="CHAR_getWorkChar":
                            if actor!=1:raise ValueError("unexpected work string actor")
                            result=TEXT if ret<prefix_stop else empty_string
                        elif name=="CHAR_CHECKINDEX":
                            if actor not in (-1,2,3):raise ValueError("unexpected target entry actor")
                            result=int(actor in actor_hp)
                        elif name=="CHAR_getFlg":
                            if actor not in actor_hp or field!=8:raise ValueError("unexpected death flag arguments")
                            result=0
                        elif name=="CHAR_getWorkInt":
                            if actor not in actor_hp or field!=0:raise ValueError("unexpected battle-mode getter arguments")
                            result=3
                        else:raise ValueError("unadmitted fixture")
                    fixture_calls.append({"name":name,"return_site":ret,"arguments":argv,"value":result})
                    machine.reg_write(UC_X86_REG_EAX,result&0xffffffff)
                    machine.reg_write(UC_X86_REG_ESP,sp+4)
                    machine.reg_write(UC_X86_REG_EIP,ret)
                except Exception as exc:
                    boundary.append({"kind":"fixture_rejected","address":address,"error":str(exc),"arguments":argv if "argv" in locals() else None})
                    machine.emu_stop()
                return
            if address in import_entries:
                try:external(machine,address)
                except Exception as exc:
                    boundary.append({"kind":"adapter_rejected","address":address,"error":str(exc)})
                    machine.emu_stop()
                return
            if outer is not None and address==normal:
                sp=machine.reg_read(UC_X86_REG_ESP)
                ret,turn,actor,pent,pout=struct.unpack("<5I",bytes(machine.mem_read(sp,20)))
                if ret not in (5532924,5533789) or actor!=1 or pent!=active_entry_base or turn!=2:
                    boundary.append({"kind":"outer_normal_abi_mismatch","arguments":[ret,turn,actor,pent,pout]})
                    machine.emu_stop();return
                normal_calls.append({"return_site":ret,"actor":actor,"target_entries":pent,"output":pout})
            if outer is not None:
                for v in normal_calls:
                    if v["return_site"]==address and "eax" not in v:
                        v["eax"]=machine.reg_read(UC_X86_REG_EAX)
                        v["command"],v["target"]=struct.unpack("<ii",bytes(machine.mem_read(v["output"],8)))
            if loaded_skill_session is not None and address==entry("PETSKILL_Use"):
                sp=machine.reg_read(UC_X86_REG_ESP)
                ret,actor,slot,target,data=struct.unpack("<5I",bytes(machine.mem_read(sp,20)))
                use_returns.append({"return_site":ret,"actor":actor,"slot":slot,"target":target,"data":data})
            if loaded_skill_session is not None and any(v["return_site"]==address and "eax" not in v for v in use_returns):
                for v in use_returns:
                    if v["return_site"]==address and "eax" not in v:v["eax"]=machine.reg_read(UC_X86_REG_EAX)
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
        def read_entry(machine,access,address,size,value,_):
            ip=machine.reg_read(UC_X86_REG_EIP)
            if normal<=ip<static["normal_ai_window"]["end"] and len(entry_reads)<100:
                entry_reads.append({"site":ip,"offset":address-active_entry_base,"size":size,
                                    "value":int.from_bytes(bytes(machine.mem_read(address,size)),"little",signed=True)})
        hooks=[cpu.hook_add(UC_HOOK_CODE,dispatch),cpu.hook_add(UC_HOOK_MEM_WRITE,write),
               cpu.hook_add(UC_HOOK_MEM_READ,read_entry,begin=active_entry_base,end=active_entry_base+0x5ff)]
        error=None
        try:cpu.emu_start(function,STOP,count=200000)
        except Exception as exc:error=type(exc).__name__+": "+str(exc)
        for h in hooks:cpu.hook_del(h)
        for address,original in saved_globals.items():cpu.mem_write(address,original)
        eax=cpu.reg_read(UC_X86_REG_EAX)
        returned=cpu.reg_read(UC_X86_REG_EIP)==STOP and not boundary and error is None
        buf=bytes(cpu.mem_read(OUTPUT,256))
        zero=buf.find(b"\0")
        value=buf[:zero].decode("ascii","replace") if zero>=0 else None
        command,target=struct.unpack("<ii",bytes(cpu.mem_read(OUTPUT,8)))
        result={"kind":kind,"text":text,"tag":tag,"index":index,"returned":returned,
            "command":command,"target":target,"raw_draws_requested":list(draws),"raw_draws_used":rand_calls,
            "wide_rand_probe":wide_rand,"entry_reads":entry_reads,
            "requested_fpcw":fpcw,"fp_before":fp_before,
            "fp_after":{"control":cpu.reg_read(UC_X86_REG_FPCW),"status":cpu.reg_read(UC_X86_REG_FPSW)},
            "eax":eax,"output":value,"reader_pointer_matches":eax==OUTPUT if kind=="reader" else None,
            "boundary":boundary,"error":error,"external_adapter_calls":adapter_calls,
            "prefix_reached":prefix_reached,"workchar_fixture_calls":fixture_calls,
            "rn_reader_returns":rn_reader_returns,"rn_conversions":rn_conversions,"rn_caller_stack_writes":rn_writes,
            "executed_helpers":sorted({n for call in calls for n in call["names"]})}
        if loaded_skill_session is not None:
            result.update(skill_id=skill_id,skill_slot=skill_slot,skill_work_writes=skill_trace,use_calls=use_returns)
        if outer is not None:
            result.update(outer=outer,outer_work_writes=outer_trace,normal_calls=normal_calls,
                          final_work=work,native_mobility_calls=mobility_calls,native_mobility_reads=mobility_reads)
        return result
    if loaded_skill_session is not None:
        outcomes={}
        for key,case in skill_cases.items():
            outcomes[key]=run("normal_ai",case["option"],"rn",draws=case["draws"],
                wide_rand=True,fpcw=0x037f,skill_id=case["skill_id"],skill_slot=case["slot"],outer=case.get("outer"))
        return {"schema":"stoneage.pet.recovered25.native_ai_skill_caller.r1","cases":outcomes,
                "expectations":skill_cases,"actual_native_loaded_table":True,
                "full_original_battle_verified":False,"production_skill_gate_relaxed":False}
    cases={}
    expectations={}
    def trial(name,option,draws,command,target=None):
        cases[name]=run("normal_ai",option,"rn",draws=draws)
        expectations[name]={"command":command,"target":target,"raw_draw_count":len(draws)}
    # at selector 2=max HP, 3=min HP. Raw RAND sequences are chosen
    # explicitly to exercise the weighted action and override intervals.
    trial("guard","gu:1",(0,),2)
    trial("escape","es:1",(0,),4)
    trial("random","at:1;1;1",(0,1),1,5)
    for selector,preferred,other in ((2,0,5),(3,5,0)):
        prefix="at:1;1;"+str(selector)
        random_draw=int(other==5)
        trial("hp"+str(selector)+":absent:prefer",prefix,(0,1),1,preferred)
        trial("hp"+str(selector)+":absent:random",prefix,(0,0,random_draw),1,other)
        for label,rn in (("empty",""),("zero","0")):
            trial("hp"+str(selector)+":"+label,prefix+"|rn:"+rn,(0,0,random_draw),1,other)
        for value in (2,3):
            trial("hp"+str(selector)+":rn"+str(value)+":prefer",prefix+"|rn:"+str(value),(0,value),1,preferred)
            trial("hp"+str(selector)+":rn"+str(value)+":random",prefix+"|rn:"+str(value),(0,0,random_draw),1,other)
    # Run 48575738904 read the exact pinned source: ID 119/template 113
    # carries seven zero wa fields, not the earlier assumed six. This
    # correction is based on observed source text, not a relaxed row gate.
    expected_profile={"at":("20","1","1"),"gu":("0",),"es":("1",),
                      "wa":("0","0","0","0","0","0","0")}
    def exact_profile(text):
        result={}
        for part in text.split("|"):
            if not part.strip():
                continue
            tag, sep, payload=part.strip().partition(":")
            if not sep or tag in result:
                return False
            result[tag]=tuple(payload.rstrip(";").split(";"))
        return result==expected_profile
    id119=[{"id":row["id"],"tempno":row["tempno"],
            "tactics_option":row["tactics_option"],
            "act_condition_nonempty":row["act_condition_nonempty"]}
           for row in rows if row["id"]==119]
    matches=[row for row in rows if not row["act_condition_nonempty"]
             and exact_profile(row["tactics_option"])]
    source_ids={}
    if matches:
        source=min(matches,key=lambda row:(row["id"],row["tempno"],row["tactics_option"]))
        source_ids={"actual_enemy_id":source["id"],"template_id":source["tempno"]}
        trial("source:attack",source["tactics_option"],(0,1),1,5)
        trial("source:escape",source["tactics_option"],(20,),4)
    # The previous raw draws 1/2/3 did not distinguish raw RAND scaling
    # from a one-entry target list. Preserve all old expectations and
    # add endpoint probes. Expected decisions remain independently specified.
    trial("endpoint:random_high","at:1;1;1",(0,32767),1,5)
    for selector,preferred,other in ((2,0,5),(3,5,0)):
        prefix="at:1;1;"+str(selector)
        for rn in (None,2,3):
            label="absent" if rn is None else str(rn)
            opt=prefix if rn is None else prefix+"|rn:"+str(rn)
            trial("endpoint:hp"+str(selector)+":"+label+":prefer",opt,(0,32767),1,preferred)
        draw=32767 if other==5 else 0
        trial("endpoint:hp"+str(selector)+":empty:random",prefix+"|rn:",(0,0,draw),1,other)
    # Wide draws are diagnostic inputs in signed-int range, not a claim
    # that the historical runtime's RAND_MAX or distribution is proven.
    # Retain all prior predictions and outcomes unchanged.
    wide={}
    for label,option,draws in (
        ("random_mid","at:1;1;1",(0,1073741824)),
        ("random_high","at:1;1;1",(0,2147483647)),
        ("hpmax_prefer","at:1;1;2",(0,2147483647)),
        ("hpmin_prefer","at:1;1;3",(0,2147483647)),
        ("hpmax_empty_high","at:1;1;2|rn:",(0,0,2147483647)),
        ("hpmin_rn3_high","at:1;1;3|rn:3",(0,2147483647)),
        ("hpmin_rn3_random","at:1;1;3|rn:3",(0,0,2147483647)),
    ):
        wide[label]=run("normal_ai",option,"rn",draws=draws,wide_rand=True)
    if matches:
        wide["source_escape_high"]=run("normal_ai",source["tactics_option"],"rn",
                                          draws=(2147483647,),wide_rand=True)
    # Calibrated *interior* raw draws follow the verified multiplier 2^-31
    # and the pinned descendant RAND expression (util.h lines 77-78).
    # Do not use the anomalous extreme endpoint as a normal random bucket.
    # Old 30 expectations and all negative observations remain separate.
    calibrated={}
    cal_expected={}
    HIGH=1610612736 # 3/4 of 2^31, exactly representable
    LOW=536870912  # 1/4 of 2^31, exactly representable
    def cal(name,option,draws,command,target=None):
        calibrated[name]=run("normal_ai",option,"rn",draws=draws,wide_rand=True)
        cal_expected[name]={"command":command,"target":target,"raw_draw_count":len(draws)}
    cal("guard","gu:1",(0,),2)
    cal("escape","es:1",(0,),4)
    cal("random_low","at:1;1;1",(0,LOW),1,0)
    cal("random_high","at:1;1;1",(0,HIGH),1,5)
    for selector,preferred,other in ((2,0,5),(3,5,0)):
        opt="at:1;1;"+str(selector)
        other_draw=HIGH if other==5 else LOW
        for label,rn in (("absent",None),("two",2),("three",3)):
            arg=opt if rn is None else opt+"|rn:"+str(rn)
            cal(f"hp{selector}:{label}:prefer",arg,(0,HIGH),1,preferred)
            cal(f"hp{selector}:{label}:random",arg,(0,0,other_draw),1,other)
        for label,rn in (("empty",""),("zero","0")):
            # Even a high *interior* draw in a one-value interval is zero.
            cal(f"hp{selector}:{label}:random",opt+"|rn:"+rn,(0,HIGH,other_draw),1,other)
    if matches:
        cal("source_attack_low",source["tactics_option"],(0,LOW),1,0)
        cal("source_attack_high",source["tactics_option"],(0,HIGH),1,5)
        cal("source_escape_interior",source["tactics_option"],(2100000000,),4)
    def match_case(v,e):
        return (v["returned"] and v["eax"]==1 and v["command"]==e["command"]
                and (e["target"] is None or v["target"]==e["target"])
                and len(v["raw_draws_used"])==e["raw_draw_count"])
    cal_matches={k:match_case(v,cal_expected[k]) for k,v in calibrated.items()}
    # Distinguish initial emulator FPU state from source-imposed precision.
    # No assumption about the historic process' actual startup control word.
    fp_probes={}
    for label,cw in (("default",None),("extended",0x037f),("double",0x027f),("single",0x007f)):
        for raw_draw in (1073741824,2147483520,2147483646,2147483647):
            fp_probes[f"{label}:{raw_draw}"]=run("normal_ai","at:1;1;1","rn",
                                            draws=(0,raw_draw),wide_rand=True,fpcw=cw)
    # Independent skill-selector branch: do not stub PETSKILL_Use. The
    # original caller may reach that function or stop earlier; preserve it.
    skill_boundary={}
    for slot in (0,6):
        weights=["0"]*7;weights[slot]="1"
        skill_boundary[str(slot)]=run("normal_ai","at:0;1;1|wa:"+";".join(weights),
                                    "rn",draws=(0,0))
    checks={}
    for name,result in cases.items():
        expected=expectations[name]
        checks[name]=bool(result["returned"] and result["eax"]==1 and result["command"]==expected["command"]
                          and (expected["target"] is None or result["target"]==expected["target"])
                          and len(result["raw_draws_used"])==expected["raw_draw_count"])
    return {"schema":"stoneage.pet.recovered25.ai_rn_native_target.r1",
        "expectations":expectations,"case_matches":checks,"matching_cases":sum(checks.values()),
        "entry_stride_fixture":entry_stride,"fixture_hp":actor_hp,
        "rng_numeric_windows":rng_windows,"wide_rand_probes":wide,"skill_boundary_probes":skill_boundary,
        "calibrated_cases":calibrated,"calibrated_expectations":cal_expected,"calibrated_matches":cal_matches,
        "calibrated_matching_cases":sum(cal_matches.values()),"calibrated_case_count":len(calibrated),
        "calibrated_interior_verified":bool(matches) and len(cal_matches)==23 and all(cal_matches.values()),
        "fpu_precision_probes":fp_probes,
        "source_enemy_sha256":sha256(enemy_path.read_bytes()).hexdigest(),
        "exe_sha256":sha256(raw).hexdigest(),"reader_entry":reader,"tokenizer_entry":tokenizer,
        "cases":cases,"case_count":len(cases),"normal_returns":sum(x["returned"] for x in cases.values()),
        "source_sample_ids":source_ids,"source_profile_match_count":len(matches),
        "enemy_id_119_diagnostic":id119,"no_external_stubs":False,
        "prefix_reached_count":sum(x["prefix_reached"] for x in cases.values()),
        "normal_entry":normal,"prefix_stop":prefix_stop,"workchar_fixture_entry":workchar,
        "libc_adapters_enabled":libc_adapters,"admitted_import_thunks":import_entries,
        "original_parser_and_tokenizer_instructions":True,
        "native_normal_ai_caller_verified":False,"target_selection_verified":bool(matches) and len(checks)==30 and all(checks.values()),"rn_gate_relaxed":False,
        "official_closures":0,"npc_locked":True}
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("archive","exe","enemy"):p.add_argument("--"+k,type=Path,required=True)
    p.add_argument("--libc-adapters",action="store_true")
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe,a.enemy,libc_adapters=a.libc_adapters),sort_keys=True))
