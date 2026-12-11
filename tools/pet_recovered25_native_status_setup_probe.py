"""Bounded original PETSKILL_StatusChange setup probe.

Uses the authenticated original loader/lookup/Use path. Character work fields
are controlled, distinct numeric fixtures; no historical character state or
full battle claim. Unknown instructions, calls and writes stop the lane.
"""
import argparse
import ctypes
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import struct

from tools.pet_recovered25_native_skill_loader import derive as load
from tools.pet_recovered25_enemy_loader_replay import STACK
from tools.stoneage_enemy_ai_petskill_bridge import _status_tokens_for_option
from tools.stoneage_petskill_core_model import status_change_command, parse_status_skill
from tools.stoneage_petskill_round_bridge import bridge_stable_pet_skill_command

IDS=(60,61,80,90,100,110)
NUM=re.compile(rb"^[ \t\r\n]*([+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)")
INT=re.compile(rb"^[ \t\r\n]*([+-]?[0-9]+)")

def continuation(cpu,obs,window,skills,records,ptr,stride):
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
    from unicorn.x86_const import (UC_X86_REG_EAX,UC_X86_REG_EIP,UC_X86_REG_ESP,
        UC_X86_REG_EBP,UC_X86_REG_EFLAGS,UC_X86_REG_FPCW)
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    use=window("_PETSKILL_Use")
    assert use==(5575248,5575760) and stride==408 and len(records)==147
    status=window("_PETSKILL_StatusChange")
    assert all(skills[s].function_name=="PETSKILL_StatusChange" for s in IDS)
    windows={n:window("_"+n) for n in ("PETSKILL_Use","PETSKILL_StatusChange",
        "PETSKILL_getPetskillArray","hashpjw")}
    # Admit only these pure lookup/parser helpers when their actual symbol
    # exists. No arbitrary transitive native execution.
    for n in ("PETSKILL_getChar","PETSKILL_getInt","PETSKILL_CHECKINDEX",
              "getStringFromIndexWithDelim_body","getStringFromIndexWithDelim",
              "strcpysafe","NPC_Util_GetStrFromStrWithDelim"):
        try:windows[n]=window("_"+n)
        except (KeyError,ValueError):pass
    assert windows["PETSKILL_getPetskillArray"]==(5575088,5575136)
    allowed=tuple(windows.values())
    sites={}; inventory={}
    for name,(lo,hi) in windows.items():
        body=bytes(cpu.mem_read(lo,hi-lo))
        calls=[]
        for ins in cs.disasm(body,lo):
            if ins.mnemonic!="call":continue
            op=ins.operands[0]
            target=op.imm if op.type==X86_OP_IMM else None
            if target is not None:sites[ins.address+ins.size]=target
            calls.append({"site":ins.address,"return":ins.address+ins.size,
                "target":target,"names":sorted(obs.names.get(target,()))})
        inventory[name]={"start":lo,"end":hi,"sha256":hashlib.sha256(body).hexdigest(),
                         "calls":calls}
    fixture_names={"CHAR_getPetSkill","CHAR_getInt","CHAR_getWorkInt","CHAR_setWorkInt",
        "CHAR_CHECKINDEX","strcmp","strncmp","strstr","strlen","sscanf","atoi","atof","strtol",
        "memset","memcpy","strcpy","strncpy"}
    fixtures={}
    for target in set(sites.values()):
        matches={n.lstrip("_") for n in obs.names.get(target,())}&fixture_names
        if len(matches)==1:fixtures[target]=next(iter(matches))
    # Confirm the known outer Use fixture identities.
    for address,name in ((4386976,"CHAR_getPetSkill"),(4381584,"CHAR_getInt"),
                         (4382256,"CHAR_setWorkInt"),(5615552,"strcmp")):
        assert fixtures.get(address)==name or name in {n.lstrip("_") for n in obs.names.get(address,())}
        fixtures[address]=name
    STOP=STACK+0x80; SP=STACK+0x1e000
    TRAMP=STACK+0x100; FLOAT=STACK+0x120
    # Controlled external atof adapter returns the parsed C-double via a
    # bounded x87 load+ret. All original caller arithmetic is executed.
    cpu.mem_write(TRAMP,b"\xdd\x05"+struct.pack("<I",FLOAT)+b"\xc3")
    initial_cpu=cpu.context_save()
    initial_stack=bytes(cpu.mem_read(STACK,0x20000))
    def signed(v):return struct.unpack("<i",struct.pack("<I",v&0xffffffff))[0]
    def initial(profile,field):
        return 100+field if profile==0 else 200+2*field
    def run(sid,target,profile):
        actor=7;slot=6
        cpu.context_restore(initial_cpu)
        cpu.mem_write(STACK,initial_stack)
        cpu.mem_write(SP,struct.pack("<5I",STOP,actor,slot,target,0))
        cpu.reg_write(UC_X86_REG_ESP,SP);cpu.reg_write(UC_X86_REG_EBP,0)
        cpu.reg_write(UC_X86_REG_EAX,0);cpu.reg_write(UC_X86_REG_EFLAGS,2)
        cpu.reg_write(UC_X86_REG_FPCW,0x037f)
        boundary=[];calls=[];writes=[];reads=[];entered=0;work={}
        def reject(m,kind,**fields):
            boundary.append({"kind":kind,**fields});m.emu_stop()
        def hook(m,addr,size,_):
            nonlocal entered
            if addr==STOP:m.emu_stop();return
            if addr in (TRAMP,TRAMP+6):return
            if addr==status[0]:entered+=1
            if addr in fixtures:
                esp=m.reg_read(UC_X86_REG_ESP)
                ret,*args=struct.unpack("<7I",bytes(m.mem_read(esp,28)))
                name=fixtures[addr]
                if sites.get(ret)!=addr:
                    reject(m,"unadmitted_call_site",name=name,site=ret);return
                try:
                    value=None
                    if name=="CHAR_getPetSkill":
                        if ret!=5575292 or args[2:4]!=[actor,slot]:raise ValueError("skill getter")
                        value=sid
                    elif name=="CHAR_getInt":
                        if ret!=5575369 or args[:2]!=[actor,54]:raise ValueError("role getter")
                        value=2
                    elif name=="CHAR_getWorkInt":
                        if args[2]!=actor or not 0<=args[3]<256:raise ValueError("work getter actor/field")
                        field=args[3];value=work.get(field,initial(profile,field))
                        reads.append({"field":field,"value":value,"site":ret})
                    elif name=="CHAR_setWorkInt":
                        if args[2]!=actor or not 0<=args[3]<256:raise ValueError("work setter actor/field")
                        field=args[3];value=1;work[field]=signed(args[4])
                        writes.append({"field":field,"value":work[field],"site":ret})
                    elif name=="CHAR_CHECKINDEX":
                        if args[2]!=actor:raise ValueError("character index outside controlled actor")
                        value=1
                    elif name=="strncmp":
                        n=args[2]
                        if n>1024:raise ValueError("strncmp bound")
                        value=0
                        for j in range(n):
                            x=bytes(m.mem_read(args[0]+j,1))[0]
                            y=bytes(m.mem_read(args[1]+j,1))[0]
                            if x!=y:value=x-y;break
                            if x==0:break
                    elif name in ("strcmp","strstr"):
                        x,y=obs.cstr(args[0],1024),obs.cstr(args[1],1024)
                        if name=="strcmp":value=(x>y)-(x<y)
                        else:
                            pos=x.find(y);value=0 if pos<0 else args[0]+pos
                    elif name=="strlen":value=len(obs.cstr(args[0],1024))
                    elif name=="sscanf":
                        raw,fmt=obs.cstr(args[0],1024),obs.cstr(args[1],128)
                        # Only a single bounded numeric conversion is admitted.
                        # Never give a native format or destination pointer to host
                        # libc unless validated; host receives its own typed object.
                        match=re.fullmatch(rb"[^%]*%(d|i|u|f|lf|g|lg)[^%]*",fmt)
                        if not match:
                            raise ValueError("unsupported sscanf format "+fmt.hex())
                        spec=match.group(1)
                        typ={b"d":ctypes.c_int32,b"i":ctypes.c_int32,b"u":ctypes.c_uint32,
                            b"f":ctypes.c_float,b"g":ctypes.c_float,
                            b"lf":ctypes.c_double,b"lg":ctypes.c_double}[spec]
                        n=ctypes.sizeof(typ);dst=args[2]
                        if not STACK<=dst or dst+n>STACK+0x20000:
                            raise ValueError("sscanf destination outside stack")
                        out=typ()
                        scan=ctypes.CDLL(None).sscanf
                        scan.restype=ctypes.c_int
                        value=scan(ctypes.c_char_p(raw),ctypes.c_char_p(fmt),ctypes.byref(out))
                        if value not in (-1,0,1):raise ValueError("unexpected sscanf result")
                        if value==1:
                            m.mem_write(dst,bytes(out))
                        calls.append({"name":"sscanf_format","site":ret,
                                      "format_hex":fmt.hex(),"result":value})

                    elif name in ("atoi","atof","strtol"):
                        raw=obs.cstr(args[0],1024)
                        if name=="strtol" and (args[1]!=0 or args[2]!=10):
                            raise ValueError("strtol pointer/base")
                        match=(NUM if name=="atof" else INT).match(raw)
                        if name=="atof":
                            number=float(match.group(1)) if match else 0.0
                            if not -1000000<=number<=1000000:raise ValueError("numeric bound")
                            m.mem_write(FLOAT,struct.pack("<d",number))
                            calls.append({"name":name,"site":ret,"result":number})
                            m.reg_write(UC_X86_REG_EIP,TRAMP);return
                        value=int(match.group(1)) if match else 0
                        if not -(2**31)<=value<2**31:raise ValueError("integer bound")
                    elif name in ("memset","memcpy","strcpy","strncpy"):
                        if name=="strcpy":payload=obs.cstr(args[1],1024)+b"\0"
                        else:
                            n=args[2]
                            if n>1024:raise ValueError("copy bound")
                            if name=="memset":payload=bytes([args[1]&255])*n
                            elif name=="memcpy":payload=bytes(m.mem_read(args[1],n))
                            else:
                                raw=bytearray()
                                for j in range(n):
                                    byte=bytes(m.mem_read(args[1]+j,1))[0]
                                    if not byte:break
                                    raw.append(byte)
                                payload=bytes(raw).ljust(n,b"\0")
                        if not STACK<=args[0] or args[0]+len(payload)>STACK+0x20000:
                            raise ValueError("copy destination outside stack")
                        m.mem_write(args[0],payload);value=args[0]
                    else:raise ValueError("unknown adapter")
                    calls.append({"name":name,"site":ret,"result":signed(value)})
                    m.reg_write(UC_X86_REG_EAX,value&0xffffffff)
                    m.reg_write(UC_X86_REG_ESP,esp+4);m.reg_write(UC_X86_REG_EIP,ret)
                except Exception as e:reject(m,"fixture_rejected",name=name,site=ret,error=str(e))
                return
            if not any(lo<=addr and addr+size<=hi for lo,hi in allowed):
                reject(m,"unadmitted_code",address=addr,names=sorted(obs.names.get(addr,())))
        def write(m,access,addr,size,value,_):
            if not STACK<=addr or addr+size>STACK+0x20000:
                boundary.append({"kind":"unadmitted_write","address":addr})
                raise RuntimeError("write outside stack")
        hooks=[cpu.hook_add(UC_HOOK_CODE,hook),cpu.hook_add(UC_HOOK_MEM_WRITE,write)]
        error=None
        try:cpu.emu_start(use[0],STOP,count=150000)
        except Exception as e:error=type(e).__name__+": "+str(e)
        finally:
            for h in hooks:cpu.hook_del(h)
        returned=cpu.reg_read(UC_X86_REG_EIP)==STOP and not boundary and error is None
        return {"skill":sid,"target":target,"profile":profile,"entered":entered,"returned":returned,
            "eax":signed(cpu.reg_read(UC_X86_REG_EAX)),"work_reads":reads,"work_writes":writes,
            "adapter_calls":calls,"boundary":boundary,"error":error}
    cases=[run(s,t,p) for s in IDS for t in (0,5) for p in (0,1)]
    missing=run(4,5,0)
    assert 4 not in skills
    good=[v for v in cases if v["returned"] and v["eax"]==1 and v["entered"]==1]
    def model(v,attack,defense):
        opt=skills[v["skill"]].unambiguous_cp950_big5_option()
        return bridge_stable_pet_skill_command(status_change_command(v["target"],opt,
            _status_tokens_for_option(opt),fixed_attack=attack,fixed_defense=defense))
    def final(v):return {w["field"]:w["value"] for w in v["work_writes"]}
    # COM1/COM2/COM3 are independently predicted by the existing shared
    # source-qualified model. Discover candidate field mapping from actual
    # original writes; do not relabel a nonunique match as verified.
    candidates={}
    if good:
        common=set.intersection(*(set(final(v)) for v in good))
        for name in ("command1","command2","command3"):
            candidates[name]=sorted(f for f in common if all(final(v)[f]==
                getattr(model(v,101,201).battle_command,name) for v in good))
        getter_fields=set.intersection(*(set(x["field"] for x in v["work_reads"]) for v in good))
        for name in ("attack_power","defense_power"):
            matches=[]
            for g in getter_fields:
                for f in common:
                    if all(final(v)[f]==getattr(model(v,initial(v["profile"],g),
                       initial(v["profile"],g)).setup_effects,name) for v in good):
                        matches.append([g,f])
            candidates[name]=matches
    # The six authenticated options have an attack marker, no defense marker.
    # A missing optional mutation is not a failed numeric comparison. Verify
    # the exact ordered write sequence, not only the final projected values.
    verified=[]; option_facts={}
    for v in good:
        sid=v["skill"]; opt=skills[sid].unambiguous_cp950_big5_option()
        parsed=parse_status_skill(opt,_status_tokens_for_option(opt))
        assert parsed["matched"] and parsed["attack_percent"] is not None
        assert parsed["defense_percent"] is None
        m=model(v,initial(v["profile"],19),initial(v["profile"],20))
        expected=[[3,m.battle_command.command1],[4,v["target"]],[0,3],
            [5,parsed["status"]],[5,m.battle_command.command3],
            [15,m.setup_effects.attack_power]]
        actual=[[w["field"],w["value"]] for w in v["work_writes"]]
        scans=[(a["site"],a["format_hex"],a["result"]) for a in v["adapter_calls"]
               if a["name"]=="sscanf_format"]
        assert scans==[(5579279,"2564",1),(5579518,"2566",1)]
        assert [w["field"] for w in v["work_reads"]]==[5,5,19,19]
        assert actual==expected,(sid,v["target"],v["profile"],actual,expected)
        option_facts[str(sid)]={"status":parsed["status"],"turn":parsed["turn"],
            "attack_percent":parsed["attack_percent"],"defense_marker_present":False}
        verified.append([sid,v["target"],v["profile"]])
    exact=len(good)==len(cases)==24 and len(verified)==24 and candidates=={
        "command1":[3],"command2":[4],"command3":[5],
        "attack_power":[[19,15]],"defense_power":[]}
    # The projected bridge still supplies a default defense power; native
    # absence of the write is now proven for these six options, not the
    # behavior of a source option containing a defense marker.
    return {"schema":"stoneage.pet.recovered25.native_status_setup_probe.r1",
        "inventory":inventory,"source_skill_ids":list(IDS),"case_count":len(cases),
        "callback_entered_count":sum(v["entered"]==1 for v in cases),
        "returned_success_count":len(good),"cases":cases,"missing_skill_control":missing,
        "candidate_work_mapping":candidates,"candidate_model_match":exact,
        "exact_ordered_write_cases":len(verified),"source_option_facts":option_facts,
        "native_defense_write_absent_for_source_subset":exact,
        "shared_model_default_defense_is_not_native_write":True,
        "controlled_work_field_fixtures":True,"native_callback_setup_verified":exact,
        "active_status_ai_continuation_verified":False,"new_admissions":0,
        "official_closures":0,"npc_locked":True}

def derive(archive,exe,data,setup):
    return load(archive,exe,data,setup,continuation=continuation)
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for k in ("archive","exe","data","setup"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe,a.data,a.setup),sort_keys=True))
