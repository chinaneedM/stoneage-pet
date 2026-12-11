"""Bounded original BATTLE_CanMoveCheck mobility seam inventory.

Probe native decisions on one controlled character. No mapping of numeric
work fields to status names until independently established, no AI admission.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
from tools.pet_recovered25_native_skill_loader import derive as load
from tools.pet_recovered25_enemy_loader_replay import STACK

def continuation(cpu,obs,window,skills,records,ptr,stride):
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
    from unicorn.x86_const import (UC_X86_REG_EAX,UC_X86_REG_EIP,UC_X86_REG_ESP,
        UC_X86_REG_EBP,UC_X86_REG_EFLAGS)
    lo,hi=window("_BATTLE_CanMoveCheck")
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    body=bytes(cpu.mem_read(lo,hi-lo))
    instructions=list(cs.disasm(body,lo))
    sites={};calls=[]
    for ins in instructions:
        if ins.mnemonic!="call":continue
        op=ins.operands[0]
        target=op.imm if op.type==X86_OP_IMM else None
        names=sorted(obs.names.get(target,()))
        if target is not None:sites[ins.address+ins.size]=target
        calls.append({"site":ins.address,"return":ins.address+ins.size,"target":target,"names":names})
    fixtures={}
    names_allowed={"CHAR_getWorkInt","CHAR_getFlg","CHAR_getInt","CHAR_CHECKINDEX"}
    for target in set(sites.values()):
        names={n.lstrip("_") for n in obs.names.get(target,())}&names_allowed
        if len(names)==1:fixtures[target]=next(iter(names))
    STOP=STACK+0x80; SP=STACK+0x1e000; actor=7
    initial_cpu=cpu.context_save(); initial_stack=bytes(cpu.mem_read(STACK,0x20000))
    def signed(v):return struct.unpack("<i",struct.pack("<I",v&0xffffffff))[0]
    def run(overrides):
        cpu.context_restore(initial_cpu);cpu.mem_write(STACK,initial_stack)
        cpu.mem_write(SP,struct.pack("<2I",STOP,actor))
        cpu.reg_write(UC_X86_REG_ESP,SP);cpu.reg_write(UC_X86_REG_EBP,0)
        cpu.reg_write(UC_X86_REG_EAX,0);cpu.reg_write(UC_X86_REG_EFLAGS,2)
        boundary=[];reads=[]
        def reject(m,kind,**kw):
            boundary.append({"kind":kind,**kw});m.emu_stop()
        def hook(m,addr,size,_):
            if addr==STOP:m.emu_stop();return
            if addr in fixtures:
                sp=m.reg_read(UC_X86_REG_ESP)
                ret,*args=struct.unpack("<5I",bytes(m.mem_read(sp,20)))
                name=fixtures[addr]
                if sites.get(ret)!=addr:
                    reject(m,"unadmitted_call_site",site=ret,name=name);return
                try:
                    if name=="CHAR_CHECKINDEX":
                        if args[2]!=actor:raise ValueError("index actor")
                        field=None;value=1
                    elif name=="CHAR_getInt":
                        if args[0]!=actor or args[1] not in (10,54):raise ValueError("unadmitted fixed getter")
                        field=args[1];value=100 if field==10 else 2
                    else:
                        if args[2]!=actor or not 0<=args[3]<256:raise ValueError("work getter actor/field")
                        field=args[3]
                        default=3 if name=="CHAR_getWorkInt" and field==0 else 0
                        value=overrides.get((name,field),default)
                    reads.append({"name":name,"field":field,"value":value,"site":ret})
                    m.reg_write(UC_X86_REG_EAX,value&0xffffffff)
                    m.reg_write(UC_X86_REG_ESP,sp+4);m.reg_write(UC_X86_REG_EIP,ret)
                except Exception as e:reject(m,"fixture_rejected",name=name,site=ret,error=str(e),arguments=args)
                return
            if not lo<=addr or addr+size>hi:
                reject(m,"unadmitted_code",address=addr,names=sorted(obs.names.get(addr,())))
        def write(m,access,addr,size,value,_):
            if not STACK<=addr or addr+size>STACK+0x20000:
                boundary.append({"kind":"unadmitted_write","address":addr})
                raise RuntimeError("write outside stack")
        hooks=[cpu.hook_add(UC_HOOK_CODE,hook),cpu.hook_add(UC_HOOK_MEM_WRITE,write)]
        error=None
        try:cpu.emu_start(lo,STOP,count=30000)
        except Exception as e:error=type(e).__name__+": "+str(e)
        finally:
            for h in hooks:cpu.hook_del(h)
        return {"overrides":[[n,f,v] for (n,f),v in sorted(overrides.items())],
            "returned":cpu.reg_read(UC_X86_REG_EIP)==STOP and not boundary and error is None,
            "eax":signed(cpu.reg_read(UC_X86_REG_EAX)),"reads":reads,"boundary":boundary,"error":error}
    baseline=run({})
    fields=sorted({(r["name"],r["field"]) for r in baseline["reads"]
        if r["name"] in ("CHAR_getWorkInt","CHAR_getFlg") and r["value"]==0})
    assert len(fields)<=16
    cases=[baseline]
    if baseline["returned"] and baseline["eax"] in (0,1):
        for key in fields:
            cases.append(run({key:1}))
            if cases[-1]["returned"] and cases[-1]["eax"]!=baseline["eax"]:
                cases.append(run({key:2}))
    # Exact first-pass accepted function identity. No admission of new
    # executable regions: these further functions are disassembled, not run.
    assert (lo,hi)==(5376080,5376272)
    assert hashlib.sha256(body).hexdigest()=="a4fde3612b86af397e022aa852d38c97669a621b0d4ed908f6ab5ebbca54316c"
    assert fields==[("CHAR_getWorkInt",f) for f in (42,43,44,49)]
    from itertools import product
    matrix=[]
    for values in product((0,1),repeat=4):
        v=run(dict(zip(fields,values)))
        assert v["returned"] and v["eax"]==int(not any(values))
        matrix.append(v)
    signed_probes=[run({key:-1}) for key in fields]
    assert all(v["returned"] for v in signed_probes)
    # Find the exact native routines that can establish field semantics.
    # Record only getter/setter call sites and bounded argument context.
    semantic_inventory={}
    symbols=sorted({n for names in obs.names.values() for n in names
        if n.startswith("_BATTLE_") and any(k in n.lower() for k in
          ("status","canmove","poison","paralysis","sleep","stone","sars","freeze","wakeup"))})
    assert len(symbols)<128
    for label in symbols:
        try:a,b=window(label)
        except (KeyError,ValueError,AssertionError):continue
        raw=bytes(cpu.mem_read(a,b-a))
        seq=list(cs.disasm(raw,a))
        refs=[]
        for i,ins in enumerate(seq):
            if ins.mnemonic!="call" or ins.operands[0].type!=X86_OP_IMM:continue
            target=ins.operands[0].imm
            names=sorted(obs.names.get(target,()))
            if not any(n.lstrip("_") in ("CHAR_getWorkInt","CHAR_setWorkInt","BATTLE_CanMoveCheck",
                "BATTLE_StatusAttackCheck","BATTLE_StatusSeq","BATTLE_StatusChange") for n in names):continue
            # Arguments may be dynamic; these are literal instruction
            # contexts, NOT automatically inferred field identities.
            refs.append({"site":ins.address,"names":names,"context":[
                [q.address,q.mnemonic,q.op_str] for q in seq[max(0,i-8):i]]})
        if refs:semantic_inventory[label]={"start":a,"end":b,
            "sha256":hashlib.sha256(raw).hexdigest(),"calls":refs}
    return {"schema":"stoneage.pet.recovered25.native_status_mobility_probe.r2",
        "mobility_boolean_matrix":matrix,"signed_counter_probes":signed_probes,
        "semantic_inventory":semantic_inventory,"status_symbol_names":symbols,
        "function":{"start":lo,"end":hi,"sha256":hashlib.sha256(body).hexdigest(),"calls":calls},
        "case_count":len(cases),"cases":cases,"baseline_fields":[list(x) for x in fields],
        "all_returned":all(x["returned"] for x in cases),
        "candidate_blocking_fields":[x["overrides"] for x in cases[1:] if x["returned"] and x["eax"]==0 and baseline["eax"]==1],
        "native_field_status_mapping_verified":False,"native_status_tick_verified":False,
        "active_status_ai_continuation_verified":False,"new_admissions":0,"official_closures":0,"npc_locked":True}

def derive(archive,exe,data,setup):
    return load(archive,exe,data,setup,continuation=continuation)
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for k in ("archive","exe","data","setup"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe,a.data,a.setup),sort_keys=True))
