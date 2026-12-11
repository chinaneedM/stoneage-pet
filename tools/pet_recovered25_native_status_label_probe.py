"""Bounded execution of original status label lookup; no guessed status names."""
import argparse,hashlib,json,struct,re
from pathlib import Path
from tools.pet_recovered25_native_skill_loader import derive as load
from tools.pet_recovered25_enemy_loader_replay import STACK

def continuation(cpu,obs,window,skills,records,ptr,stride):
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_IMM,X86_OP_MEM
    from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
    from unicorn.x86_const import (UC_X86_REG_EAX,UC_X86_REG_EIP,UC_X86_REG_ESP,
        UC_X86_REG_EBP,UC_X86_REG_EFLAGS)
    lo,hi=window("_BATTLE_BadStatusString")
    assert (lo,hi)==(5335856,5335968)
    raw=bytes(cpu.mem_read(lo,hi-lo))
    assert hashlib.sha256(raw).hexdigest()=="55b379ada75055775cb9230138005ee050692b48580d6f957d70d09017c1bad9"
    cs=Cs(CS_ARCH_X86,CS_MODE_32)
    instructions=[[i.address,i.mnemonic,i.op_str] for i in cs.disasm(raw,lo)]
    fields=struct.unpack("<12i",bytes(cpu.mem_read(0x58ee20,48)))
    assert fields==(-1,41,42,43,44,45,46,47,48,49,50,189)
    STOP=STACK+0x80;SP=STACK+0x1e000
    saved=cpu.context_save();stack=bytes(cpu.mem_read(STACK,0x20000))
    # The native prolog loads index from [ebp+0xc], not [ebp+8].
    # First argument is a separately supplied value; choose it after
    # inspecting the actual format. The formatter receives the native
    # arguments but is not allowed to write host memory.
    fmt=obs.cstr(0x5a7012,64)
    parts=re.findall(rb"%(?:0?[0-9]{0,2})?[diuxXs]|%%",fmt)
    assert len([x for x in parts if x!=b"%%"])==2
    assert b"%" not in re.sub(rb"%(?:0?[0-9]{0,2})?[diuxXs]|%%",b"",fmt)
    tokens=[x for x in parts if x!=b"%%"]
    assert tokens[1][-1:] in (b"d",b"i",b"u",b"x",b"X")
    TEXT=STACK+0x400
    cases=[]
    for index in range(-1,14):
        cpu.context_restore(saved);cpu.mem_write(STACK,stack)
        cpu.mem_write(TEXT,b"probe_actor\0")
        first=TEXT if tokens[0].endswith(b"s") else 7
        cpu.mem_write(SP,struct.pack("<3I",STOP,first,index&0xffffffff))
        cpu.reg_write(UC_X86_REG_ESP,SP);cpu.reg_write(UC_X86_REG_EBP,0)
        cpu.reg_write(UC_X86_REG_EAX,0);cpu.reg_write(UC_X86_REG_EFLAGS,2)
        boundary=[];format_call=[]
        def hook(m,addr,size,_):
            if addr==STOP:m.emu_stop();return
            if addr==5615616:
                sp=m.reg_read(UC_X86_REG_ESP)
                ret,dst,format_ptr,a,b=struct.unpack("<5I",bytes(m.mem_read(sp,20)))
                if ret!=5335919 or format_ptr!=0x5a7012 or not STACK<=dst<STACK+0x20000:
                    boundary.append({"kind":"unexpected_sprintf","site":ret});m.emu_stop();return
                assert a==first and b==(index if 1<=index<=12 else 0)
                # Save the actual native call arguments. Format output is a
                # reconstructed preview only; not a status label or native return.
                values=(b"probe_actor" if tokens[0].endswith(b"s") else a,b)
                preview=fmt % values
                assert len(preview)<256
                format_call.append({"format_hex":fmt.hex(),"first_arg":a,
                    "native_status_arg":b,"preview_hex":preview.hex()})
                m.emu_stop();return
            if not lo<=addr or addr+size>hi:
                boundary.append({"address":addr,"names":sorted(obs.names.get(addr,()))});m.emu_stop()
        def write(m,access,addr,size,value,_):
            if not STACK<=addr or addr+size>STACK+0x20000:
                boundary.append({"write_address":addr});raise RuntimeError("outside stack")
        hooks=[cpu.hook_add(UC_HOOK_CODE,hook),cpu.hook_add(UC_HOOK_MEM_WRITE,write)]
        error=None
        try:cpu.emu_start(lo,STOP,count=5000)
        except Exception as e:error=type(e).__name__+": "+str(e)
        finally:
            for x in hooks:cpu.hook_del(x)
        returned=cpu.reg_read(UC_X86_REG_EIP)==STOP and not boundary and error is None
        eax=cpu.reg_read(UC_X86_REG_EAX);label=None
        # Read only a returned, bounded pointer in the original image.
        if returned and 0x580000<=eax<0x600000:
            try:label=obs.cstr(eax,64).hex()
            except Exception as e:error="label: "+str(e)
        cases.append({"index":index,"field":fields[index] if 0<=index<len(fields) else None,
                      "returned":returned,"eax":eax,"label_hex":label,"boundary":boundary,"error":error,
                      "native_format_call":format_call})
    # Static native handler cross-reference: only short referenced strings
    # and jump instruction contexts, never a bulk raw binary export.
    status_lo,status_hi=window("_BATTLE_StatusSeq")
    detail=Cs(CS_ARCH_X86,CS_MODE_32);detail.detail=True
    seq=list(detail.disasm(bytes(cpu.mem_read(status_lo,status_hi-status_lo)),status_lo))
    string_refs=[];jump_refs=[]
    for i,ins in enumerate(seq):
        for op in ins.operands:
            if op.type==X86_OP_IMM and 0x580000<=op.imm<0x600000:
                try:
                    v=obs.cstr(op.imm,160)
                    if len(v)>=2 and all(t>=32 or t in (9,10,13) for t in v):
                        string_refs.append({"site":ins.address,"address":op.imm,"hex":v.hex()})
                except Exception:pass
            if ins.mnemonic=="jmp" and op.type==X86_OP_MEM and op.mem.index:
                address=op.mem.disp
                record={"site":ins.address,"address":address,"context":[[q.address,q.mnemonic,q.op_str]
                    for q in seq[max(0,i-6):i+1]]}
                try:record["words"]=list(struct.unpack("<16I",bytes(cpu.mem_read(address,64))))
                except Exception:pass
                jump_refs.append(record)
    return {"schema":"stoneage.pet.recovered25.native_status_label_probe.r2",
        "format_hex":fmt.hex(),"native_format_call_count":sum(bool(v["native_format_call"]) for v in cases),
        "status_seq_string_refs":string_refs,"status_seq_jump_refs":jump_refs,
        "function_sha256":hashlib.sha256(raw).hexdigest(),"instructions":instructions,
        "status_fields":list(fields),"cases":cases,"case_count":len(cases),
        "returned_count":sum(v["returned"] for v in cases),
        "native_field_status_mapping_verified":False,"native_status_tick_verified":False,
        "active_status_ai_continuation_verified":False,"new_admissions":0,"official_closures":0,"npc_locked":True}
def derive(archive,exe,data,setup):
    return load(archive,exe,data,setup,continuation=continuation)
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for k in ("archive","exe","data","setup"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe,a.data,a.setup),sort_keys=True))
