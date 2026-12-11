"""Locate actual recovered25 round readiness guards before native StatusSeq.

Static call-site evidence only, not a full original round or readiness proof.
"""
import argparse,hashlib,json
from pathlib import Path
from tools.pet_recovered25_native_skill_loader import derive as load


def verify_guard_prefix(cpu):
    """Execute original instruction chains up to StatusSeq entry or a skip.

    Getter returns are controlled inputs, not original character accessor
    execution. No StatusSeq body, later action, or whole-turn claim.
    """
    import struct
    from unicorn import UC_HOOK_CODE
    from unicorn.x86_const import (UC_X86_REG_EAX, UC_X86_REG_EBX,
        UC_X86_REG_EBP, UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_ESI,
        UC_X86_REG_EDI, UC_X86_REG_EFLAGS)
    base=0x6f000000
    size=0x6000
    assert all(end<base or start>=base+size for start,end,_ in cpu.mem_regions())
    saved=cpu.context_save()
    globals_={addr:bytes(cpu.mem_read(addr,n)) for addr,n in
        ((0x2031870,1),(0x2030860,4),(0x2031a80,4))}
    cpu.mem_map(base,size)
    actor=base+0x5000
    sp=base+0x1000
    bp=base+0x3000
    di=base+0x4000
    pack=lambda *v:struct.pack("<"+"I"*len(v),*v)
    u32=lambda addr:struct.unpack("<I",bytes(cpu.mem_read(addr,4)))[0]
    cases=[]
    try:
        for path,mode,hp,flag in (
            [("ordinary",m,h,f) for m in (-1,0,2,3,6,7)
             for h in (-1,0,1) for f in (-1,0,1,2)]
            + [("secondary",m,None,None) for m in
                (-2147483648,-1,0,1,2,3,4,5,6,7,2147483647)]):
            cpu.context_restore(saved)
            for addr,data in globals_.items():cpu.mem_write(addr,data)
            cpu.mem_write(base,bytes(size))
            cpu.mem_write(bp-0xbe8,pack(actor))
            cpu.mem_write(di-0x6a0,pack(actor))
            for reg,value in ((UC_X86_REG_ESP,sp),(UC_X86_REG_EBP,bp),
                (UC_X86_REG_EDI,di),(UC_X86_REG_ESI,actor),
                (UC_X86_REG_EBX,0x12345678),(UC_X86_REG_EFLAGS,2)):
                cpu.reg_write(reg,value)
            ordinary=path=="ordinary"
            start=5401423 if ordinary else 5432616
            call=5401568 if ordinary else 5432685
            skip=0x526507 if ordinary else 0x52e295
            flag_skip=0x526be5
            getters=[]
            trace=[]
            outcome=[]
            def hook(m,addr,n,_):
                trace.append(addr)
                if addr in (skip,flag_skip):
                    assert ordinary or addr==skip
                    outcome.append("flag_skip" if addr==flag_skip else "mode_or_hp_skip")
                    m.emu_stop()
                    return
                if addr==0x523000:
                    assert u32(m.reg_read(UC_X86_REG_ESP))==call+5
                    assert m.reg_read(UC_X86_REG_EAX)==actor
                    if not ordinary:assert m.reg_read(UC_X86_REG_EBX)==1
                    outcome.append("status_entry")
                    m.emu_stop()
                    return
                if addr in (0x42ddc0,0x42db90,0x42e190):
                    stk=m.reg_read(UC_X86_REG_ESP)
                    ret=u32(stk)
                    if addr==0x42ddc0:
                        assert ret==(5401454 if ordinary else 5432653)
                        assert u32(stk+12)==actor and u32(stk+16)==0
                        name,value="mode",mode
                    elif addr==0x42db90:
                        assert ordinary and ret==5401486
                        assert u32(stk+4)==actor and u32(stk+8)==10
                        name,value="hp",hp
                    else:
                        assert ordinary and ret==5401563
                        assert u32(stk+12)==actor and u32(stk+16)==8
                        name,value="flag8",flag
                    getters.append([name,value])
                    m.reg_write(UC_X86_REG_EAX,value&0xffffffff)
                    m.reg_write(UC_X86_REG_ESP,stk+4)
                    m.reg_write(UC_X86_REG_EIP,ret)
                    return
                if not start<=addr<=call:
                    raise RuntimeError("escaped original guarded prefix: "+hex(addr))
            token=cpu.hook_add(UC_HOOK_CODE,hook)
            try:cpu.emu_start(start,0,count=128)
            finally:cpu.hook_del(token)
            expected_reads=[["mode",mode]]
            if ordinary:
                if mode!=3:expected="mode_or_hp_skip"
                else:
                    expected_reads.append(["hp",hp])
                    if hp<=0:expected="mode_or_hp_skip"
                    else:
                        expected_reads.append(["flag8",flag])
                        expected="flag_skip" if flag==1 else "status_entry"
            else:
                expected="mode_or_hp_skip" if mode in (0,6) else "status_entry"
            assert outcome==[expected] and getters==expected_reads, (path,mode,hp,flag,outcome,getters)
            cases.append({"path":path,"mode":mode,"hp":hp,"flag8":flag,
                "outcome":outcome[0],"getters":getters,"trace":trace})
    finally:
        cpu.context_restore(saved)
        for addr,data in globals_.items():cpu.mem_write(addr,data)
        cpu.mem_unmap(base,size)
    assert len(cases)==83
    return cases

def continuation(cpu,obs,window,skills,records,ptr,stride):
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    target,end=window("_BATTLE_StatusSeq")
    assert (target,end)==(5386240,5394368)
    assert hashlib.sha256(bytes(cpu.mem_read(target,end-target))).hexdigest()=="27e9fb2c0f4c4dec9d0677c67fd2840f386cb90ea19874ebcef93501b9ce7c5d"
    symbols=sorted({n for names in obs.names.values() for n in names if n.startswith("_BATTLE_")})
    assert 0<len(symbols)<2000
    visited=set();callers=[];skipped=[];total_bytes=0
    for label in symbols:
        try:lo,hi=window(label)
        except (KeyError,ValueError,AssertionError):
            skipped.append(label);continue
        if (lo,hi) in visited:continue
        visited.add((lo,hi))
        raw=bytes(cpu.mem_read(lo,hi-lo));total_bytes+=len(raw)
        assert total_bytes<8*1024*1024
        # A bounded linear disassembly; record coverage, do not claim
        # completeness for indirect or inlined calls.
        seq=list(cs.disasm(raw,lo))
        for i,ins in enumerate(seq):
            if ins.mnemonic!="call" or ins.operands[0].type!=X86_OP_IMM or ins.operands[0].imm!=target:continue
            context=[]
            for q in seq[max(0,i-95):i+35]:
                row={"address":q.address,"mnemonic":q.mnemonic,"operands":q.op_str}
                if q.mnemonic=="call" and q.operands[0].type==X86_OP_IMM:
                    row["called_names"]=sorted(obs.names.get(q.operands[0].imm,()))
                context.append(row)
            callers.append({"label":label,"start":lo,"end":hi,"body_sha256":hashlib.sha256(raw).hexdigest(),
                "call_site":ins.address,"return_site":ins.address+ins.size,
                "decoded_end":seq[-1].address+seq[-1].size,"context":context})
    assert callers and len(callers)<=16
    # Exact native call sites and guard instruction identities, established
    # by the independently checked first discovery artifact.
    assert [(v["label"],v["call_site"]) for v in callers]==[
        ("_BATTLE_Command",5401568),("_BATTLE_Command",5432685)]
    assert all(v["body_sha256"]=="635e78643b3bf600cfdf587416f17dc2e3f90b3b736e7826ac64e49ce35c809c" for v in callers)
    ins={q["address"]:(q["mnemonic"],q["operands"]) for v in callers for q in v["context"]}
    expected={5401423:("xor","ecx, ecx"),5401425:("mov","dword ptr [esp + 0xc], ecx"),
        5401449:("call","0x42ddc0"),5401454:("cmp","eax, 3"),5401457:("jne","0x526507"),
        5401488:("jle","0x526507"),5401568:("call","0x523000"),
        5432616:("xor","ecx, ecx"),5432648:("call","0x42ddc0"),5432653:("test","eax, eax"),
        5432658:("cmp","eax, 6"),5432668:("jne","0x52e295"),5432685:("call","0x523000")}
    assert all(ins[k]==v for k,v in expected.items())
    from unicorn import UC_HOOK_CODE
    from unicorn.x86_const import UC_X86_REG_EAX,UC_X86_REG_EBX,UC_X86_REG_EFLAGS,UC_X86_REG_EIP
    saved=cpu.context_save()
    slices=(("ordinary_mode_gate",5401454,5401463,0x526507),
            ("second_mode_gate",5432653,5432674,0x52e295),
            ("ordinary_hp_gate",5401486,5401494,0x526507))
    values=(-2147483648,-1,0,1,2,3,4,5,6,7,2147483647)
    decisions=[]
    for name,start,fallthrough,skip in slices:
        for value in values:
            cpu.context_restore(saved)
            cpu.reg_write(UC_X86_REG_EAX,value&0xffffffff)
            cpu.reg_write(UC_X86_REG_EBX,0x12345678)
            cpu.reg_write(UC_X86_REG_EFLAGS,2)
            trace=[]
            def hook(m,addr,size,_):
                trace.append(addr)
                if addr in (fallthrough,skip):m.emu_stop();return
                if not start<=addr<fallthrough:raise RuntimeError("branch escaped bounded slice")
            token=cpu.hook_add(UC_HOOK_CODE,hook)
            try:cpu.emu_start(start,0,count=32)
            finally:cpu.hook_del(token)
            end_ip=cpu.reg_read(UC_X86_REG_EIP)
            wanted=value==3 if name=="ordinary_mode_gate" else value not in (0,6) if name=="second_mode_gate" else value>0
            assert end_ip==(fallthrough if wanted else skip) and trace[-1]==end_ip
            decisions.append({"gate":name,"controlled_eax":value,"fallthrough":wanted,"end":end_ip,"trace":trace})
    cpu.context_restore(saved)
    assert len(decisions)==33
    prefix_cases=verify_guard_prefix(cpu)
    return {"schema":"stoneage.pet.recovered25.native_round_readiness_probe.r3",
        "guard_prefix_cases":prefix_cases,"guard_prefix_verified":True,
        "guard_prefix_scope":"Native instruction prefix through controlled getters to skip or StatusSeq entry; no StatusSeq body.",
        "native_guard_slices_verified":True,"native_guard_slice_cases":decisions,
        "guard_scope":"Actual isolated branch instructions on controlled getter result; no original full entry traversal.",
        "status_seq_address":target,"scanned_function_windows":len(visited),"scanned_bytes":total_bytes,
        "unresolved_symbols":skipped,"direct_callers":callers,"direct_caller_count":len(callers),
        "native_round_readiness_verified":False,"active_status_ai_continuation_verified":False,
        "new_admissions":0,"official_closures":0,"npc_locked":True}
def derive(archive,exe,data,setup):
    return load(archive,exe,data,setup,continuation=continuation)
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for k in ("archive","exe","data","setup"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe,a.data,a.setup),sort_keys=True))
