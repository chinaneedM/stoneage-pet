"""Bounded original StatusSeq prefix and counter mutation probe.

Original StatusSeq and CanMoveCheck instructions run; character and battle
entry getters are controlled fixtures. Unsupported code, writes and effects
stop execution. No admission or complete original turn claim.
"""
import argparse,hashlib,json,struct
from pathlib import Path
from tools.pet_recovered25_native_skill_loader import derive as load
from tools.pet_recovered25_enemy_loader_replay import STACK

def continuation(cpu,obs,window,skills,records,ptr,stride):
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
    from unicorn.x86_const import (UC_X86_REG_EAX,UC_X86_REG_EIP,UC_X86_REG_ESP,
        UC_X86_REG_EBP,UC_X86_REG_EFLAGS,UC_X86_REG_EBX,UC_X86_REG_ESI,UC_X86_REG_EDI)
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    windows={n:window("_"+n) for n in ("BATTLE_StatusSeq","BATTLE_CanMoveCheck")}
    lo,hi=windows["BATTLE_StatusSeq"]
    assert (lo,hi)==(5386240,5394368)
    assert hashlib.sha256(bytes(cpu.mem_read(lo,hi-lo))).hexdigest()=="27e9fb2c0f4c4dec9d0677c67fd2840f386cb90ea19874ebcef93501b9ce7c5d"
    fields=struct.unpack("<12i",bytes(cpu.mem_read(0x58ee20,48)))
    assert fields==(-1,41,42,43,44,45,46,47,48,49,50,189)
    sites={};inventory={}
    for name,(a,b) in windows.items():
        refs=[]
        for ins in cs.disasm(bytes(cpu.mem_read(a,b-a)),a):
            if ins.mnemonic!="call":continue
            op=ins.operands[0]
            target=op.imm if op.type==X86_OP_IMM else None
            names=sorted(obs.names.get(target,()))
            if target is not None:sites[ins.address+ins.size]=target
            refs.append({"site":ins.address,"return":ins.address+ins.size,"target":target,"names":names})
        inventory[name]=refs
    allowed_names={"CHAR_getWorkInt","CHAR_setWorkInt","CHAR_getInt","CHAR_CHECKINDEX",
        "BATTLE_getRidePet","BATTLE_Index2No","BATTLE_No2Index","memset","sprintf","strncat"}
    fixtures={}
    for target in set(sites.values()):
        names={n.lstrip("_") for n in obs.names.get(target,())}&allowed_names
        if len(names)==1:fixtures[target]=next(iter(names))
    STOP=STACK+0x80;SP=STACK+0x1e000;actor=7
    # Verified register ABI: actor arrives in EAX.
    prolog=[[q.address,q.mnemonic,q.op_str] for q in cs.disasm(bytes(cpu.mem_read(lo,160)),lo)]
    assert [5386246,"mov","edi, eax"] in prolog and [5386306,"mov","dword ptr [esp], edi"] in prolog
    saved=cpu.context_save();stack=bytes(cpu.mem_read(STACK,0x20000))
    def signed(v):return struct.unpack("<i",struct.pack("<I",v&0xffffffff))[0]
    def run(key,initial,*,allow_expiry_output=False,guard=None,follow_index=False):
        cpu.context_restore(saved);cpu.mem_write(STACK,stack)
        cpu.mem_write(SP,struct.pack("<2I",STOP,0))
        cpu.reg_write(UC_X86_REG_ESP,SP);cpu.reg_write(UC_X86_REG_EBP,0)
        cpu.reg_write(UC_X86_REG_EAX,actor);cpu.reg_write(UC_X86_REG_EFLAGS,2)
        work={1:0,3:1,4:5,**initial}
        saved_globals={}
        if allow_expiry_output:
            # Reuse the accepted outer-AI battle entry layout. Native
            # StatusSeq inlines Index2No; a fake getter is insufficient.
            battle=STACK+0x4000
            for side in (0,1):
                off=battle+side*372
                cpu.mem_write(off+160,struct.pack('<II',0,0))
                for slot in range(10):
                    who=actor if side==0 and slot==0 else -1
                    cpu.mem_write(off+172+36*slot,struct.pack('<i8I',who,*([0]*8)))
            for address,value in ((33752080,1),(33757840,battle)):
                saved_globals[address]=bytes(cpu.mem_read(address,4))
                cpu.mem_write(address,struct.pack('<I',value))
        # For guarded cases, execute the actual caller instructions and the
        # original callee in one emulator run with a single mutable work map.
        # Mode/command/target are controlled prior-work inputs, not a new AI call.
        entry=lo;terminal=STOP;guard_reads=[];guard_trace=[];entered=False;exit_kind=None
        post=False;index_reads=[];index_trace=[];index_outcome=None
        guard_writes={0x2031870:1,0x2030860:4,0x2031a80:4}
        if guard is not None:
            assert allow_expiry_output
            ordinary=guard["path"]=="ordinary"
            entry=5401423 if ordinary else 5432616
            callsite=5401568 if ordinary else 5432685
            terminal=callsite+5
            mode_skip=0x526507 if ordinary else 0x52e295
            work.update({0:guard["mode"],3:guard["command"],4:guard["target"]})
            if follow_index:work[1]=guard.get("battle_index",0)
            index_call=5401608 if ordinary else 5432720
            index_fall=5401639 if ordinary else 5432751
            index_skip=0x5279c9 if ordinary else 0x52e73d
            for address,n in guard_writes.items():
                saved_globals[address]=bytes(cpu.mem_read(address,n))
            # Distinct caller local frame and ABI argument stack, both inside
            # the preexisting mapped stack. Native callee supplies its own frame.
            sp=STACK+0x1c000;bp=STACK+0x1a000;di=STACK+0x18000
            cpu.mem_write(bp-0xbe8,struct.pack("<I",actor))
            cpu.mem_write(di-0x6a0,struct.pack("<I",actor))
            for reg,value in ((UC_X86_REG_ESP,sp),(UC_X86_REG_EBP,bp),
                    (UC_X86_REG_EDI,di),(UC_X86_REG_ESI,actor),
                    (UC_X86_REG_EBX,0x12345678),(UC_X86_REG_EFLAGS,2)):
                cpu.reg_write(reg,value)
        boundary=[];reads=[];writes=[];calls=[];output=[]
        def reject(m,kind,**kw):
            boundary.append({"kind":kind,**kw});m.emu_stop()
        def hook(m,addr,size,_):
            nonlocal entered,exit_kind,post,index_outcome
            if follow_index and post:
                index_trace.append(addr)
                if addr in (index_fall,index_skip):
                    index_outcome="valid" if addr==index_skip else "invalid"
                    m.emu_stop();return
                if addr==0x42ddc0:
                    sp=m.reg_read(UC_X86_REG_ESP)
                    ret,*args=struct.unpack("<5I",bytes(m.mem_read(sp,20)))
                    assert ret==index_call+5 and args[2:4]==[actor,1]
                    index_reads.append([1,work[1],ret])
                    m.reg_write(UC_X86_REG_EAX,work[1]&0xffffffff)
                    m.reg_write(UC_X86_REG_ESP,sp+4);m.reg_write(UC_X86_REG_EIP,ret)
                    return
                if terminal<=addr<index_fall:return
                reject(m,"post_status_code_escape",address=addr);return
            if guard is not None:
                if not entered:guard_trace.append(addr)
                # The ordinary flag-skip destination is literally the
                # return address after CALL StatusSeq. Distinguish by actual
                # callee entry, not PC alone.
                if addr==terminal and entered:
                    exit_kind="status_return"
                    if follow_index:
                        post=True;index_trace.append(addr);return
                    m.emu_stop();return
                if addr==mode_skip or (ordinary and addr==0x526be5):
                    assert not entered
                    exit_kind="flag_skip" if addr==0x526be5 else "mode_or_hp_skip"
                    if follow_index and exit_kind=="flag_skip":
                        post=True;index_trace.append(addr);return
                    m.emu_stop();return
                if addr==lo:
                    assert not entered
                    assert m.reg_read(UC_X86_REG_EAX)==actor
                    assert struct.unpack("<I",bytes(m.mem_read(m.reg_read(UC_X86_REG_ESP),4)))[0]==terminal
                    if not ordinary:assert m.reg_read(UC_X86_REG_EBX)==1
                    entered=True
                elif not entered and addr in (0x42ddc0,0x42db90,0x42e190):
                    sp=m.reg_read(UC_X86_REG_ESP)
                    ret,*args=struct.unpack("<5I",bytes(m.mem_read(sp,20)))
                    if addr==0x42ddc0:
                        assert ret==(5401454 if ordinary else 5432653) and args[2:4]==[actor,0]
                        name,value="mode",work[0]
                    elif addr==0x42db90:
                        assert ordinary and ret==5401486 and args[:2]==[actor,10]
                        name,value="hp",guard["hp"]
                    else:
                        assert ordinary and ret==5401563 and args[2:4]==[actor,8]
                        name,value="flag8",guard["flag8"]
                    guard_reads.append([name,value])
                    m.reg_write(UC_X86_REG_EAX,value&0xffffffff)
                    m.reg_write(UC_X86_REG_ESP,sp+4);m.reg_write(UC_X86_REG_EIP,ret)
                    return
                elif not entered:
                    if entry<=addr<=callsite:return
                    reject(m,"guard_code_escape",address=addr);return
            if addr==STOP:m.emu_stop();return
            if addr in fixtures:
                sp=m.reg_read(UC_X86_REG_ESP)
                ret,*args=struct.unpack("<6I",bytes(m.mem_read(sp,24)))
                name=fixtures[addr]
                if sites.get(ret)!=addr:
                    reject(m,"unadmitted_call_site",site=ret,name=name);return
                if name in ("sprintf","strncat") and not allow_expiry_output:
                    reject(m,"unadmitted_code",address=addr,names=sorted(obs.names.get(addr,())))
                    return
                try:
                    if name=="sprintf":
                        dst,format_ptr,defno,status=args[:4]
                        fmt=obs.cstr(format_ptr,64)
                        output.append({"name":name,"site":ret,"format_hex":fmt.hex(),
                            "destination":dst,"defno":defno,"status":status})
                        # Admit only the previously verified BadStatusString
                        # protocol, with exactly controlled slot 0, expiry 0.
                        if format_ptr!=0x5a7012 or fmt!=b"BM|%X|%X|" or defno!=0 or status!=0:
                            raise ValueError("unadmitted status output format")
                        if not STACK<=dst or dst+8>STACK+0x20000:
                            raise ValueError("unadmitted output stack range")
                        payload=b"BM|0|0|"
                        m.mem_write(dst,payload+b"\0");value=len(payload)
                    elif name=="strncat":
                        dst,src,count=args[:3]
                        # The real global protocol buffer is not mutated in
                        # this controlled sink. Record exact append bytes.
                        if dst!=0x2030440 or count!=0x400 or not STACK<=src<STACK+0x20000:
                            raise ValueError("unadmitted append sink")
                        payload=obs.cstr(src,64)
                        if payload!=b"BM|0|0|":raise ValueError("unadmitted append payload")
                        output.append({"name":name,"site":ret,"destination":dst,
                            "payload_hex":payload.hex(),"mode":"controlled_sink"})
                        value=dst
                    elif name=="memset":
                        dst,byte,count=args[:3]
                        if addr!=5615456 or count>4096 or not STACK<=dst or dst+count>STACK+0x20000:
                            raise ValueError("unadmitted stack memset")
                        m.mem_write(dst,bytes([byte&255])*count);value=dst
                    elif name in ("CHAR_getWorkInt","CHAR_setWorkInt"):
                        if args[2]!=actor or not 0<=args[3]<256:raise ValueError("work actor/field")
                        field=args[3]
                        if name=="CHAR_getWorkInt":
                            value=work.get(field,0)
                            reads.append({"field":field,"value":value,"site":ret})
                        else:
                            if field not in (3,4,15,16,17,*fields[1:]):
                                raise ValueError("unadmitted work write")
                            work[field]=signed(args[4]);value=1
                            writes.append({"field":field,"value":work[field],"site":ret})
                    elif name=="CHAR_getInt":
                        if args[0]!=actor or args[1] not in (10,54):raise ValueError("fixed getter")
                        value=(guard["hp"] if guard is not None else 100) if args[1]==10 else 2
                    elif name=="CHAR_CHECKINDEX":
                        if signed(args[2]) not in (-1,actor):raise ValueError("index actor")
                        value=int(args[2]==actor)
                    elif name=="BATTLE_getRidePet":
                        if args[0]!=actor:raise ValueError("ride actor")
                        value=-1
                    elif name=="BATTLE_Index2No":
                        if args[:2]!=[0,actor]:raise ValueError("index2no args")
                        value=0
                    elif name=="BATTLE_No2Index":
                        if args[:2]!=[0,0]:raise ValueError("no2index args")
                        value=actor
                    else:raise ValueError("unexpected fixture")
                    calls.append({"name":name,"site":ret,"result":value})
                    m.reg_write(UC_X86_REG_EAX,value&0xffffffff)
                    m.reg_write(UC_X86_REG_ESP,sp+4);m.reg_write(UC_X86_REG_EIP,ret)
                except Exception as e:reject(m,"fixture_rejected",name=name,site=ret,error=str(e),args=args)
                return
            if not any(a<=addr and addr+size<=b for a,b in windows.values()):
                reject(m,"unadmitted_code",address=addr,names=sorted(obs.names.get(addr,())))
        def write(m,access,addr,size,value,_):
            if guard is not None and not entered and guard_writes.get(addr)==size:return
            if not STACK<=addr or addr+size>STACK+0x20000:
                boundary.append({"kind":"unadmitted_write","address":addr})
                raise RuntimeError("write outside stack")
        hooks=[cpu.hook_add(UC_HOOK_CODE,hook),cpu.hook_add(UC_HOOK_MEM_WRITE,write)]
        error=None
        try:cpu.emu_start(entry,STOP,count=100000)
        except Exception as e:error=type(e).__name__+": "+str(e)
        finally:
            for x in hooks:cpu.hook_del(x)
            for address,raw in saved_globals.items():cpu.mem_write(address,raw)
        return {"key":key,"initial":initial,"returned":(exit_kind=="status_return" if follow_index else cpu.reg_read(UC_X86_REG_EIP)==terminal and (guard is None or exit_kind=="status_return")) and not boundary and error is None,
            "eax":signed(cpu.reg_read(UC_X86_REG_EAX)),"reads":reads,"writes":writes,"calls":calls,
            "final_work":work,"boundary":boundary,"error":error,"output":output,"controlled_battle_entry":allow_expiry_output,
            "guard":guard,"guard_reads":guard_reads,"guard_trace":guard_trace,"entered_status":entered,"exit_kind":exit_kind,
            "index_reads":index_reads,"index_trace":index_trace,"index_outcome":index_outcome}
    cases=[run(k,v) for k,v in (
        ("none",{}),("barrier1",{49:1}),("barrier2",{49:2}),("barrier3",{49:3}),
        ("paralysis1",{42:1}),("paralysis2",{42:2}),
        ("paralysis2_barrier1",{42:2,49:1}),("paralysis2_barrier2",{42:2,49:2}),
        ("barrier2_weaken1",{49:2,47:1}),("barrier2_weaken2",{49:2,47:2}),
        ("stone2_barrier2",{44:2,49:2}),("sleep2_barrier2",{43:2,49:2}))]
    # Strict known-prefix acceptance: do not confuse a successful bounded
    # workflow with a returned native expiration path.
    expected={
        "none":[],
        "barrier1":[(3,0),(49,0)],
        "barrier2":[(3,0),(49,1),(49,2)],
        "barrier3":[(3,0),(49,2),(49,3)],
        "paralysis1":[(3,0),(42,0)],
        "paralysis2":[(3,0),(42,1)],
        "paralysis2_barrier1":[(3,0),(42,1),(42,2),(49,0)],
        "paralysis2_barrier2":[(3,0),(42,1),(42,2),(49,1),(49,2)],
        "barrier2_weaken1":[(3,0),(47,0),(47,1)],
        "barrier2_weaken2":[(3,0),(47,1),(47,2),(47,2),(49,1),(49,2),(49,2)],
        "stone2_barrier2":[(3,0),(44,1),(44,2),(49,1),(49,2)],
        "sleep2_barrier2":[(3,0),(43,1),(43,2),(49,1),(49,2)]}
    stopped={"barrier1","paralysis1","paralysis2_barrier1","barrier2_weaken1"}
    for v in cases:
        assert [(w["field"],w["value"]) for w in v["writes"]]==expected[v["key"]]
        assert v["error"] is None and v["returned"]==(v["key"] not in stopped)
        if v["key"] in stopped:
            assert len(v["boundary"])==1 and v["boundary"][0]["address"]==5615616
        else:assert not v["boundary"]
        for w in v["writes"]:
            assert w["site"] in (5386558,5386740,5386824,5386908)
    expiry_cases=[run(k,v,allow_expiry_output=True) for k,v in (
        ("barrier1",{49:1}),("paralysis1",{42:1}),
        ("paralysis2_barrier1",{42:2,49:1}),
        ("barrier2_weaken1",{49:2,47:1}),
        ("barrier1_weaken1",{49:1,47:1}),
        ("barrier1_weaken2",{49:1,47:2}),
        ("paralysis1_barrier2",{42:1,49:2}))]
    # Compare the actual returned native cases to the EXISTING shared
    # deterministic primitives; do not introduce a second production model.
    from tools.stoneage_battle_status_model import BaseBattleStatusState,BaseStatusTickInputs,resolve_base_status_tick
    from tools.stoneage_barrier_model import resolve_barrier_self_tick
    from tools.stoneage_weaken_model import resolve_weaken_self_tick
    names={42:"paralysis",43:"sleep",44:"stone"}
    differential=[]
    for v in [x for x in cases if x["returned"]]+expiry_cases:
        assert v["returned"] and not v["boundary"] and v["error"] is None
        initial=v["initial"]
        assert set(initial)<=set(names)|{47,49}
        before=BaseBattleStatusState(**{n:initial.get(f,0) for f,n in names.items()})
        w0=initial.get(47,0);b0=initial.get(49,0)
        common=resolve_base_status_tick(BaseStatusTickInputs(hp=100,status=before,
            weaken_freeze_active=w0>0,barrier_freeze_active=b0>0))
        weak=resolve_weaken_self_tick(w0,barrier_active_at_visit=b0>0)
        barrier=resolve_barrier_self_tick(b0,weaken_active_at_visit=weak.counter_after>0)
        projected={f:getattr(common.status_after,n) for f,n in names.items()}
        projected.update({47:weak.counter_after,49:barrier.counter_after})
        expired=[f for f,n in names.items() if n in common.expired_statuses]
        expired.extend([47] if weak.expired else [])
        expired.extend([49] if barrier.expired else [])
        assert all(v["final_work"].get(f,0)==cnt for f,cnt in projected.items())
        suppressed=not common.can_move_before_decrement or b0>0
        assert v["final_work"][3]==(0 if suppressed else 1)
        # Independent write-order check with mutable storage, rather than
        # the shared model's final-counter projection alone.
        work=dict(initial);expected=[(3,0,5386558)] if suppressed else []
        local_expiry=[]
        for field in (42,43,44,47,49):
            cnt=work.get(field,0)
            if cnt<=0:continue
            cnt-=1;work[field]=cnt;expected.append((field,cnt,5386740))
            for guard,site in ((47,5386824),(49,5386908)):
                if work.get(guard,0)>0:
                    work[field]=cnt+1;expected.append((field,cnt+1,site))
            if cnt==0:local_expiry.append(field)
        assert expired==local_expiry
        assert [(w["field"],w["value"],w["site"]) for w in v["writes"]]==expected
        assert len(v["output"])==2*len(expired)
        for j in range(0,len(v["output"]),2):
            a,b=v["output"][j:j+2]
            assert a["name"]=="sprintf" and a["site"]==5389640
            assert a["defno"]==0 and a["status"]==0 and a["format_hex"]=="424d7c25587c25587c"
            assert b["name"]=="strncat" and b["site"]==5389665 and b["payload_hex"]=="424d7c307c307c"
        differential.append({"key":v["key"],"final_counters":projected,
            "local_expired_fields":expired,"command_suppressed":suppressed,
            "clear_messages":len(expired),"exact_ordered_writes":True})
    assert len(differential)==15 and sum(v["clear_messages"] for v in differential)==8
    guarded=[]
    profiles=(("clear",{}),("paralysis1",{42:1}),
              ("sleep2_barrier2",{43:2,49:2}),("weaken1_barrier1",{47:1,49:1}))
    inputs=[(path,mode,100,0,cmd,name,status) for path in ("ordinary","secondary")
        for mode in (0,2,3,6) for cmd in (0,1,2,4) for name,status in profiles]
    inputs.extend(("ordinary",3,hp,flag,1,"paralysis1",{42:1})
        for hp,flag in ((0,0),(-1,0),(100,1),(100,2)))
    for path,mode,hp,flag,cmd,name,status in inputs:
        guard={"path":path,"mode":mode,"hp":hp,"flag8":flag,"command":cmd,"target":5}
        key=f"{path}:{mode}:{hp}:{flag}:{cmd}:{name}"
        v=run(key,status,allow_expiry_output=True,guard=guard)
        reads=[["mode",mode]]
        if path=="ordinary":
            if mode!=3:expected_exit="mode_or_hp_skip"
            else:
                reads.append(["hp",hp])
                if hp<=0:expected_exit="mode_or_hp_skip"
                else:
                    reads.append(["flag8",flag])
                    expected_exit="flag_skip" if flag==1 else "status_return"
        else:expected_exit="mode_or_hp_skip" if mode in (0,6) else "status_return"
        expected_work={1:0,3:cmd,4:5,0:mode,**status}
        expected_writes=[];expired=[]
        if expected_exit=="status_return":
            if any(status.get(f,0)>0 for f in (42,43,44,49)):
                expected_work[3]=0
                expected_writes.append((3,0,5386558))
            for field in (42,43,44,47,49):
                cnt=expected_work.get(field,0)
                if cnt<=0:continue
                cnt-=1;expected_work[field]=cnt;expected_writes.append((field,cnt,5386740))
                for freeze,site in ((47,5386824),(49,5386908)):
                    if expected_work.get(freeze,0)>0:
                        expected_work[field]=cnt+1;expected_writes.append((field,cnt+1,site))
                if cnt==0:expired.append(field)
        actual_writes=[(w["field"],w["value"],w["site"]) for w in v["writes"]]
        expected_return=expected_exit=="status_return"
        matches=(v["error"] is None and not v["boundary"] and
            v["exit_kind"]==expected_exit and v["entered_status"]==expected_return and
            v["returned"]==expected_return and v["guard_reads"]==reads and
            v["final_work"]==expected_work and actual_writes==expected_writes and
            len(v["output"])==2*len(expired))
        for i in range(0,len(v["output"])-1,2):
            a,b=v["output"][i:i+2]
            matches=matches and a["name"]=="sprintf" and a["site"]==5389640 and a["status"]==0 and a["defno"]==0
            matches=matches and b["name"]=="strncat" and b["site"]==5389665 and b["payload_hex"]=="424d7c307c307c"
        guarded.append({"case":v,"expected_exit":expected_exit,
            "expected_work":expected_work,"expected_writes":expected_writes,
            "expected_expired_fields":expired,"matched":matches})
    assert len(guarded)==132
    # Native post-StatusSeq field-1 range check is not action admission.
    # Ordinary flag-skip joins the very same check without a status tick.
    # Reuse previously verified actual state/write results, with independent
    # exact work/trace comparison for each selected continuous path.
    followed=[]
    selected=[v for v in guarded if v["expected_exit"]!="mode_or_hp_skip"]
    for path in ("ordinary","secondary"):
        selected.append(next(v for v in guarded if v["expected_exit"]=="mode_or_hp_skip"
                             and v["case"]["guard"]["path"]==path))
    for prior in selected:
        c=prior["case"];g=dict(c["guard"]);v=run(c["key"],c["initial"],
            allow_expiry_output=True,guard=g,follow_index=True)
        reaches=prior["expected_exit"]!="mode_or_hp_skip"
        want_reads=[[1,0,5401613 if g["path"]=="ordinary" else 5432725]] if reaches else []
        matches=(not v["boundary"] and v["error"] is None and
            v["exit_kind"]==prior["expected_exit"] and v["returned"]==c["returned"] and
            v["entered_status"]==c["entered_status"] and v["guard_reads"]==c["guard_reads"] and
            v["final_work"]==c["final_work"] and v["writes"]==c["writes"] and
            v["index_reads"]==want_reads and v["index_outcome"]==("valid" if reaches else None) and
            [(q["name"],q.get("payload_hex")) for q in v["output"]]==
            [(q["name"],q.get("payload_hex")) for q in c["output"]])
        followed.append({"case":v,"matched":matches,"expected_index":"valid" if reaches else None})
    # Invalid index must not be inserted into StatusSeq's controlled battle
    # lookup. Use the independently verified flag-skip route to the same
    # downstream gate, preserving prior command, target and paralysis counter.
    for index in (-2147483648,-1,1,2,2147483647):
        g={"path":"ordinary","mode":3,"hp":100,"flag8":1,
           "command":1,"target":5,"battle_index":index}
        v=run("flag-skip-index:"+str(index),{42:1},
              allow_expiry_output=True,guard=g,follow_index=True)
        expected={0:3,1:index,3:1,4:5,42:1}
        matches=(not v["boundary"] and v["error"] is None and
            v["exit_kind"]=="flag_skip" and not v["entered_status"] and not v["returned"] and
            v["guard_reads"]==[["mode",3],["hp",100],["flag8",1]] and
            v["final_work"]==expected and not v["writes"] and not v["output"] and
            v["index_reads"]==[[1,index,5401613]] and v["index_outcome"]=="invalid")
        followed.append({"case":v,"matched":matches,"expected_index":"invalid"})
    assert len(followed)==57
    # Both exact compare/branch slices, independent of the battle layout.
    # JNE takes the in-range branch: SETL and the high bit of NOT(index)
    # are ANDed. The fallthrough is the out-of-range path, not permission.
    # The native global is the controlled battle-table count, not an
    # invented production battle instance or flag.
    slice_results=[]
    saved_cmp=cpu.context_save()
    raw_count=bytes(cpu.mem_read(0x2030410,4))
    try:
        for start,fall,skip in ((5401613,5401639,0x5279c9),(5432725,5432751,0x52e73d)):
            for count in (0,1,2):
                for index in (-2147483648,-1,0,1,2,2147483647):
                    cpu.context_restore(saved_cmp)
                    cpu.mem_write(0x2030410,struct.pack("<I",count))
                    cpu.reg_write(UC_X86_REG_EAX,index&0xffffffff)
                    cpu.reg_write(UC_X86_REG_EFLAGS,2)
                    trace=[]
                    def cmp_hook(m,addr,n,_):
                        trace.append(addr)
                        if addr in (fall,skip):m.emu_stop();return
                        assert start<=addr<fall
                    token=cpu.hook_add(UC_HOOK_CODE,cmp_hook)
                    try:cpu.emu_start(start,0,count=32)
                    finally:cpu.hook_del(token)
                    wanted=0<=index<count
                    assert cpu.reg_read(UC_X86_REG_EIP)==(skip if wanted else fall)
                    assert trace[-1]==(skip if wanted else fall)
                    slice_results.append({"start":start,"count":count,"index":index,
                        "valid":wanted,"trace":trace})
    finally:
        cpu.context_restore(saved_cmp);cpu.mem_write(0x2030410,raw_count)
    assert len(slice_results)==36
    # Inspect only the first downstream region of each path for the next
    # material action field access. Record exact disassembly, not semantic
    # claims about the unexecuted counter loop or eventual dispatch.
    downstream=[]
    command_lo,command_hi=window("_BATTLE_Command")
    assert hashlib.sha256(bytes(cpu.mem_read(command_lo,command_hi-command_lo))).hexdigest()=="635e78643b3bf600cfdf587416f17dc2e3f90b3b736e7826ac64e49ce35c809c"
    for label,start in (("ordinary_out_of_range",5401639),("ordinary_in_range",0x5279c9),
                        ("secondary_out_of_range",5432751),("secondary_in_range",0x52e73d)):
        assert command_lo<=start and start+1024<=command_hi
        seq=list(cs.disasm(bytes(cpu.mem_read(start,1024)),start))
        refs=[{"address":q.address,"mnemonic":q.mnemonic,"operands":q.op_str,
               "names":sorted(obs.names.get(q.operands[0].imm,()))}
              for q in seq if q.mnemonic=="call" and q.operands[0].type==X86_OP_IMM]
        downstream.append({"path":label,"start":start,"decoded_end":seq[-1].address+seq[-1].size,
                           "direct_calls":refs})
    return {"schema":"stoneage.pet.recovered25.native_status_tick_prefix.r6",
        "post_status_index_cases":followed,
        "post_status_index_matches":sum(v["matched"] for v in followed),
        "post_status_index_valid":sum(v["case"]["index_outcome"]=="valid" for v in followed),
        "post_status_index_invalid":sum(v["case"]["index_outcome"]=="invalid" for v in followed),
        "post_status_index_slice_cases":slice_results,
        "post_status_index_scope":"Native caller, qualified StatusSeq and field-1 range branch; flag-skip rejoins range check without tick. No later action execution.",
        "downstream_direct_call_inventory":downstream,
        "guarded_status_cases":guarded,"guarded_status_matches":sum(v["matched"] for v in guarded),
        "guarded_status_returns":sum(v["case"]["returned"] for v in guarded),
        "guarded_status_scope":"Actual caller prefix and StatusSeq in one CPU run; controlled prior work and getter fixtures; no AI call or subsequent action dispatch.",
        "shared_counter_differential_verified":True,"shared_counter_differential_cases":differential,
        "expiry_exact_ordered_writes_verified":True,"expiry_clear_output_count":8,
        "expiry_output_cases":expiry_cases,
        "expiry_output_returned_count":sum(v["returned"] for v in expiry_cases),
        "expiry_output_controlled_sink":True,
        "exact_ordered_write_prefix_verified":True,
        "native_returned_nonexpiration_cases":8,"expiration_format_boundary_cases":4,
        "barrier_self_restore_verified":True,"barrier_cross_counter_restore_verified":True,
        "case_count":len(cases),"returned_count":sum(v["returned"] for v in cases),
        "cases":cases,"inventory":inventory,"prolog":prolog,"status_fields":list(fields),
        "native_status_tick_verified":False,"active_status_ai_continuation_verified":False,
        "new_admissions":0,"official_closures":0,"npc_locked":True}
def derive(archive,exe,data,setup):
    return load(archive,exe,data,setup,continuation=continuation)
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for k in ("archive","exe","data","setup"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe,a.data,a.setup),sort_keys=True))
