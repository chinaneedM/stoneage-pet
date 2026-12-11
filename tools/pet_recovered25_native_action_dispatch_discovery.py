"""Bounded original BATTLE_Command action-dispatch discovery.

Do not infer action admission from the previously verified status/index gate.
Inventory original command reads, indirect dispatches, and actual action
callee sites, retaining exact bytes and control-flow context only.
"""
import argparse,hashlib,json
from pathlib import Path
from tools.pet_recovered25_native_skill_loader import derive as load

def continuation(cpu,obs,window,skills,records,ptr,stride):
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_IMM,X86_OP_MEM
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    lo,hi=window("_BATTLE_Command")
    body=bytes(cpu.mem_read(lo,hi-lo))
    assert hashlib.sha256(body).hexdigest()=="635e78643b3bf600cfdf587416f17dc2e3f90b3b736e7826ac64e49ce35c809c"
    seq=list(cs.disasm(body,lo))
    addresses={q.address:i for i,q in enumerate(seq)}
    def row(q):
        return {"address":q.address,"bytes":q.bytes.hex(),"mnemonic":q.mnemonic,"operands":q.op_str,
                "names":sorted(obs.names.get(q.operands[0].imm,())) if q.mnemonic=="call" and q.operands[0].type==X86_OP_IMM else []}
    def context(i,before=12,after=12):
        return [row(q) for q in seq[max(0,i-before):i+after+1]]
    reads=[];actions=[];indirect=[];branches=[]
    for i,q in enumerate(seq):
        if q.mnemonic=="call" and q.operands[0].type==X86_OP_IMM:
            target=q.operands[0].imm
            ns=sorted(obs.names.get(target,()))
            if target==0x42ddc0:
                # Exact cdecl field is at ESP+0xc immediately before CALL.
                # Keep candidates and their preceding definitions; no
                # backward data-flow claim beyond the shown instructions.
                prev=seq[max(0,i-12):i]
                if any(x.mnemonic=="mov" and x.op_str.startswith("dword ptr [esp + 0xc],") for x in prev):
                    if any(x.mnemonic=="mov" and x.op_str.endswith(", 3") for x in prev):
                        reads.append({"site":q.address,"context":context(i,12,16)})
            if any(n.startswith("_BATTLE_") and any(k in n.lower() for k in
                   ("attack","escape","guard","noaction","targetadjust","targetlistset","combo","battlemodel")) for n in ns):
                actions.append({"site":q.address,"target":target,"names":ns,"context":context(i,6,4)})
        if q.mnemonic=="jmp" and q.operands[0].type!=X86_OP_IMM:
            op=q.operands[0];entry={"site":q.address,"context":context(i,15,3)}
            if op.type==X86_OP_MEM and not op.mem.base and op.mem.index and op.mem.scale==4:
                base=op.mem.disp & 0xffffffff
                # Decode a bounded prefix of the table only if mapped.
                import struct
                try:
                    values=struct.unpack("<16I",bytes(cpu.mem_read(base,64)))
                    entry["table"]={"base":base,"first_16":list(values),
                         "inside_command":[lo<=v<hi for v in values]}
                except Exception as e:entry["table_error"]=type(e).__name__
            indirect.append(entry)
    assert len(seq)>1000 and 0<len(actions)<500 and 0<len(reads)<150 and len(indirect)<80
    for start in (5401639,5405129,5432751,5433149):
        i=addresses[start];branches.append({"start":start,"instructions":context(i,0,35)})
    # Execute the original field-3 / field-7 selector from a controlled
    # caller frame. Stop BEFORE the first unqualified helper or action.
    # No fabricated success returns from attack, guard, escape or targets.
    import struct
    from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ_UNMAPPED
    from unicorn.x86_const import (UC_X86_REG_EAX,UC_X86_REG_EBX,UC_X86_REG_ECX,
        UC_X86_REG_EDX,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBP,UC_X86_REG_ESP,
        UC_X86_REG_EIP,UC_X86_REG_EFLAGS)
    start=5402512
    expected_instructions={5402516:("mov","eax, 3"),5402536:("call","0x42ddc0"),
        5402558:("mov","edi, eax"),5402575:("call","0x42ddc0"),
        5402580:("test","al, 2"),5402582:("je","0x526fe1")}
    assert all((seq[addresses[a]].mnemonic,seq[addresses[a]].op_str)==v for a,v in expected_instructions.items())
    frame=0x6f100000;size=0x10000;actor=7
    assert all(end<frame or start_>=frame+size for start_,end,_ in cpu.mem_regions())
    cpu.mem_map(frame,size)
    saved=cpu.context_save()
    bp=frame+0x8000;sp=frame+0x4000;battle=frame+0x1000
    global_original={a:bytes(cpu.mem_read(a,4)) for a in (0x2030410,0x2031a90,0x2030860,0x2031a80,0x2030420)}
    outbuf=frame+0xd000;prefix=b'PRE|';outcursor=outbuf+len(prefix)
    assert struct.unpack('<d',bytes(cpu.mem_read(0x5a79d8,8)))[0]==0.8
    pack=lambda v:struct.pack("<I",v&0xffffffff)
    def get(addr):return struct.unpack("<I",bytes(cpu.mem_read(addr,4)))[0]
    def signed(v):return struct.unpack("<i",pack(v))[0]
    # Original action functions, pinned by their symbol windows and
    # independently decoded call-site inventories.
    action_windows={}
    action_calls={}
    for name in ("_BATTLE_Guard","_BATTLE_NoAction"):
        a,b=window(name);raw=bytes(cpu.mem_read(a,b-a))
        native=list(cs.disasm(raw,a))
        action_windows[a]={"name":name,"start":a,"end":b,"sha256":hashlib.sha256(raw).hexdigest(),
            "instructions":[row(q) for q in native]}
        for q in native:
            if q.mnemonic=="call" and q.operands[0].type==X86_OP_IMM:
                action_calls[q.address+q.size]=(q.operands[0].imm,sorted(obs.names.get(q.operands[0].imm,())))
    assert set(action_windows)=={0x538aa0,0x5392a0}
    traces=[]
    try:
        for command in (0,1,2,4,11):
            for flag,field192,kind in ([(0,0,2),(2,0,2),(0,1,2),(2,1,2),(0,-1,2),(2,-1,2)]+([(0,-1,1),(0,-1,3)] if command==4 else [])):
                cpu.context_restore(saved);cpu.mem_write(frame,bytes(size))
                # Exact prior status probe layout: one battle, two sides,
                # ten 36-byte entries each. Opponent 8 at slot 0, actor 7
                # at slot 10. No live battle or real target list generated.
                for side in (0,1):
                    off=battle+side*372
                    cpu.mem_write(off+160,struct.pack('<II',0,0))
                    for slot in range(10):
                        who=(actor if side==1 else 8) if slot==0 else -1
                        cpu.mem_write(off+172+36*slot,struct.pack('<i8I',who,*([0]*8)))
                cpu.mem_write(0x2030410,pack(1));cpu.mem_write(0x2031a90,pack(battle))
                cpu.mem_write(outbuf,prefix+b'\0');cpu.mem_write(0x2030860,pack(outcursor))
                cpu.mem_write(0x2031a80,pack(outbuf+0x400));cpu.mem_write(0x2030420,pack(0))
                # Source caller locals: actor index, battle index, actor
                # battle slot, and a bounded preallocated local frame.
                for offset,value in ((0xbe8,actor),(0xbd4,0),(0xbec,10)):
                    cpu.mem_write(bp-offset,pack(value))
                for reg,val in ((UC_X86_REG_ESP,sp),(UC_X86_REG_EBP,bp),(UC_X86_REG_EBX,actor),
                    (UC_X86_REG_ESI,7),(UC_X86_REG_EDI,0x1833),(UC_X86_REG_EAX,0),
                    (UC_X86_REG_ECX,0),(UC_X86_REG_EDX,0),(UC_X86_REG_EFLAGS,2)):
                    cpu.reg_write(reg,val)
                reads_=[];trace=[];boundary=[];writes_=[]
                action_entries=[];action_returns=[];action_output=[];action_fixtures=[];fixed_reads=[]
                active=None;action_return=None
                work={0:3,1:0,2:1,3:command,4:0,7:flag,192:field192,19:101,20:102,21:103}
                work_writes=[];flag_writes=[];escaped_pet_skip=False
                def stop(m,kind,**kw):
                    boundary.append({"kind":kind,**kw});m.emu_stop()
                def hook(m,addr,n,_):
                    nonlocal active,action_return,escaped_pet_skip
                    trace.append(addr)
                    if command==4 and kind==3 and fixed_reads and addr==0x52724a:
                        escaped_pet_skip=True;m.emu_stop();return
                    if active is not None:
                        a,b=active["start"],active["end"]
                        if addr==action_return:
                            action_returns.append({"name":active["name"],"return_site":addr,
                                "eax":signed(m.reg_read(UC_X86_REG_EAX))})
                            m.emu_stop();return
                        if a<=addr<b:return
                        stk=m.reg_read(UC_X86_REG_ESP);ret=get(stk)
                        entry=action_calls.get(ret)
                        if entry is None or entry[0]!=addr:
                            stop(m,"unqualified_action_code",address=addr,return_site=ret);return
                        labels={x.lstrip("_") for x in entry[1]}
                        args=[get(stk+4*i) for i in range(1,5)]
                        if "sprintf" in labels:
                            dst,fmt,slot=args[:3];fmt_raw=obs.cstr(fmt,64)
                            prefix=b"bg" if active["name"]=="_BATTLE_Guard" else b"bn"
                            if fmt_raw.lower()!=prefix+b"|%x|" or slot!=10 or not frame<=dst<frame+size-16:
                                stop(m,"unqualified_action_format",format_hex=fmt_raw.hex(),args=args);return
                            payload=fmt_raw[:3]+(("%X" if b"%X" in fmt_raw else "%x")%slot).encode()+b"|"
                            m.mem_write(dst,payload+b"\0");value=len(payload)
                            action_output.append({"phase":"format","site":ret,"format_hex":fmt_raw.hex(),
                                "payload_hex":payload.hex(),"slot":slot})
                        elif "memcpy" in labels:
                            dst,src,count=args[:3]
                            if dst!=outcursor or get(0x2030860)!=outcursor or count!=5 or not frame<=src<frame+size-5:
                                stop(m,"unqualified_action_copy",args=args);return
                            payload=bytes(m.mem_read(src,count))
                            if not action_output or payload.hex()!=action_output[-1]["payload_hex"]:
                                stop(m,"unqualified_action_payload",payload_hex=payload.hex());return
                            m.mem_write(dst,payload);value=dst
                            action_output.append({"phase":"copy","site":ret,"payload_hex":payload.hex(),
                                "cursor_before":dst,"sink":"controlled_memcpy"})
                        elif "strncat" in labels:
                            dst,src,count=args[:3]
                            if dst!=0x2030440 or count!=0x400 or not frame<=src<frame+size:
                                stop(m,"unqualified_action_sink",args=args);return
                            payload=obs.cstr(src,64)
                            if not action_output or payload.hex()!=action_output[-1]["payload_hex"]:
                                stop(m,"unqualified_action_payload",payload_hex=payload.hex());return
                            action_output.append({"phase":"append","site":ret,"payload_hex":payload.hex(),
                                "sink":"controlled"});value=dst
                        elif "BATTLE_No2Index" in labels and args[:2]==[0,10]:
                            value=actor
                        elif "CHAR_CHECKINDEX" in labels and signed(args[2]) in (-1,actor):
                            value=int(args[2]==actor)
                        else:
                            stop(m,"unqualified_action_helper",address=addr,return_site=ret,names=entry[1],args=args);return
                        action_fixtures.append({"site":ret,"names":entry[1],"result":value})
                        m.reg_write(UC_X86_REG_EAX,value&0xffffffff)
                        m.reg_write(UC_X86_REG_ESP,stk+4);m.reg_write(UC_X86_REG_EIP,ret);return
                    if addr in action_windows:
                        stk=m.reg_read(UC_X86_REG_ESP)
                        action_return=get(stk)
                        assert get(stk+4)==0 and get(stk+8)==10
                        assert action_return in (5403196,5430607)
                        active=action_windows[addr]
                        action_entries.append({"name":active["name"],"entry":addr,"return_site":action_return,"battle":0,"slot":10})
                        return
                    if addr==0x42db90:
                        stk=m.reg_read(UC_X86_REG_ESP);ret=get(stk)
                        if ret==5430664 and get(stk+4)==actor and get(stk+8)==54 and command==4:
                            fixed_reads.append({"field":54,"value":kind,"site":ret})
                            m.reg_write(UC_X86_REG_EAX,kind)
                            m.reg_write(UC_X86_REG_ESP,stk+4);m.reg_write(UC_X86_REG_EIP,ret);return
                        stop(m,"unqualified_fixed_read",site=ret,actor=get(stk+4),field=get(stk+8));return
                    if addr==0x42de30:
                        stk=m.reg_read(UC_X86_REG_ESP);ret=get(stk);field=get(stk+16);who=get(stk+12)
                        i=addresses.get(ret,-1)
                        allowed=(field192!=-1 and 5402696<=ret<=5403085 and field in (15,16,17)
                            and who==actor and i>0 and seq[i-1].address+seq[i-1].size==ret
                            and seq[i-1].mnemonic=="call" and seq[i-1].operands[0].type==X86_OP_IMM
                            and seq[i-1].operands[0].imm==0x42de30)
                        if not allowed:
                            stop(m,"unqualified_work_write",return_site=ret,actor=who,field=field);return
                        val=signed(get(stk+20));assert val==int(work[field+4]*0.8)
                        work[field]=val;work_writes.append({"field":field,"value":val,"site":ret})
                        m.reg_write(UC_X86_REG_EAX,1);m.reg_write(UC_X86_REG_ESP,stk+4);m.reg_write(UC_X86_REG_EIP,ret);return
                    if addr==0x42e210:
                        stk=m.reg_read(UC_X86_REG_ESP);ret=get(stk)
                        if ret!=5406286 or get(stk+12)!=actor or get(stk+16)!=1 or get(stk+20)!=1 or command!=1:
                            stop(m,"unqualified_flag_write",return_site=ret);return
                        flag_writes.append({"field":1,"value":1,"site":ret})
                        m.reg_write(UC_X86_REG_EAX,1);m.reg_write(UC_X86_REG_ESP,stk+4);m.reg_write(UC_X86_REG_EIP,ret);return
                    if addr==0x42ddc0:
                        stk=m.reg_read(UC_X86_REG_ESP);ret=get(stk)
                        field=get(stk+16);who=get(stk+12)
                        exact={5402541:3,5402580:7,5402695:192}
                        if ret in exact:assert field==exact[ret] and who==actor
                        else:
                            # A source-bound actor-field map, not a default
                            # zero for every unknown accessor. Validate the
                            # exact preceding native call before reading.
                            i=addresses.get(ret,-1)
                            allowed=(who==actor and field in work and i>0
                                and (field in (0,1,2,3,4,7,192) or (field192!=-1 and 5402696<=ret<5403085 and field in (19,20,21)))
                                and seq[i-1].address+seq[i-1].size==ret
                                and seq[i-1].mnemonic=="call"
                                and seq[i-1].operands[0].type==X86_OP_IMM
                                and seq[i-1].operands[0].imm==0x42ddc0)
                            if not allowed:
                                stop(m,"unqualified_work_read",return_site=ret,actor=who,field=field);return
                        value=work[field];reads_.append({"field":field,"value":value,"return_site":ret})
                        m.reg_write(UC_X86_REG_EAX,value&0xffffffff)
                        m.reg_write(UC_X86_REG_ESP,stk+4);m.reg_write(UC_X86_REG_EIP,ret);return
                    if not lo<=addr<hi or addr not in addresses:
                        stop(m,"code_boundary",address=addr,names=sorted(obs.names.get(addr,())));return
                    q=seq[addresses[addr]]
                    if q.mnemonic=="call":
                        if q.operands[0].type!=X86_OP_IMM:
                            stop(m,"indirect_call_boundary",site=addr,operand=q.op_str);return
                        target=q.operands[0].imm
                        if target==0x42ddc0:return
                        if field192!=-1 and 5402696<=addr<5403085 and target==0x42de30:return
                        if command==1 and addr==5406281 and target==0x42e210:return
                        if target in action_windows and addr in (5403191,5430602):
                            return
                        if command==4 and target==0x42db90 and addr==5430659:
                            return
                        stk=m.reg_read(UC_X86_REG_ESP)
                        stop(m,"call_boundary",site=addr,target=target,names=sorted(obs.names.get(target,())),
                             args=[signed(get(stk+i*4)) for i in range(4)]);return
                    if q.mnemonic.startswith("ret"):
                        stop(m,"return_boundary",site=addr);return
                    if len(trace)>256:
                        stop(m,"instruction_bound",site=addr);return
                def memwrite(m,access,addr,n,val,_):
                    if active is not None and addr==0x2030860 and n==4:
                        assert val==outcursor+5;return
                    if not frame<=addr or addr+n>frame+size:
                        stop(m,"unqualified_write",address=addr,size=n,value=val);return
                    writes_.append([addr-frame,n,val])
                def unmapped(m,access,addr,n,val,_):
                    pc=m.reg_read(UC_X86_REG_EIP)
                    stop(m,"unmapped_read",address=addr,size=n,pc=pc,
                         instruction=row(seq[addresses[pc]]) if pc in addresses else None,
                         registers={name:m.reg_read(reg) for name,reg in
                            (("eax",UC_X86_REG_EAX),("ebx",UC_X86_REG_EBX),("ecx",UC_X86_REG_ECX),
                             ("edx",UC_X86_REG_EDX),("esi",UC_X86_REG_ESI),("edi",UC_X86_REG_EDI))})
                    return False
                hooks=[cpu.hook_add(UC_HOOK_CODE,hook),cpu.hook_add(UC_HOOK_MEM_WRITE,memwrite),
                       cpu.hook_add(UC_HOOK_MEM_READ_UNMAPPED,unmapped)]
                err=None
                try:cpu.emu_start(start,0,count=512)
                except Exception as e:err=type(e).__name__+": "+str(e)
                finally:
                    for h in hooks:cpu.hook_del(h)
                assert reads_[:3]==[{"field":3,"value":command,"return_site":5402541},
                                 {"field":7,"value":flag,"return_site":5402580},
                                 {"field":192,"value":field192,"return_site":5402695}]
                assert len(trace)>10
                assert trace[trace.index(5402696)+1]==(0x5271cd if field192==-1 else 5402702)
                if field192==-1:assert not work_writes
                # The last setter returns to the ordinary dispatch entry.
                scale_match=field192!=-1 and [(w["field"],w["value"],w["site"]) for w in work_writes]==[(15,80,5402841),(16,81,5402963),(17,82,5403085)]
                if action_returns:
                    payload=bytes(cpu.mem_read(outcursor,5))
                    assert bytes(cpu.mem_read(outbuf,len(prefix)))==prefix and get(0x2030860)==outcursor+5
                    assert bytes(cpu.mem_read(outcursor+5,1))==b"\0" and action_output[-1]["payload_hex"]==payload.hex()
                else:payload=b""
                assert trace[trace.index(5402582)+1]==(5402584 if flag&2 else 0x526fe1)
                traces.append({"command":command,"field7":flag,"field192":field192,"actor_type":kind,"reads":reads_,"trace":trace,
                               "boundary":boundary,"error":err,"frame_writes":writes_,
                               "end_pc":cpu.reg_read(UC_X86_REG_EIP),"action_entries":action_entries,
                               "action_returns":action_returns,"action_output":action_output,"action_fixtures":action_fixtures,
                               "fixed_reads":fixed_reads,"scaled_work_writes":work_writes,"scale_match":scale_match,"flag_writes":flag_writes,
                               "pet_escape_skip":escaped_pet_skip,"buffer_payload_hex":payload.hex()})
    finally:
        cpu.context_restore(saved)
        for address,raw in global_original.items():cpu.mem_write(address,raw)
        cpu.mem_unmap(frame,size)
    assert len(traces)==32
    return {"schema":"stoneage.pet.recovered25.native_action_dispatch_discovery.r9",
        "selector_cases":traces,"selector_field_reads_verified":True,
        "native_action_windows":list(action_windows.values()),
        "native_action_returns":sum(bool(v["action_returns"]) for v in traces),
        "scaled_stat_cases":sum(v["scale_match"] for v in traces),
        "ordinary_escape_calls":sum(any(b.get("names")==["_BATTLE_Escape"] for b in v["boundary"]) for v in traces),
        "pet_escape_skips":sum(v["pet_escape_skip"] for v in traces),
        "attack_setflg_context":context(addresses[5406281],10,40),
        "escape_type_context":context(addresses[5430659],10,35),
        "selector_context_after_field192":context(addresses[5402695],8,90),
        "selector_sentinel_context":context(addresses[0x5271cd],0,68),
        "selector_scope":"Actual command/field7/field192 native selector to first unsupported boundary; no helper/action body execution. Controlled caller locals, not full battle continuation.",
        "command_window":[lo,hi],"decoded_instructions":len(seq),"decoded_end":seq[-1].address+seq[-1].size,
        "command_sha256":hashlib.sha256(body).hexdigest(),"command_field_candidates":reads,
        "action_call_sites":actions,"indirect_dispatch_candidates":indirect,"entry_regions":branches,
        "scope":"Static bounded discovery only; candidate reads require register/stack confirmation; no executed action or gameplay admission.",
        "native_action_dispatch_verified":False,"official_closures":0,"npc_locked":True}

def derive(archive,exe,data,setup):
    return load(archive,exe,data,setup,continuation=continuation)
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for k in ("archive","exe","data","setup"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe,a.data,a.setup),sort_keys=True))
