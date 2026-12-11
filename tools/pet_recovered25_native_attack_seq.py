"""Execute exact original AttackSeq and physical helper bodies.

Explicit numeric work fixtures; external character/item access, random
draws and CRT are controlled, never substitute damage or hit results.
No whole-archive replay or original full battle claim.
"""
import argparse,hashlib,json,math,struct,re
from collections import defaultdict
from pathlib import Path
from tools.pet_recovered25_exact_member_recovery import acquire
from tools.pet_recovered25_wild_birth_preflight import code_symbols
from tools.pet_recovered25_wild_birth_replay import map_image
from tools.stoneage_battle_core_model import guard_damage,physical_base_damage,critical_damage,BattleUltimateDamageInputs,resolve_battle_ultimate_damage

def derive(workdir,*,follow_hp=False,follow_tail=False,follow_finish=False):
    assert not follow_tail or follow_hp
    assert not follow_finish or follow_tail
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_IMM,X86_OP_MEM
    from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
    from unicorn.x86_const import (UC_X86_REG_EAX,UC_X86_REG_EDX,UC_X86_REG_ESP,
        UC_X86_REG_EBP,UC_X86_REG_EIP,UC_X86_REG_EFLAGS,UC_X86_REG_FPCW,UC_X86_REG_ST0)
    exe,receipt=acquire(workdir);raw=exe.read_bytes()
    names=defaultdict(set);byname=defaultdict(set);starts=defaultdict(set);secs={}
    for n,a,k,st,sec in code_symbols(raw):
        names[a].add(n);byname[n].add(a);secs[a]=sec
        if n.startswith("_") and (k&32 or st in (2,3)):starts[sec].add(a)
    cpu=Uc(UC_ARCH_X86,UC_MODE_32);map_image(cpu,raw);cpu.reg_write(UC_X86_REG_FPCW,0x037f)
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    wanted=("BATTLE_AttackSeq","BATTLE_DuckCheck","BATTLE_CriticalCheck","BATTLE_CriticalCheckPlayer",
            "BATTLE_DamageCalc","BATTLE_CriDamageCalc","BATTLE_GuardAdjust","BATTLE_GuardianCheck",
            "BATTLE_No2Index","BATTLE_Index2No","BATTLE_getRidePet","BATTLE_GetDamageReact",
            "BATTLE_CanMoveCheck","BATTLE_AttrAdjust","BATTLE_GetAttr","BATTLE_FieldAttAdjust",
            "BATTLE_AttrCalc","BATTLE_GetWepon","BATTLE_IsThrowWepon")
    if follow_hp:wanted+=("BATTLE_Attack","BATTLE_DamageSub","BATTLE_DamageSubCale","BATTLE_DamageWakeUp","BATTLE_getReactFlg","BATTLE_DefDieType")
    if follow_finish:wanted+=("BATTLE_ItemCrushSeq","BATTLE_ItemCrushCheck")
    windows={};sites={};global_candidates={}
    for n in wanted:
        addrs=byname.get("_"+n,set())
        if not addrs:continue
        if len(addrs)>1:
            linked={t for v in windows.values() for _,t,_ in v["calls"] if t in addrs}
            if len(linked)!=1:
                # Never pick an ambiguous static symbol by ordering.
                continue
            addrs=linked
        a,=addrs;b=min(x for x in starts[secs[a]] if x>a)
        assert 0<b-a<=65536
        body=bytes(cpu.mem_read(a,b-a));ins=list(cs.disasm(body,a))
        calls=[];absolute=[]
        for q in ins:
            if q.mnemonic=="call" and q.operands[0].type==X86_OP_IMM:
                t=q.operands[0].imm;ns=sorted(names.get(t,()))
                sites[q.address+q.size]=(t,n,ns);calls.append([q.address,t,ns])
            for i,op in enumerate(q.operands):
                if op.type==X86_OP_MEM and not op.mem.base and not op.mem.index:
                    addr=op.mem.disp&0xffffffff
                    absolute.append([q.address,addr,q.mnemonic,q.op_str])
                    if i==0 and q.mnemonic in ("mov","fstp","fst","inc","dec","add","sub","and","or","xor"):
                        global_candidates.setdefault(addr,set()).add(n)
        windows[n]={"start":a,"end":b,"sha256":hashlib.sha256(body).hexdigest(),
            "calls":calls,"absolute_operands":absolute,
            "instructions":[[q.address,q.mnemonic,q.op_str] for q in ins] if n in
            ("BATTLE_AttackSeq","BATTLE_DamageCalc","BATTLE_GuardAdjust","BATTLE_GetAttr","BATTLE_AttrAdjust","BATTLE_Attack","BATTLE_DamageSub") else []}
    assert windows["BATTLE_AttackSeq"]["start"]==0x532730
    # Optimized routines may be inlined or have duplicate local symbols.
    # Preserve inventory and run only unambiguously resolved native bodies.
    symbol_inventory={n:sorted(byname.get("_"+n,set())) for n in wanted}
    frame=0x6f300000;size=0x20000;sp=frame+0x18000;stop=frame+0x1f000;sqrt_pc=frame+0x1e000
    def f32(a):return struct.unpack("<f",bytes(cpu.mem_read(a,4)))[0]
    def f64(a):return struct.unpack("<d",bytes(cpu.mem_read(a,8)))[0]
    guard_constants=[f32(0x5a7d50),f32(0x5a7d54)]
    guard_multipliers=[f64(a) for a in (0x5a7d80,0x5a7d58,0x5a7d60,0x5a7d68,0x5a7d70)]+[f32(0x5a7d78)]
    def guard_raw(wanted):
        assert guard_constants==[100.0,2.0**-31]
        raw=int((wanted-0.5)/(guard_constants[0]*guard_constants[1]))
        assert 0<=raw<=0x7fffffff and int(raw*guard_constants[0]*guard_constants[1])+1==wanted
        return raw
    battle=frame+0x1000;damage_ptr=frame+0x800;guardian_ptr=frame+0x804
    cpu.mem_map(frame,size);saved=cpu.context_save()
    pack=lambda x:struct.pack("<I",x&0xffffffff)
    def read(a):return struct.unpack("<I",bytes(cpu.mem_read(a,4)))[0]
    def signed(x):return struct.unpack("<i",pack(x))[0]
    entries={v["start"]:k for k,v in windows.items()}
    old={a:bytes(cpu.mem_read(a,4)) for a in (0x2030410,0x2031a90,0x2031b30)}
    damage_global_initial=f32(0x2031b30)
    reports=[]
    # Pure guard adjustment, and a small material set of ordinary sequence
    # cases. Low raw critical draw, high draw and defender command varied.
    scenarios=[("guard_"+str(roll),"guard",roll,101,0,100,100) for roll in (1,25,26,50,51,70,71,85,86,95,96,100)] if "BATTLE_GuardAdjust" in windows else []
    scenarios += [
        ("ordinary","seq",9999,200,0,100,100),
        ("guarded","seq",9999,200,2,100,100),
        ("critical_candidate","seq",0,200,0,200,100),
        ("dodge_candidate","seq",0,200,0,50,200),
        ("low_attack","seq",9999,10,0,100,100),
    ]
    if follow_hp:
        scenarios += [("hp_"+key,"hp",roll,attack,defcmd,adex,ddex) for key,kind,roll,attack,defcmd,adex,ddex in scenarios if kind=="seq"]
    if follow_tail:
        scenarios += [(key,"tail",9999,200,0,100,100) for key in ("tail_survive","tail_exact","tail_overkill","tail_sleep")]
        scenarios += [("tail_dodge","tail",0,200,0,50,200)]
    if follow_finish:
        scenarios += [("finish_"+k,"tail",9999,200,0,100,100) for k in ("tail_survive","tail_exact","tail_overkill","tail_sleep")]
        scenarios += [("finish_tail_dodge","tail",0,200,0,50,200)]
        scenarios += [(k,"tail",9999,200,0,100,100) for k in
                      ("finish_direct_ultimate","finish_direct_below","finish_accum_ultimate","finish_accum_below")]
        scenarios += [(k,"tail",0,200,0,200,100) for k in ("finish_critical_death_49","finish_critical_death_50","finish_critical_live")]
        scenarios += [("finish_abio_death","tail",9999,200,0,100,100),("finish_guard_live","tail",9999,200,2,100,100)]
    try:
        for key,kind,roll,attack,defcmd,adex,ddex in scenarios:
            finish=key.startswith("finish_");base_key=key.removeprefix("finish_")
            finish_globals={};finish_messages=[];finish_trace=[];finish_flags=[]
            before_hp=500;max_hp=500;before_accum=0
            if finish:
                # Explicit no additional status-attack option and an output
                # buffer initialized for this controlled battle.
                for a in (0x2031b20,0x2030860,0x2031a80):
                    finish_globals[a]=bytes(cpu.mem_read(a,4))
            cpu.context_restore(saved);cpu.mem_write(frame,bytes(size))
            for side in (0,1):
                off=battle+side*372
                for slot in range(10):
                    who=(7 if side==0 else 8) if slot==0 else -1
                    cpu.mem_write(off+172+36*slot,struct.pack("<i8I",who,0,0,0,0xffffffff,0,0,0,0))
            cpu.mem_write(0x2030410,pack(1));cpu.mem_write(0x2031a90,pack(battle))
            outbuf=frame+0x6000
            if finish:
                cpu.mem_write(outbuf,b"PRE|\0"+bytes(1019))
                cpu.mem_write(0x2030860,pack(outbuf+4));cpu.mem_write(0x2031a80,pack(outbuf+1024))
                cpu.mem_write(0x2031b20,pack(-1))
            # Explicit ordinary initialized battle modifier: the mapped PE
            # alone has zero here, not an initialized battle. Match the
            # existing reduced source audit gBattleDamageModyfy=1 fixture.
            cpu.mem_write(0x2031b30,struct.pack("<f",1.0))
            # Numeric field fixture: no gear/ride/status/reaction, neutral
            # elements. Names remain candidate mappings until native reads
            # are compared to exact downstream formulas.
            common={0:3,1:0,2:0,3:1,4:10,5:0,6:0,7:0,8:0,
                    9:0,10:0,11:0,12:0,15:attack,16:100,17:100,
                    18:100,19:attack,20:100,21:adex,22:0,34:0,35:0,36:0,37:0,
                    28:0,38:0,39:0,40:0,41:0,42:0,43:0,44:0,45:0,46:0,47:0,48:0,49:0,50:0,
                    127:0,128:0,131:0,132:0,143:0,144:0,165:0,166:0,167:0,168:0,169:0,189:0,192:-1}
            work={7:dict(common),8:dict(common,**{})}
            work[8].update({2:1,3:defcmd,4:0,15:100,19:100,21:ddex})
            fixed={7:{8:20,10:500,11:0,54:2},8:{8:20,10:500,11:0,54:2}}
            if kind in ("hp","tail"):
                work[7].update({13:500,126:0,145:0});work[8].update({13:500,126:0,145:0})
            if kind=="tail":
                fixed[8][10]={"tail_survive":248,"tail_exact":247,"tail_overkill":100}.get(base_key,500)
                if finish:
                    if base_key in ("direct_ultimate","direct_below"):
                        max_hp=189 if base_key=="direct_ultimate" else 190;fixed[8][10]=max_hp
                    elif base_key in ("accum_ultimate","accum_below"):
                        fixed[8][10]=100;before_accum=473 if base_key=="accum_ultimate" else 472
                    elif base_key.startswith("critical_death_") or base_key=="abio_death":
                        fixed[8][10]=100
                        if base_key=="abio_death":work[8][7]=0x40
                    work[8][13]=max_hp
                before_hp=fixed[8][10]
                fixed[8][43]=7;fixed[7][43]=2
                work[8].update({43:3 if base_key=="tail_sleep" else 0,62:before_accum});work[7][62]=0
                status_sink_old=bytes(cpu.mem_read(0x2030440,1024))
                cpu.mem_write(0x2030440,b"PRE|\0"+bytes(1019))
            cpu.mem_write(damage_ptr,pack(0));cpu.mem_write(guardian_ptr,pack(-1))
            cpu.mem_write(sqrt_pc,bytes.fromhex("dd442404d9fac3")) # fld qword [esp+4]; fsqrt; ret
            cpu.reg_write(UC_X86_REG_ESP,sp);cpu.reg_write(UC_X86_REG_EBP,0);cpu.reg_write(UC_X86_REG_EFLAGS,2)
            if kind=="guard":
                cpu.mem_write(sp,pack(stop)+pack(attack));cpu.reg_write(UC_X86_REG_EAX,attack)
                start=windows["BATTLE_GuardAdjust"]["start"]
            elif kind in ("hp","tail"):
                cpu.mem_write(sp,pack(stop)+pack(0)+pack(0)+pack(10))
                start=windows["BATTLE_Attack"]["start"]
            else:
                cpu.mem_write(sp,pack(stop)+pack(damage_ptr)+pack(guardian_ptr)+pack(0))
                cpu.reg_write(UC_X86_REG_EAX,7);cpu.reg_write(UC_X86_REG_EDX,8)
                start=windows["BATTLE_AttackSeq"]["start"]
            trace=[];calls=[];rng=[];writes=[];boundary=[];returned=False;changed={};damage_returns=[];hp_writes=[];seq_handoff=[];sub_entries=[];sub_returns=[];sub_return_pc=None;seq_return_pc=None;seq_dp=None;seq_gp=None
            count_writes=[];work_writes=[];status_messages=[];tail_join=False
            def reject(m,kind,**kw):
                boundary.append({"kind":kind,**kw});m.emu_stop()
            def hook(m,addr,n,_):
                nonlocal returned,sub_return_pc,seq_return_pc,seq_dp,seq_gp,tail_join
                if addr==stop:returned=True;m.emu_stop();return
                if sqrt_pc<=addr<sqrt_pc+7:return
                if addr in (5449994,5450348,5451283):
                    damage_returns.append({"site":addr,"value":signed(m.reg_read(UC_X86_REG_EAX))})
                if kind in ("hp","tail"):
                    if addr==windows["BATTLE_AttackSeq"]["start"]:
                        stk=m.reg_read(UC_X86_REG_ESP);seq_return_pc=read(stk);seq_dp=read(stk+4);seq_gp=read(stk+8)
                        assert frame<=seq_dp<frame+size-4 and frame<=seq_gp<frame+size-4
                    if addr==seq_return_pc:
                        seq_handoff.append({"site":addr,"damage":signed(read(seq_dp)),"guardian":signed(read(seq_gp)),
                            "ret":signed(m.reg_read(UC_X86_REG_EAX))})
                    if "BATTLE_DamageSub" in windows and addr==windows["BATTLE_DamageSub"]["start"]:
                        stk=m.reg_read(UC_X86_REG_ESP);sub_return_pc=read(stk)
                        sub_entries.append({"site":addr,"stack":[signed(read(stk+4*i)) for i in range(1,6)],
                            "eax":signed(m.reg_read(UC_X86_REG_EAX)),"edx":signed(m.reg_read(UC_X86_REG_EDX))})
                    if addr==sub_return_pc:
                        sub_returns.append({"site":addr,"result":signed(m.reg_read(UC_X86_REG_EAX)),"hp":fixed[8][10]})
                        if kind=="hp":m.emu_stop();return
                    if kind=="tail" and addr==5462736:
                        tail_join=True
                        if not finish:m.emu_stop();return
                    if finish and tail_join and windows["BATTLE_Attack"]["start"]<=addr<windows["BATTLE_Attack"]["end"]:
                        finish_trace.append(addr)
                        if addr in (5462796,5463193,5463681):
                            bp=m.reg_read(UC_X86_REG_EBP)
                            finish_flags.append({"site":addr,"flag":read(bp-0x740),"ultimate":signed(read(bp-0x738)),"damage":signed(read(bp-0x720))})
                if addr in entries:trace.append([entries[addr],addr])
                if any(v["start"]<=addr<v["end"] for v in windows.values()):return
                stk=m.reg_read(UC_X86_REG_ESP);ret=read(stk);site=sites.get(ret)
                if not site or site[0]!=addr:
                    reject(m,"unqualified_code",address=addr,return_site=ret,names=sorted(names.get(addr,())));return
                labels={x.lstrip("_") for x in site[2]};args=[signed(read(stk+4*i)) for i in range(1,6)]
                who,field=args[2:4]
                if "CHAR_getWorkInt" in labels and who in work and field in work[who]:value=work[who][field]
                elif "CHAR_getInt" in labels and args[0] in fixed and args[1] in fixed[args[0]]:value=fixed[args[0]][args[1]]
                elif kind in ("hp","tail") and "CHAR_setInt" in labels and who in fixed and field==10 and ret in (5454357,5454462):
                    hp_writes.append({"site":ret,"actor":who,"before":fixed[who][10],"after":args[4]})
                    fixed[who][10]=args[4];value=1
                elif kind=="tail" and "CHAR_setInt" in labels and who==8 and field==43 and ret==5462599:
                    assert args[4]==fixed[who][43]+1
                    count_writes.append({"site":ret,"actor":who,"field":field,"before":fixed[who][field],"after":args[4]})
                    fixed[who][field]=args[4];value=1
                elif kind=="tail" and "CHAR_setWorkInt" in labels and who==8 and ((field==43 and ret==5462678 and args[4]==0) or (field==62 and ret in (5454676,5454765))):
                    work_writes.append({"site":ret,"actor":who,"field":field,"before":work[who][field],"after":args[4]})
                    work[who][field]=args[4];value=1
                elif finish and "snprintf" in labels and ret in (5462801,5463198,5463686):
                    dst,count,fmt=args[:3]
                    assert count==1024 and frame<=dst<=frame+size-count
                    fmt_raw=bytes(m.mem_read(fmt,96)).split(b"\0")[0].decode("ascii")
                    assert fmt in (0x5a7f0a,0x5a7f15,0x5a7f2a)
                    # Accept only the original fixed integer-format protocol.
                    specs=re.findall(r"%(?:[0-9]+)?[xXd]",fmt_raw)
                    assert "%" not in re.sub(r"%(?:[0-9]+)?[xXd]","",fmt_raw) and 1<=len(specs)<=6,fmt_raw
                    vals=[read(stk+16+4*i) for i in range(len(specs))]
                    payload=(fmt_raw%tuple(vals)).encode("ascii")
                    assert len(payload)<count
                    m.mem_write(dst,payload+b"\0");value=len(payload)
                    finish_messages.append({"site":ret,"format":fmt_raw,"values":vals,"hex":payload.hex()})
                elif finish and "memcpy" in labels and ret in (5463707,5463758):
                    dst,src,count=args[:3]
                    assert outbuf+4<=dst<=outbuf+1024-count and frame<=src<=frame+size-count
                    raw=bytes(m.mem_read(src,count))
                    assert finish_messages and raw.hex()==finish_messages[-1]["hex"]
                    m.mem_write(dst,raw);value=dst
                elif finish and "strlen" in labels and frame<=args[0]<frame+size-1024:
                    raw=bytes(m.mem_read(args[0],1024));assert b"\0" in raw;value=raw.index(b"\0")
                elif kind=="tail" and "sprintf" in labels and ret==5462720:
                    dst,fmt,slot,status=args[:4]
                    fmt_raw=bytes(m.mem_read(fmt,16)).split(b"\0")[0]
                    assert fmt_raw==b"BM|%X|%X|" and slot==10 and status==0 and frame<=dst<frame+size-32
                    payload=("BM|%X|%X|"%(slot,status)).encode("ascii")
                    m.mem_write(dst,payload+b"\0");value=len(payload)
                    status_messages.append({"phase":"format","site":ret,"hex":payload.hex()})
                elif kind=="tail" and "strcat" in labels and ret==5462736:
                    dst,src=args[:2]
                    assert dst==0x2030440 and frame<=src<frame+size-32
                    payload=bytes(m.mem_read(src,32)).split(b"\0")[0]
                    prefix=bytes(m.mem_read(dst,1024)).split(b"\0")[0]
                    assert prefix==b"PRE|" and status_messages[-1]["hex"]==payload.hex()
                    m.mem_write(dst,prefix+payload+b"\0");value=dst
                    status_messages.append({"phase":"append","site":ret,"hex":payload.hex()})
                elif finish and "memset" in labels and ret==5441449 and site[1]=="BATTLE_ItemCrushCheck":
                    dst,val,count=args[:3]
                    assert frame<=dst<=frame+size-count and val==-1 and count==20
                    m.mem_write(dst,b"\xff"*count);value=dst
                elif kind in ("hp","tail") and "memset" in labels:
                    dst,val,count=args[:3]
                    if not (frame<=dst and dst+count<=frame+size and val==0 and (count==511 or (kind=="tail" and ret==5462543 and count==255))):
                        reject(m,"unqualified_memset",site=ret,args=args);return
                    m.mem_write(dst,bytes(count));value=dst
                elif "CHAR_CHECKINDEX" in labels:value=int(who in work)
                elif "CHAR_getFlg" in labels and who in work and field in (1,8):value=int(field==1)
                elif "CHAR_getItemIndex" in labels and (who in work or args[0] in work):value=-1
                elif "ITEM_CHECKINDEX" in labels and args[2]==-1:value=0
                elif "sqrt" in labels:
                    operand=struct.unpack("<d",bytes(m.mem_read(stk+4,8)))[0]
                    assert math.isfinite(operand) and operand>=0
                    calls.append({"site":ret,"function":site[1],"names":site[2],"operand":operand,"fixture":"CPU fsqrt trampoline"})
                    m.reg_write(UC_X86_REG_EIP,sqrt_pc);return
                elif "CHAR_getFunctionPointer" in labels and args[0] in work:value=0
                elif "rand" in labels:
                    # Only raw CRT RNG; native caller computes bounds.
                    if len(rng)>=(24 if finish else 12):reject(m,"random_bound",site=ret);return
                    if kind=="guard":value=guard_raw(roll)
                    elif site[1]=="BATTLE_AttackSeq":
                        # Dodge and critical are distinct native sites.
                        value=0x7fffffff
                        if base_key in ("dodge_candidate","hp_dodge_candidate","tail_dodge") and ret!=5449904:value=0
                        if (key.removeprefix("hp_")=="critical_candidate" or base_key.startswith("critical_")) and ret==5449904:value=0
                        if key.removeprefix("hp_")=="guarded" and ret==5451365:value=guard_raw(71)
                    elif finish and site[1]=="BATTLE_Attack" and ret==5464478:
                        assert base_key.startswith("critical_death_")
                        value=guard_raw(int(base_key.rsplit("_",1)[1]))
                    else:value=0
                    rng.append({"site":ret,"function":site[1],"raw":value})
                else:
                    reject(m,"unqualified_accessor",site=ret,function=site[1],names=site[2],args=args);return
                calls.append({"site":ret,"function":site[1],"names":site[2],"args":args,"value":value})
                m.reg_write(UC_X86_REG_EAX,value&0xffffffff);m.reg_write(UC_X86_REG_ESP,stk+4);m.reg_write(UC_X86_REG_EIP,ret)
            def memwrite(m,access,a,n,v,_):
                if frame<=a and a+n<=frame+size:return
                if a in global_candidates and n in (1,2,4,8):
                    if a not in changed:changed[a]=bytes(m.mem_read(a,n))
                    writes.append([a,n,v]);return
                reject(m,"unqualified_write",address=a,size=n,value=v,pc=m.reg_read(UC_X86_REG_EIP))
            hs=[cpu.hook_add(UC_HOOK_CODE,hook),cpu.hook_add(UC_HOOK_MEM_WRITE,memwrite)]
            error=None
            try:cpu.emu_start(start,0,count=50000)
            except Exception as e:error=type(e).__name__+": "+str(e)
            finally:
                for h in hs:cpu.hook_del(h)
            ret=signed(cpu.reg_read(UC_X86_REG_EAX))
            expected=guard_damage(attack,roll) if kind=="guard" else None
            match=returned and not boundary and error is None and ret==expected if kind=="guard" else False
            reports.append({"key":key,"kind":kind,"raw_control":roll,"result":ret,"returned":returned,
                "expected_guard":expected,"guard_matched":match,"damage":signed(read(damage_ptr)),
                "guardian":signed(read(guardian_ptr)),"entries":trace,"calls":calls,"damage_returns":damage_returns,
                "rng":rng,"global_writes":writes,"boundary":boundary,"error":error,
                "end_pc":cpu.reg_read(UC_X86_REG_EIP)})
            if kind in ("hp","tail"):reports[-1].update(hp_writes=hp_writes,hp_after={str(a):fixed[a][10] for a in fixed},seq_handoff=seq_handoff,sub_entries=sub_entries,sub_returns=sub_returns)
            if kind=="tail":
                reports[-1].update(tail_join=tail_join,count_writes=count_writes,work_writes=work_writes,
                    status_messages=status_messages,sleep_after=work[8][43],damage_count_after=fixed[8][43],
                    status_sink_hex=bytes(cpu.mem_read(0x2030440,1024)).split(b"\0")[0].hex())
                cpu.mem_write(0x2030440,status_sink_old)
            if finish:
                expected_ult=resolve_battle_ultimate_damage(BattleUltimateDamageInputs(
                    damage_for_threshold=seq_handoff[0]["damage"] if seq_handoff else 0,
                    hp_damage_applied=seq_handoff[0]["damage"] if seq_handoff else 0,
                    target_hp_before=before_hp,target_max_hp=max_hp,accumulated_overkill_before=before_accum))
                reports[-1].update(finish=True,finish_trace=finish_trace,finish_flags=finish_flags,
                    finish_messages=finish_messages,output_hex=bytes(cpu.mem_read(outbuf,1024)).split(b"\0")[0].hex(),
                    target_before=before_hp,target_max=max_hp,accumulated_before=before_accum,accumulated_after=work[8][62],
                    expected_ultimate=expected_ult.ultimate_kind,expected_accum=expected_ult.accumulated_overkill_after,
                    ultimate_matched=bool(sub_returns and sub_returns[0]["result"]==expected_ult.ultimate_kind and
                                          work[8][62]==expected_ult.accumulated_overkill_after),
                    battle_record_flag=read(battle+372+0xb8))
            for a,b in changed.items():cpu.mem_write(a,b)
            for a,b in finish_globals.items():cpu.mem_write(a,b)
    finally:
        cpu.context_restore(saved)
        for a,b in old.items():cpu.mem_write(a,b)
        cpu.mem_unmap(frame,size)
    return {"schema":"stoneage.pet.recovered25.native_attack_seq.r8" if follow_finish else "stoneage.pet.recovered25.native_attack_seq.r6" if follow_tail else "stoneage.pet.recovered25.native_attack_seq.r5" if follow_hp else "stoneage.pet.recovered25.native_attack_seq.r4","source":receipt,"windows":windows,"symbol_inventory":symbol_inventory,
        "guard_constants":guard_constants,"guard_multipliers":guard_multipliers,
        "raw_rng_domain":[0,0x7fffffff],"damage_global_initial":damage_global_initial,
        "controlled_damage_modifier":1.0,
        "cases":reports,"guard_matches":sum(v["guard_matched"] for v in reports),
        "seq_returns":sum(v["kind"]=="seq" and v["returned"] and not v["boundary"] and not v["error"] for v in reports),
        "scope":"Native bodies with explicit numeric character fields and raw CRT RNG. Guard direct and AttackSeq diagnostic paths; no full battle.",
        "official_closures":0,"npc_locked":True}
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--work",type=Path,required=True);p.add_argument("--follow-hp",action="store_true");p.add_argument("--follow-tail",action="store_true");p.add_argument("--follow-finish",action="store_true");a=p.parse_args()
    print(json.dumps(derive(a.work,follow_hp=a.follow_hp,follow_tail=a.follow_tail,follow_finish=a.follow_finish),sort_keys=True))
