"""Original target validation and retargeting; controlled character accessors.
No attack damage or unrestricted original battle execution is claimed.
"""
import argparse,hashlib,json,struct
from pathlib import Path
from tools.pet_recovered25_native_skill_loader import derive as load

def continuation(cpu,obs,window,skills,records,ptr,stride,*,follow_attack=False):
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
    from unicorn.x86_const import UC_X86_REG_ESP,UC_X86_REG_EBP,UC_X86_REG_EIP,UC_X86_REG_EAX,UC_X86_REG_EFLAGS,UC_X86_REG_EDI,UC_X86_REG_EDX
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    windows={};sites={}
    for name in ("_BATTLE_TargetAdjust","_BATTLE_TargetCheck","_BATTLE_DefaultAttacker","_BATTLE_No2Index"):
        lo,hi=window(name);raw=bytes(cpu.mem_read(lo,hi-lo))
        ins=list(cs.disasm(raw,lo))
        windows[name]={"start":lo,"end":hi,"sha256":hashlib.sha256(raw).hexdigest(),
            "instructions":[[q.address,q.mnemonic,q.op_str] for q in ins]}
        for q in ins:
            if q.mnemonic=="call" and q.operands[0].type==X86_OP_IMM:
                t=q.operands[0].imm
                sites[q.address+q.size]=(t,name,sorted(obs.names.get(t,())))
    assert windows["_BATTLE_TargetAdjust"]["start"]==0x522aa0
    assert windows["_BATTLE_TargetCheck"]["start"]==0x518440
    assert windows["_BATTLE_No2Index"]["start"]==0x517760
    # Actual caller's target-adjust return and downstream action call.
    clo,chi=window("_BATTLE_Command")
    cbody=bytes(cpu.mem_read(clo,chi-clo))
    assert hashlib.sha256(cbody).hexdigest()=="635e78643b3bf600cfdf587416f17dc2e3f90b3b736e7826ac64e49ce35c809c"
    cseq=list(cs.disasm(cbody,clo));ci={q.address:q for q in cseq}
    for a,t in ((5408909,0x522aa0),(5409394,0x535720)):
        assert ci[a].mnemonic=="call" and ci[a].operands[0].imm==t
    attack_lo,attack_hi=window("_BATTLE_Attack")
    assert attack_lo==0x535720
    attack_code=bytes(cpu.mem_read(attack_lo,attack_hi-attack_lo))
    attack_ins=list(cs.disasm(attack_code,attack_lo))
    def describe(q):
        return {"address":q.address,"mnemonic":q.mnemonic,"operands":q.op_str,
            "names":sorted(obs.names.get(q.operands[0].imm,())) if q.mnemonic=="call" and q.operands[0].type==X86_OP_IMM else []}
    attack_inventory=[describe(q) for q in attack_ins[:120]]
    attack_pc={q.address:q for q in attack_ins}
    attack_seq_lo,_=window("_BATTLE_AttackSeq")
    assert attack_seq_lo==0x532730
    extended_sites={}
    for q in cseq+attack_ins:
        if q.mnemonic=="call" and q.operands[0].type==X86_OP_IMM:
            t=q.operands[0].imm
            extended_sites[q.address+q.size]=(t,"caller" if clo<=q.address<chi else "attack",sorted(obs.names.get(t,())))
    caller_context=[describe(q) for q in cseq if 5408880<=q.address<=5409415]
    frame=0x6f200000;size=0x10000;sp=frame+0xe000;battle=frame+0x1000;stop_pc=frame+0xf000
    assert all(e<frame or a>=frame+size for a,e,_ in cpu.mem_regions())
    cpu.mem_map(frame,size);saved=cpu.context_save()
    old={a:bytes(cpu.mem_read(a,4)) for a in (0x2030410,0x2031a90,0x2030420,0x2030860,0x2031a80,0x6bf3b0)}
    outbuf=frame+0x4000;outcursor=outbuf+4
    pack=lambda x:struct.pack("<I",x&0xffffffff)
    def read(a):return struct.unpack("<I",bytes(cpu.mem_read(a,4)))[0]
    def signed(v):return struct.unpack("<i",pack(v))[0]
    scenarios=[
        ("valid",0,100,3,0,1,True,0),
        ("dead_hp",0,0,3,0,1,True,5),
        ("dead_flag",0,100,3,1,1,True,5),
        ("mode_none",0,100,0,0,1,True,5),
        ("rescue",0,100,5,0,1,True,5),
        ("not_attackable",0,100,3,0,0,True,5),
        ("empty",2,100,3,0,1,True,0),
        ("negative",-1,100,3,0,1,True,0),
        ("past_end",20,100,3,0,1,True,0),
        ("no_target",0,0,3,0,1,False,-1),
        ("self",10,100,3,0,1,True,10),
    ]
    results=[];caller_cases=[];attack_caller_cases=[];attack_direct_cases=[]
    try:
        for side in (0,1):
            for key,wanted,hp,mode,dead,attackable,second,expected in scenarios:
                caller_probe=key in ("valid","dead_hp","empty","no_target","self")
                # side-relative slots; -1 and 20 remain invalid absolute IDs.
                opp=(1-side)*10;own=side*10
                translate=lambda v:opp+v if 0<=v<10 else own if v==10 else v
                target=translate(wanted);expected=translate(expected)
                cpu.context_restore(saved);cpu.mem_write(frame,bytes(size))
                for s in (0,1):
                    off=battle+s*372
                    cpu.mem_write(off+160,struct.pack("<II",1 if s==side else 0,0))
                    for slot in range(10):
                        who=7 if s==side and slot==0 else 8 if s!=side and slot==0 else 9 if s!=side and slot==5 and second else -1
                        cpu.mem_write(off+172+36*slot,struct.pack("<i8I",who,*([0]*8)))
                cpu.mem_write(0x2030410,pack(1));cpu.mem_write(0x2031a90,pack(battle))
                chars={7:{"hp":100,"mode":3,"dead":0,"attackable":1},8:{"hp":hp,"mode":mode,"dead":dead,"attackable":attackable}}
                if second:chars[9]={"hp":100,"mode":3,"dead":0,"attackable":1}
                work={7:{0:3,4:target},8:{0:mode},9:{0:3}}
                cpu.mem_write(sp,struct.pack("<4I",stop_pc,0,7,side))
                cpu.reg_write(UC_X86_REG_ESP,sp);cpu.reg_write(UC_X86_REG_EBP,0);cpu.reg_write(UC_X86_REG_EFLAGS,2)
                calls=[];writes=[];rng=[];trace=[];bound=[];returned=False
                def reject(m,kind,**kw):
                    bound.append({"kind":kind,**kw});m.emu_stop()
                phase="direct";caller_trace=[];caller_stop=[];returned_to_caller=False
                attack_entries=[];attack_seq=[];output=[];global_writes=[];extra_writes=[]
                def hook(m,addr,n,_):
                    nonlocal returned,returned_to_caller
                    if addr==stop_pc:returned=True;m.emu_stop();return
                    trace.append(addr)
                    if phase in ("caller","attack_caller") and clo<=addr<chi:
                        caller_trace.append(addr)
                        if addr==5408914:returned_to_caller=True
                        q=ci.get(addr)
                        if q is None:reject(m,"unqualified_caller_pc",address=addr);return
                        if q.mnemonic=="call":
                            if q.operands[0].type!=X86_OP_IMM:
                                caller_stop.append({"kind":"indirect_call","site":addr});m.emu_stop();return
                            t=q.operands[0].imm
                            if addr==5408909 and t==0x522aa0:return
                            if phase=="attack_caller":
                                labels={x.lstrip("_") for x in obs.names.get(t,())}
                                if addr==5409394 and t==attack_lo:return
                                if "CHAR_getWorkInt" in labels or "CHAR_setWorkInt" in labels:return
                                if addr==5409103 and "sprintf" in labels:return
                                if addr==5409187 and "memcpy" in labels:return
                            stk=m.reg_read(UC_X86_REG_ESP)
                            caller_stop.append({"kind":"next_call","site":addr,"target":t,
                                "names":sorted(obs.names.get(t,())),"args":[signed(read(stk+i*4)) for i in range(3)]})
                            m.emu_stop();return
                        if q.mnemonic.startswith("ret") or len(caller_trace)>200:
                            caller_stop.append({"kind":"caller_bound","site":addr});m.emu_stop()
                        return
                    if phase in ("attack_caller","attack_direct") and attack_lo<=addr<attack_hi:
                        if addr==attack_lo:
                            stk=m.reg_read(UC_X86_REG_ESP)
                            attack_entries.append({"args":[signed(read(stk+i*4)) for i in (1,2,3)],"return_site":read(stk)})
                        q=attack_pc.get(addr)
                        if q is None:reject(m,"unqualified_attack_pc",address=addr);return
                        if q.mnemonic=="call" and q.operands[0].type==X86_OP_IMM and q.operands[0].imm==attack_seq_lo:
                            stk=m.reg_read(UC_X86_REG_ESP);dp,gp=read(stk),read(stk+4)
                            assert frame<=dp<frame+size-4 and frame<=gp<frame+size-4
                            attack_seq.append({"site":addr,"attacker":signed(m.reg_read(UC_X86_REG_EAX)),
                                "defender":signed(m.reg_read(UC_X86_REG_EDX)),"damage_before":signed(read(dp)),
                                "guardian_before":signed(read(gp)),"option":signed(read(stk+8))})
                            m.emu_stop();return
                        return
                    if any(w["start"]<=addr<w["end"] for w in windows.values()):return
                    stk=m.reg_read(UC_X86_REG_ESP);ret=read(stk);site=sites.get(ret)
                    if site is None and phase in ("attack_caller","attack_direct"):site=extended_sites.get(ret)
                    if not site or site[0]!=addr:
                        reject(m,"unqualified_code",address=addr,return_site=ret,names=sorted(obs.names.get(addr,())));return
                    labels={v.lstrip("_") for v in site[2]}
                    args=[signed(read(stk+i*4)) for i in range(1,6)]
                    actor,field=args[2:4]
                    if "CHAR_CHECKINDEX" in labels:value=int(actor in chars)
                    elif "CHAR_getWorkInt" in labels and actor in chars and field in work[actor]:value=work[actor][field]
                    elif "CHAR_setWorkInt" in labels and actor==7 and field==4:
                        value=1;work[7][4]=args[4];writes.append([field,args[4],ret])
                    elif phase=="attack_caller" and "CHAR_setWorkInt" in labels and actor==7 and field==3 and args[4]==1:
                        value=1;work[7][3]=1;extra_writes.append([field,1,ret])
                    elif phase in ("attack_caller","attack_direct") and "memset" in labels and ret==5461853:
                        dst,val,count=args[:3]
                        assert frame<=dst and dst+count<=frame+size and val==0 and count==511
                        m.mem_write(dst,bytes(count));value=dst
                    elif phase=="attack_caller" and "sprintf" in labels and ret==5409108:
                        dst,fmt,slot=args[:3]
                        rawfmt=bytes(m.mem_read(fmt,8))
                        assert rawfmt==b"BH|a%X|\0" and slot==own and frame<=dst<frame+size-16
                        payload=("BH|a%X|"%slot).encode("ascii")
                        m.mem_write(dst,payload+b"\0");value=len(payload)
                        output.append({"phase":"format","site":ret,"payload_hex":payload.hex()})
                    elif phase=="attack_caller" and "memcpy" in labels and ret==5409192:
                        dst,src,count=args[:3]
                        assert dst==outcursor and read(0x2030860)==outcursor and frame<=src<src+count<=frame+size
                        payload=bytes(m.mem_read(src,count))
                        assert output and payload.hex()==output[-1]["payload_hex"]
                        m.mem_write(dst,payload);value=dst
                        output.append({"phase":"copy","site":ret,"payload_hex":payload.hex()})
                    elif "CHAR_getInt" in labels and args[0] in chars and args[1]==10:value=chars[args[0]]["hp"]
                    elif "CHAR_getFlg" in labels and actor in chars and field in (1,8):value=chars[actor]["attackable" if field==1 else "dead"]
                    elif "rand" in labels:
                        if len(rng)>=1:reject(m,"extra_random_draw",site=ret);return
                        value=0;rng.append({"site":ret,"raw":value})
                    else:
                        reject(m,"unqualified_accessor",site=ret,names=site[2],args=args);return
                    calls.append({"site":ret,"names":site[2],"args":args,"value":value})
                    m.reg_write(UC_X86_REG_EAX,value&0xffffffff);m.reg_write(UC_X86_REG_ESP,stk+4);m.reg_write(UC_X86_REG_EIP,ret)
                def memwrite(m,access,a,n,v,_):
                    if phase in ("attack_caller","attack_direct") and a==0x6bf3b0 and n==4 and v==0:
                        global_writes.append([a,n,v]);return
                    if phase=="attack_caller" and a==0x2030860 and n==4:
                        assert output and v==outcursor+len(bytes.fromhex(output[-1]["payload_hex"]))
                        global_writes.append([a,n,v]);return
                    if not frame<=a or a+n>frame+size:
                        reject(m,"unqualified_write",address=a,size=n,value=v)
                hooks=[cpu.hook_add(UC_HOOK_CODE,hook),cpu.hook_add(UC_HOOK_MEM_WRITE,memwrite)]
                error=None
                try:cpu.emu_start(windows["_BATTLE_TargetAdjust"]["start"],0,count=20000)
                except Exception as e:error=type(e).__name__+": "+str(e)
                finally:
                    for h in hooks:cpu.hook_del(h)
                result=signed(cpu.reg_read(UC_X86_REG_EAX))
                match=returned and not bound and error is None and result==expected and work[7][4]==expected and len(writes)==1
                results.append({"key":key,"side":side,"prior_target":target,"expected_target":expected,"result":result,
                    "returned":returned,"work_target":work[7][4],"writes":writes,"rng":rng,"calls":calls,"trace":trace,
                    "boundary":bound,"error":error,"matched":match})
                if not match or not caller_probe:continue
                cpu.context_restore(saved);cpu.mem_write(sp-0x2000,bytes(0x2000))
                bp=frame+0xd000;caller_sp=frame+0x9000
                for off,val in ((0xc24,side),(0xbe8,7),(0xbd4,0),(0xbec,own)):
                    cpu.mem_write(bp-off,pack(val))
                cpu.reg_write(UC_X86_REG_EBP,bp);cpu.reg_write(UC_X86_REG_ESP,caller_sp)
                cpu.reg_write(UC_X86_REG_EFLAGS,2);work[7][4]=target
                calls=[];writes=[];rng=[];trace=[];bound=[];returned=False;phase="caller"
                hooks=[cpu.hook_add(UC_HOOK_CODE,hook),cpu.hook_add(UC_HOOK_MEM_WRITE,memwrite)]
                error=None
                try:cpu.emu_start(5408880,0,count=20000)
                except Exception as e:error=type(e).__name__+": "+str(e)
                finally:
                    for h in hooks:cpu.hook_del(h)
                caller_cases.append({"key":key,"side":side,"expected":expected,
                    "returned_to_caller":returned_to_caller,"target_field":work[7][4],
                    "target_local":signed(read(bp-0xd3c)),"writes":writes,"rng":rng,
                    "trace":caller_trace,"boundary":bound,"next_boundary":caller_stop,"error":error,
                    "handoff_matches":returned_to_caller and not bound and error is None and
                        work[7][4]==expected and signed(read(bp-0xd3c))==expected})
                if not follow_attack:continue
                def reset_extended(newphase):
                    nonlocal phase,calls,writes,rng,trace,bound,returned,caller_trace,caller_stop,returned_to_caller
                    nonlocal attack_entries,attack_seq,output,global_writes,extra_writes
                    cpu.context_restore(saved);cpu.mem_write(frame+0x5000,bytes(0xa000))
                    cpu.mem_write(outbuf,b"PRE|\0"+bytes(512))
                    cpu.mem_write(0x2030860,pack(outcursor));cpu.mem_write(0x2031a80,pack(outbuf+0x400))
                    cpu.mem_write(0x2030420,pack(0));cpu.mem_write(0x6bf3b0,pack(123))
                    phase=newphase;calls=[];writes=[];rng=[];trace=[];bound=[];returned=False
                    caller_trace=[];caller_stop=[];returned_to_caller=False
                    attack_entries=[];attack_seq=[];output=[];global_writes=[];extra_writes=[]
                    work[7].update({0:3,3:1,4:target,126:0,145:0,192:-1})
                    for a in chars:work[a].update({38:0,39:0,40:0})
                def execute(start):
                    hs=[cpu.hook_add(UC_HOOK_CODE,hook),cpu.hook_add(UC_HOOK_MEM_WRITE,memwrite)]
                    error=None
                    try:cpu.emu_start(start,0,count=20000)
                    except Exception as e:error=type(e).__name__+": "+str(e)
                    finally:
                        for h in hs:cpu.hook_del(h)
                    return error
                if key in ("valid","dead_hp","empty"):
                    reset_extended("attack_caller")
                    # Explicit ordinary, non-bow, ready-to-attack fixture.
                    # c28=1 is controlled prior attack_flg, not evidence
                    # that earlier target-list setup executed.
                    for off,val in ((0xc24,side),(0xbe8,7),(0xbd4,0),(0xbec,own),(0xc28,1)):
                        cpu.mem_write(bp-off,pack(val))
                    cpu.reg_write(UC_X86_REG_EBP,bp);cpu.reg_write(UC_X86_REG_ESP,caller_sp)
                    cpu.reg_write(UC_X86_REG_EDI,1);cpu.reg_write(UC_X86_REG_EFLAGS,2)
                    error=execute(5408880)
                    defender=9 if key=="dead_hp" else 8
                    want_seq={"site":5462202,"attacker":7,"defender":defender,
                              "damage_before":0,"guardian_before":-1,"option":0}
                    payload=("BH|a%X|"%own).encode("ascii")
                    matches=(returned_to_caller and not bound and not caller_stop and error is None and
                        work[7][4]==expected and signed(read(bp-0xd3c))==expected and len(writes)==1 and
                        attack_entries==[{"args":[0,own,expected],"return_site":5409399}] and
                        attack_seq==[want_seq] and bytes(cpu.mem_read(outbuf,4+len(payload)+1))==b"PRE|"+payload+b"\0" and
                        read(0x2030860)==outcursor+len(payload))
                    attack_caller_cases.append({"key":key,"side":side,"expected_target":expected,
                        "work_target":work[7][4],"target_local":signed(read(bp-0xd3c)),"writes":writes,"rng":rng,
                        "attack_entries":attack_entries,"attack_seq":attack_seq,"output":output,
                        "global_writes":global_writes,"extra_writes":extra_writes,"calls":calls,
                        "trace":trace,"boundary":bound,"next_boundary":caller_stop,"error":error,"matched":matches})
                direct_variants=[]
                if key=="valid":direct_variants=[("live",own,target,100),("dead_actor",own,target,0),("empty_actor",own+2,target,100)]
                elif key in ("dead_hp","empty"):direct_variants=[(key,own,target,100)]
                elif key=="no_target":direct_variants=[("negative_target",own,-1,100),("past_end_target",own,20,100)]
                for label,attack_slot,def_slot,actor_hp in direct_variants:
                    reset_extended("attack_direct");chars[7]["hp"]=actor_hp
                    cpu.mem_write(sp,struct.pack("<4I",stop_pc,0,attack_slot,def_slot&0xffffffff))
                    cpu.reg_write(UC_X86_REG_ESP,sp);cpu.reg_write(UC_X86_REG_EBP,0);cpu.reg_write(UC_X86_REG_EFLAGS,2)
                    error=execute(attack_lo)
                    enters=label=="live"
                    want_seq={"site":5462202,"attacker":7,"defender":8,
                              "damage_before":0,"guardian_before":-1,"option":0}
                    matches=(not bound and error is None and attack_entries==[{"args":[0,attack_slot,def_slot],"return_site":stop_pc}] and
                        ((attack_seq==[want_seq] and not returned) if enters else
                         (not attack_seq and returned and signed(cpu.reg_read(UC_X86_REG_EAX))==0)))
                    attack_direct_cases.append({"key":label,"side":side,"attacker_slot":attack_slot,"target_slot":def_slot,
                        "actor_hp":actor_hp,"target_hp":hp,"returned":returned,"eax":signed(cpu.reg_read(UC_X86_REG_EAX)),
                        "attack_entries":attack_entries,"attack_seq":attack_seq,"global_writes":global_writes,
                        "calls":calls,"trace":trace,"boundary":bound,"error":error,"matched":matches})
                    chars[7]["hp"]=100
    finally:
        cpu.context_restore(saved)
        for a,b in old.items():cpu.mem_write(a,b)
        cpu.mem_unmap(frame,size)
    report={"schema":"stoneage.pet.recovered25.native_target_adjust.r2","windows":windows,
        "caller_cases":caller_cases,"caller_context":caller_context,
        "attack_prefix":{"start":attack_lo,"end":attack_hi,"sha256":hashlib.sha256(attack_code).hexdigest(),"instructions":attack_inventory},
        "cases":results,"matches":sum(v["matched"] for v in results),"scope":"Actual original target adjust/check/default and index lookup with controlled actor getters, setter and raw RNG; not damage or full round.",
        "official_closures":0,"npc_locked":True}
    if follow_attack:
        report.update(schema="stoneage.pet.recovered25.native_target_adjust.r3",attack_caller_cases=attack_caller_cases,
            attack_direct_cases=attack_direct_cases,attack_caller_matches=sum(v["matched"] for v in attack_caller_cases),
            attack_direct_matches=sum(v["matched"] for v in attack_direct_cases),
            attack_scope="Actual native caller with controlled prior nonbow/attack_flg; target adjust and actual attack entry through AttackSeq boundary or early rejection. No AttackSeq/damage body execution.")
    return report
def derive(archive,exe,data,setup):
    return load(archive,exe,data,setup,continuation=continuation)

def derive_exact_member(work,*,follow_attack=False):
    # These target helpers do not access the skill table.  Keep the full
    # loader path unchanged, and give this exact-member execution its own
    # narrower provenance. Do not claim a new PETSKILL loader replay.
    from collections import defaultdict
    from types import SimpleNamespace
    from unicorn import Uc,UC_ARCH_X86,UC_MODE_32
    from unicorn.x86_const import UC_X86_REG_FPCW
    from tools.pet_recovered25_exact_member_recovery import acquire
    from tools.pet_recovered25_wild_birth_preflight import code_symbols
    from tools.pet_recovered25_wild_birth_replay import map_image
    exe,receipt=acquire(work)
    raw=exe.read_bytes()
    names=defaultdict(set);byname=defaultdict(set);starts=defaultdict(set);secs={}
    for n,a,k,st,sec in code_symbols(raw):
        names[a].add(n);byname[n].add(a);secs[a]=sec
        if n.startswith("_") and (k&32 or st in (2,3)):starts[sec].add(a)
    def window(n):
        a,=byname[n];b=min(x for x in starts[secs[a]] if x>a)
        assert 0<b-a<=65536
        return a,b
    cpu=Uc(UC_ARCH_X86,UC_MODE_32);map_image(cpu,raw)
    cpu.reg_write(UC_X86_REG_FPCW,0x037f)
    return {"schema":"stoneage.pet.recovered25.target_adjust_exact_member.r1",
        "exe_sha256":hashlib.sha256(raw).hexdigest(),"source_acquisition":receipt,
        "skill_loader_executed_this_run":False,"full_archive_verified_this_run":False,
        "continuation":continuation(cpu,SimpleNamespace(names=names),window,None,None,None,None,follow_attack=follow_attack),
        "official_closures":0,"npc_locked":True}
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for k in ("archive","exe","data","setup","exact-member-work"):p.add_argument("--"+k,type=Path)
    p.add_argument("--follow-attack",action="store_true")
    a=p.parse_args()
    if a.exact_member_work is not None:
        assert all(getattr(a,k) is None for k in ("archive","exe","data","setup"))
        report=derive_exact_member(a.exact_member_work,follow_attack=a.follow_attack)
    else:
        assert not a.follow_attack and all(getattr(a,k) is not None for k in ("archive","exe","data","setup"))
        report=derive(a.archive,a.exe,a.data,a.setup)
    print(json.dumps(report,sort_keys=True))
