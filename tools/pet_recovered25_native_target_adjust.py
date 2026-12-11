"""Original target validation and retargeting; controlled character accessors.
No attack damage or unrestricted original battle execution is claimed.
"""
import argparse,hashlib,json,struct
from pathlib import Path
from tools.pet_recovered25_native_skill_loader import derive as load

def continuation(cpu,obs,window,skills,records,ptr,stride):
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
    from unicorn.x86_const import UC_X86_REG_ESP,UC_X86_REG_EBP,UC_X86_REG_EIP,UC_X86_REG_EAX,UC_X86_REG_EFLAGS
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
    caller_context=[describe(q) for q in cseq if 5408880<=q.address<=5409415]
    frame=0x6f200000;size=0x10000;sp=frame+0xe000;battle=frame+0x1000;stop_pc=frame+0xf000
    assert all(e<frame or a>=frame+size for a,e,_ in cpu.mem_regions())
    cpu.mem_map(frame,size);saved=cpu.context_save()
    old={a:bytes(cpu.mem_read(a,4)) for a in (0x2030410,0x2031a90)}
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
    results=[];caller_cases=[]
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
                def hook(m,addr,n,_):
                    nonlocal returned,returned_to_caller
                    if addr==stop_pc:returned=True;m.emu_stop();return
                    trace.append(addr)
                    if phase=="caller" and clo<=addr<chi:
                        caller_trace.append(addr)
                        if addr==5408914:returned_to_caller=True
                        q=ci.get(addr)
                        if q is None:reject(m,"unqualified_caller_pc",address=addr);return
                        if q.mnemonic=="call":
                            if q.operands[0].type!=X86_OP_IMM:
                                caller_stop.append({"kind":"indirect_call","site":addr});m.emu_stop();return
                            t=q.operands[0].imm
                            if addr==5408909 and t==0x522aa0:return
                            stk=m.reg_read(UC_X86_REG_ESP)
                            caller_stop.append({"kind":"next_call","site":addr,"target":t,
                                "names":sorted(obs.names.get(t,())),"args":[signed(read(stk+i*4)) for i in range(3)]})
                            m.emu_stop();return
                        if q.mnemonic.startswith("ret") or len(caller_trace)>200:
                            caller_stop.append({"kind":"caller_bound","site":addr});m.emu_stop()
                        return
                    if any(w["start"]<=addr<w["end"] for w in windows.values()):return
                    stk=m.reg_read(UC_X86_REG_ESP);ret=read(stk);site=sites.get(ret)
                    if not site or site[0]!=addr:
                        reject(m,"unqualified_code",address=addr,return_site=ret,names=sorted(obs.names.get(addr,())));return
                    labels={v.lstrip("_") for v in site[2]}
                    args=[signed(read(stk+i*4)) for i in range(1,6)]
                    actor,field=args[2:4]
                    if "CHAR_CHECKINDEX" in labels:value=int(actor in chars)
                    elif "CHAR_getWorkInt" in labels and actor in chars and field in work[actor]:value=work[actor][field]
                    elif "CHAR_setWorkInt" in labels and actor==7 and field==4:
                        value=1;work[7][4]=args[4];writes.append([field,args[4],ret])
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
    finally:
        cpu.context_restore(saved)
        for a,b in old.items():cpu.mem_write(a,b)
        cpu.mem_unmap(frame,size)
    return {"schema":"stoneage.pet.recovered25.native_target_adjust.r2","windows":windows,
        "caller_cases":caller_cases,"caller_context":caller_context,
        "attack_prefix":{"start":attack_lo,"end":attack_hi,"sha256":hashlib.sha256(attack_code).hexdigest(),"instructions":attack_inventory},
        "cases":results,"matches":sum(v["matched"] for v in results),"scope":"Actual original target adjust/check/default and index lookup with controlled actor getters, setter and raw RNG; not damage or full round.",
        "official_closures":0,"npc_locked":True}
def derive(archive,exe,data,setup):
    return load(archive,exe,data,setup,continuation=continuation)

def derive_exact_member(work):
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
        "continuation":continuation(cpu,SimpleNamespace(names=names),window,None,None,None,None),
        "official_closures":0,"npc_locked":True}
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for k in ("archive","exe","data","setup","exact-member-work"):p.add_argument("--"+k,type=Path)
    a=p.parse_args()
    if a.exact_member_work is not None:
        assert all(getattr(a,k) is None for k in ("archive","exe","data","setup"))
        report=derive_exact_member(a.exact_member_work)
    else:
        assert all(getattr(a,k) is not None for k in ("archive","exe","data","setup"))
        report=derive(a.archive,a.exe,a.data,a.setup)
    print(json.dumps(report,sort_keys=True))
