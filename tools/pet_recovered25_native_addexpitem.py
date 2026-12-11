"""Exact recovered25 AddExpItem body: discover and execute bounded controls.

Do not substitute descendant source, infer undocumented field names, or
stub a reward/penalty result. Stop at any unqualified call or write.
"""
import argparse, hashlib, json, struct
from collections import defaultdict
from pathlib import Path
from tools.pet_recovered25_exact_member_recovery import acquire
from tools.pet_recovered25_wild_birth_preflight import code_symbols
from tools.pet_recovered25_wild_birth_replay import map_image

def derive(workdir, *, extended=False, cached=None):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
    from unicorn.x86_const import (UC_X86_REG_EAX, UC_X86_REG_EBP, UC_X86_REG_ESP,
        UC_X86_REG_EIP, UC_X86_REG_EFLAGS, UC_X86_REG_FPCW)
    exe,source=cached if cached is not None else acquire(workdir);raw=exe.read_bytes()
    sha=hashlib.sha256(raw).hexdigest()
    prior=json.loads(Path("evidence/source-screen/recovered25-native-ordinary-caller-r2.json").read_bytes())
    assert sha=="d5b08dbcbf9e8736ba8598e38e5901f123d2bff544a9cae53a9ff88ce1971e00"
    assert prior["gate_matches"]==14 and prior["profit_call"]["target"]==5381872
    names=defaultdict(set);byname=defaultdict(set);starts=defaultdict(set);secs={}
    for n,a,k,st,sec in code_symbols(raw):
        names[a].add(n.lstrip("_"));byname[n.lstrip("_")].add(a);secs[a]=sec
        if n.startswith("_") and (k&32 or st in (2,3)):starts[sec].add(a)
    cpu=Uc(UC_ARCH_X86,UC_MODE_32);map_image(cpu,raw)
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    windows={};sites={}
    requested=("BATTLE_AddExpItem","BATTLE_No2Index","BATTLE_Index2No",
               "BATTLE_AddProfit","BATTLE_UltimateExtra","BATTLE_NormalDeadExtra",
               "BATTLE_PetDefaultExit")
    if extended:requested+=("Pet_Check_Die","BATTLE_getRidePet","CHAR_setMaxExp")
    for label in requested:
        addrs=byname[label]
        if len(addrs)!=1:continue
        a,=addrs;b=min(v for v in starts[secs[a]] if v>a)
        assert 0<b-a<=65536
        body=bytes(cpu.mem_read(a,b-a));ins=list(cs.disasm(body,a))
        assert ins and ins[-1].address+ins[-1].size==b
        calls=[];details=[]
        for i,q in enumerate(ins):
            if q.mnemonic!="call" or q.operands[0].type!=X86_OP_IMM:continue
            target=q.operands[0].imm;labels=sorted(names[target])
            call={"site":q.address,"return":q.address+q.size,"target":target,"names":labels}
            calls.append(call);sites[call["return"]]=(label,call)
            if label=="BATTLE_AddExpItem":
                details.append({"call":call,"before":[[v.address,v.mnemonic,v.op_str] for v in ins[max(0,i-7):i]],
                                "after":[[v.address,v.mnemonic,v.op_str] for v in ins[i+1:i+5]]})
        windows[label]={"start":a,"end":b,"sha256":hashlib.sha256(body).hexdigest(),
                        "calls":calls,"call_windows":details,
                        "prefix":[[v.address,v.mnemonic,v.op_str] for v in ins[:70]] if label=="BATTLE_AddExpItem" else []}
    assert windows["BATTLE_AddExpItem"]["start"]==5381872
    execute=("BATTLE_AddExpItem","BATTLE_No2Index","BATTLE_Index2No")
    if extended:execute+=("Pet_Check_Die","BATTLE_getRidePet","CHAR_setMaxExp")
    assert all(v in windows for v in execute)
    FIX=0x26000000;SIZE=0x40000;SP=FIX+0x30000;STOP=FIX+0x100;BATTLE=FIX+0x1000;LIST=FIX+0x10000
    cpu.mem_map(FIX,SIZE);cpu.reg_write(UC_X86_REG_FPCW,0x037f);saved=cpu.context_save()
    pack=lambda n:struct.pack("<I",n&0xffffffff)
    def read(a):return struct.unpack("<I",bytes(cpu.mem_read(a,4)))[0]
    def signed(v):return struct.unpack("<i",pack(v))[0]
    def put(a,v):cpu.mem_write(a,pack(v))
    scenarios=[
        ("invalid_battle_negative",-1,0,500,0),
        ("invalid_battle_upper",1,0,500,0),
        ("empty_recipients",0,-1,0,0),
        ("owner_enemy_live",0,0,500,0),
        ("owner_enemy_dead",0,0,0,0),
        ("pet_enemy_live",0,5,500,0),
        ("pet_enemy_dead",0,5,0,0),
        ("pet_enemy_dead_flagged",0,5,0,1),
        ("empty_recipient_slot",0,4,0,0),
        ("other_side_recipient",0,10,0,0),
    ]
    extra={}
    if extended:
        # Numeric type hypotheses cross slot and live/dead conditions; type
        # 3 was used in the existing native EXP setter, not a new type proof.
        for typ in (1,2,3):
            for slot in (0,5):
                for hp,flag in ((500,0),(0,1),(0,0)):
                    key=f"ext_type{typ}_slot{slot}_hp{hp}_flag{flag}"
                    scenarios.append((key,0,slot,hp,flag));extra[key]=(typ,20)
        for lv in (1,40):
            key=f"ext_type3_slot5_level{lv}_enemy_dead"
            scenarios.append((key,0,5,0,0));extra[key]=(3,lv)
    rows=[]
    for key,idx,recipient,hp,flag in scenarios:
        cpu.context_restore(saved);cpu.mem_write(FIX,bytes(SIZE))
        put(0x2030410,1);put(0x2031a90,BATTLE);put(BATTLE,1)
        for side in (0,1):
            for slot in range(10):
                who={(0,0):7,(0,5):9,(1,0):8}.get((side,slot),-1)
                addr=BATTLE+side*372+172+36*slot
                cpu.mem_write(addr,struct.pack("<i8I",who,0,0,0,0xffffffff,0xffffffff,0xffffffff,0,0))
        put(LIST,recipient);put(LIST+4,-1)
        # Numeric fields observed in earlier native attack controls only.
        # Actor category (54) and any unknown field are not guessed here.
        fixed={7:{8:20,10:500},8:{8:20,10:hp},9:{8:20,10:500}}
        work={7:{13:500,62:0},8:{13:500,62:0},9:{13:500,62:0}}
        flags={(7,1):1,(8,1):1,(9,1):1}
        if flag:flags[(8,8)]=1
        is_ext=key in extra
        if is_ext:
            typ,lv=extra[key];recipient_actor=7 if recipient==0 else 9
            for who in fixed:
                fixed[who].update({54:1 if who==7 else 3 if who==9 else 2,
                                   40:0,45:0,58:100 if who==8 else 0})
                work[who].update({77:0,192:-1})
                flags[(who,8)]=int(who==8 and flag)
            fixed[recipient_actor][54]=typ;fixed[recipient_actor][8]=lv
        trace=[];calls=[];boundary=[];writes=[];mutations=[];returned=False
        put(SP,STOP);put(SP+4,idx);put(SP+8,LIST)
        cpu.reg_write(UC_X86_REG_ESP,SP);cpu.reg_write(UC_X86_REG_EBP,0);cpu.reg_write(UC_X86_REG_EFLAGS,2)
        def stop(m,kind,**kw):
            boundary.append({"kind":kind,**kw});m.emu_stop()
        def hook(m,addr,n,_):
            nonlocal returned
            if addr==STOP:returned=True;m.emu_stop();return
            if len(trace)>=30000:stop(m,"trace_limit");return
            trace.append(addr)
            if any(windows[x]["start"]<=addr<windows[x]["end"] for x in execute):return
            stk=m.reg_read(UC_X86_REG_ESP);ret=read(stk);site=sites.get(ret)
            if not site or site[1]["target"]!=addr:
                stop(m,"unqualified_code",address=addr,return_site=ret,names=sorted(names[addr]));return
            labels=set(site[1]["names"]);args=[signed(read(stk+4*i)) for i in range(1,6)]
            who,field=args[2:4]
            if "CHAR_CHECKINDEX" in labels:value=int(who in fixed)
            elif "CHAR_getInt" in labels and args[0] in fixed and args[1] in fixed[args[0]]:value=fixed[args[0]][args[1]]
            elif "CHAR_getWorkInt" in labels and who in work and field in work[who]:value=work[who][field]
            elif "CHAR_getFlg" in labels and (who,field) in flags:value=flags[(who,field)]
            elif is_ext and "CHAR_setFlg" in labels and (who,field) in flags and field==8 and args[4] in (0,1):
                before=flags[(who,field)];flags[(who,field)]=args[4];value=1
                mutations.append({"kind":"flag","actor":who,"field":field,"before":before,"after":args[4],"site":ret})
            elif is_ext and "CHAR_setInt" in labels and who in fixed and field in (40,45,58) and field in fixed[who]:
                before=fixed[who][field];fixed[who][field]=args[4];value=1
                mutations.append({"kind":"int","actor":who,"field":field,"before":before,"after":args[4],"site":ret})
            elif is_ext and "CHAR_setWorkInt" in labels and who in work and field==77:
                before=work[who][field];work[who][field]=args[4];value=1
                mutations.append({"kind":"work","actor":who,"field":field,"before":before,"after":args[4],"site":ret})
            elif is_ext and "CHAR_getItemIndex" in labels and who in fixed:value=-1
            elif is_ext and "ITEM_CHECKINDEX" in labels and who==-1:value=0
            else:
                stop(m,"unqualified_call",function=site[0],site=ret,names=sorted(labels),args=args);return
            calls.append({"function":site[0],"site":ret,"names":sorted(labels),"args":args,"value":value})
            m.reg_write(UC_X86_REG_EAX,value&0xffffffff);m.reg_write(UC_X86_REG_ESP,stk+4);m.reg_write(UC_X86_REG_EIP,ret)
        def write(m,access,a,n,v,_):
            if FIX<=a and a+n<=FIX+SIZE:
                if BATTLE<=a<BATTLE+1096 or LIST<=a<LIST+80:writes.append([a-FIX,n,v])
                return
            stop(m,"unqualified_write",address=a,size=n,value=v,pc=m.reg_read(UC_X86_REG_EIP))
        hs=[cpu.hook_add(UC_HOOK_CODE,hook),cpu.hook_add(UC_HOOK_MEM_WRITE,write)]
        error=None
        try:cpu.emu_start(windows["BATTLE_AddExpItem"]["start"],0,count=30000)
        except Exception as exc:error=type(exc).__name__+": "+str(exc)
        finally:
            for h in hs:cpu.hook_del(h)
        rows.append({"key":key,"battle_index":idx,"recipient_slot":recipient,"enemy_hp":hp,"controlled_flag":flag,
                     "returned":returned,"return_value":signed(cpu.reg_read(UC_X86_REG_EAX)) if returned else None,
                     "error":error,"boundary":boundary,"calls":calls,"writes":writes,
                     "executed_count":len(trace),"last_sites":trace[-20:]})
        if is_ext:
            rows[-1].update({"controlled_type54":typ,"recipient_level":lv,"mutations":mutations,
                            "fixed_after":fixed,"work_after":work,
                            "death_flag8_after":{str(who):flags[(who,8)] for who in fixed}})
    assert all(v["executed_count"]>0 for v in rows)
    assert not any(v["error"] for v in rows),[(v["key"],v["error"]) for v in rows if v["error"]]
    assert all(v["returned"] or v["boundary"] for v in rows)
    return {"schema":"stoneage.pet.recovered25.native_addexpitem.r1","source":source,
            "exe_sha256":sha,"prior_gate_matches":14,"windows":windows,
            "cases":rows,"returned_count":sum(v["returned"] for v in rows),
            "boundary_count":sum(bool(v["boundary"]) for v in rows),
            "scope":"Original AddExpItem and two exact index helpers under isolated numeric fixtures; bounded return or first unknown external boundary, no experience/death calculation substitute. Not full battle or production admission.",
            "official_closures":0,"npc_locked":True}
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--work",required=True)
    p.add_argument("--extended",action="store_true");p.add_argument("--baseline",type=Path)
    a=p.parse_args()
    cached=acquire(a.work)
    if a.baseline:
        baseline=derive(a.work,cached=cached)
        a.baseline.write_text(json.dumps(baseline,sort_keys=True)+"\n")
    r=derive(a.work,extended=a.extended,cached=cached)
    if a.baseline:
        assert r["cases"][:10]==baseline["cases"]
    print(json.dumps(r,sort_keys=True))
