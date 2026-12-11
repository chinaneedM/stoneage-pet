"""Bounded native Recovered25 GetExpGold entry and payout frontier.
Reuse the exact preserved binary, not descendant source as a substitute.
Run real native body; only controlled, already characterized entry accessors
are admitted. Unknown calls/writes remain explicit stopping boundaries.
"""
import argparse
import hashlib
import json
import struct
from collections import defaultdict
from pathlib import Path
from tools.pet_recovered25_exact_member_recovery import acquire
from tools.pet_recovered25_wild_birth_preflight import code_symbols
from tools.pet_recovered25_wild_birth_replay import map_image

def derive(work, *, exp_stage=False, cached=None):
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
    from unicorn.x86_const import (UC_X86_REG_EAX,UC_X86_REG_EIP,UC_X86_REG_ESP,
        UC_X86_REG_EBP,UC_X86_REG_EFLAGS,UC_X86_REG_FPCW)
    exe,source=cached if cached is not None else acquire(work)
    raw=exe.read_bytes()
    sha=hashlib.sha256(raw).hexdigest()
    assert sha=="d5b08dbcbf9e8736ba8598e38e5901f123d2bff544a9cae53a9ff88ce1971e00"
    names=defaultdict(set);byname=defaultdict(set);starts=defaultdict(set);secs={}
    for n,a,k,st,sec in code_symbols(raw):
        label=n.lstrip("_")
        names[a].add(label);byname[label].add(a);secs[a]=sec
        if n.startswith("_") and (k&32 or st in (2,3)):starts[sec].add(a)
    start,=byname["BATTLE_GetExpGold"]
    end=min(v for v in starts[secs[start]] if v>start)
    assert 0<end-start<=65536
    reader=Uc(UC_ARCH_X86,UC_MODE_32);map_image(reader,raw)
    body=bytes(reader.mem_read(start,end-start))
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    ins=list(cs.disasm(body,start));assert ins and ins[-1].address+ins[-1].size==end
    sites={};windows=[]
    for i,v in enumerate(ins):
        if v.mnemonic!="call" or not v.operands or v.operands[0].type!=X86_OP_IMM:continue
        target=v.operands[0].imm
        call={"site":v.address,"return":v.address+v.size,"target":target,"names":sorted(names[target])}
        sites[call["return"]]=call
        windows.append({"call":call,"before":[[q.address,q.mnemonic,q.op_str] for q in ins[max(0,i-7):i]],
                        "after":[[q.address,q.mnemonic,q.op_str] for q in ins[i+1:i+5]]})
    exp_contract=None
    if exp_stage:
        e0,=byname["BATTLE_GetExp"]
        e1=min(v for v in starts[secs[e0]] if v>e0)
        assert e0==5368144 and 0<e1-e0<=65536
        exp_body=bytes(reader.mem_read(e0,e1-e0))
        exp_ins=list(cs.disasm(exp_body,e0))
        assert exp_ins and exp_ins[-1].address+exp_ins[-1].size==e1
        exp_windows=[]
        for i,v in enumerate(exp_ins):
            if v.mnemonic!="call" or not v.operands or v.operands[0].type!=X86_OP_IMM:continue
            target=v.operands[0].imm
            call={"site":v.address,"return":v.address+v.size,"target":target,"names":sorted(names[target])}
            sites[call["return"]]=call
            exp_windows.append({"call":call,"before":[[q.address,q.mnemonic,q.op_str] for q in exp_ins[max(0,i-7):i]],
                                "after":[[q.address,q.mnemonic,q.op_str] for q in exp_ins[i+1:i+5]]})
        exp_contract={"start":e0,"end":e1,"body_sha256":hashlib.sha256(exp_body).hexdigest(),"call_windows":exp_windows}
    FIX=0x26000000;SIZE=0x60000;BATTLE=FIX+0x1000;POOL=FIX+0x10000
    STRIDE=0x24a4;WORK=0x1f74;STACK=FIX+0x30000;SP=FIX+0x58000;STOP=FIX+0x100
    scenarios=[
        ("invalid_battle_negative",-1,0,0,1,False,0,[],None),
        ("invalid_battle_upper",1,0,0,1,False,0,[],None),
        ("invalid_side_negative",0,-1,0,1,False,0,[],None),
        ("invalid_side_upper",0,2,0,1,False,0,[],None),
        ("invalid_num_negative",0,0,-1,1,False,0,[],None),
        ("invalid_num_upper",0,0,10,1,False,0,[],None),
        ("empty_entry",0,0,1,1,False,0,[],None),
        ("dead_owner_with_drop",0,0,0,1,True,0,[101],None),
        ("pet_entry_with_drop",0,0,5,3,False,0,[101],None),
        ("enemy_side_with_drop",0,1,0,2,False,0,[101],None),
        ("live_owner_empty",0,0,0,1,False,0,[],None),
        ("live_owner_one_drop",0,0,0,1,False,0,[101],5),
        ("live_owner_full_bag",0,0,0,1,False,0,[101],-1),
        ("live_owner_pending_exp",0,0,0,1,False,100,[101],5),
        ("live_owner_three_drops",0,0,0,1,False,0,[101,102,103],5),
    ]
    rows=[]
    for key,bidx,side,num,typ,dead,exp,items,first_empty in scenarios:
        cpu=Uc(UC_ARCH_X86,UC_MODE_32);map_image(cpu,raw);cpu.mem_map(FIX,SIZE)
        pack=lambda v:struct.pack("<I",v&0xffffffff)
        def read(addr):return struct.unpack("<I",bytes(cpu.mem_read(addr,4)))[0]
        def signed(v):return struct.unpack("<i",pack(v))[0]
        def put(addr,v):cpu.mem_write(addr,pack(v))
        put(0x2030410,1);put(0x2031a90,BATTLE);put(BATTLE,1)
        put(0x5ab500,10);put(0x6c63f0,POOL)
        for s in (0,1):
            put(BATTLE+s*372+160,s)
            for i in range(10):
                addr=BATTLE+s*372+172+36*i
                cpu.mem_write(addr,struct.pack("<i8I",-1,0,0,0,0xffffffff,0xffffffff,0xffffffff,0xffffffff,0xffffffff))
        actor=9 if num==5 else 8 if side==1 else 7
        # Only selected valid battle entries are populated; empty/invalid
        # cases do not acquire a synthetic actor by clamping their indices.
        if side in (0,1) and num in (0,5):
            addr=BATTLE+side*372+172+36*num;put(addr,actor)
            for off,value in zip((24,28,32),items+[-1]*(3-len(items))):put(addr+off,value)
        fixed={actor:{54:typ,8:20,10:0 if dead else 500,58:0}}
        workfields={actor:{77:exp}}
        flags={(actor,1):1,(actor,8):int(dead)}
        record=POOL+actor*STRIDE;put(record,1)
        for f,v in fixed[actor].items():put(record+4+f*4,v)
        for f,v in workfields[actor].items():put(record+WORK+f*4,v)
        put(SP,STOP);put(SP+4,bidx);put(SP+8,side);put(SP+12,num)
        for reg,v in ((UC_X86_REG_ESP,SP),(UC_X86_REG_EBP,0),(UC_X86_REG_EFLAGS,2),(UC_X86_REG_FPCW,0x037f)):cpu.reg_write(reg,v)
        returned=False;boundary=[];calls=[];writes=[];trace=[];error=None
        exp_return=None;exp_events=[]
        def stop(m,kind,**kw):
            boundary.append({"kind":kind,**kw});m.emu_stop()
        def hook(m,addr,n,_):
            nonlocal returned,exp_return
            if addr==STOP:returned=True;m.emu_stop();return
            if len(trace)>=30000:stop(m,"trace_limit");return
            trace.append(addr)
            if exp_stage:
                if exp_return is not None and addr==exp_return:
                    exp_events[-1]["return_value"]=signed(m.reg_read(UC_X86_REG_EAX))
                    exp_return=None
                if addr==e0:
                    ret=read(m.reg_read(UC_X86_REG_ESP))
                    if exp_return is not None or ret!=5372708:
                        stop(m,"unqualified_exp_entry",return_site=ret);return
                    exp_return=ret
                    exp_events.append({"site":ret,"args":[signed(read(m.reg_read(UC_X86_REG_ESP)+4*i)) for i in (1,2)]})
                if exp_return is not None and e0<=addr<e1:return
            if start<=addr<end:return
            stk=m.reg_read(UC_X86_REG_ESP);ret=read(stk);site=sites.get(ret)
            if not site or site["target"]!=addr:
                stop(m,"unqualified_code",address=addr,return_site=ret,names=sorted(names[addr]));return
            labels=set(site["names"]);args=[signed(read(stk+4*i)) for i in range(1,6)]
            who,field=args[2:4]
            if "CHAR_CHECKINDEX" in labels and -1<=who<10:value=int(who in fixed)
            elif "CHAR_getInt" in labels and args[0] in fixed and args[1] in fixed[args[0]]:value=fixed[args[0]][args[1]]
            elif "CHAR_getFlg" in labels and (who,field) in flags:value=flags[(who,field)]
            elif exp_stage and "CHAR_getWorkInt" in labels and who in workfields and field in workfields[who]:value=workfields[who][field]
            elif "memset" in labels and STACK<=args[0] and 0<=args[2]<=16384 and args[0]+args[2]<=FIX+SIZE and args[1]==0:
                m.mem_write(args[0],bytes(args[2]));value=args[0]
            else:
                stop(m,"unqualified_call",site=ret,target=addr,names=sorted(labels),args=args);return
            calls.append({"site":ret,"names":sorted(labels),"args":args,"value":value})
            m.reg_write(UC_X86_REG_EAX,value&0xffffffff);m.reg_write(UC_X86_REG_ESP,stk+4);m.reg_write(UC_X86_REG_EIP,ret)
        def write(m,access,addr,n,v,_):
            if STACK<=addr and addr+n<=FIX+SIZE:return
            if BATTLE<=addr and addr+n<=BATTLE+1096:
                writes.append([addr-BATTLE,n,v]);return
            stop(m,"unqualified_write",address=addr,size=n,value=v,pc=m.reg_read(UC_X86_REG_EIP))
        hs=[cpu.hook_add(UC_HOOK_CODE,hook),cpu.hook_add(UC_HOOK_MEM_WRITE,write)]
        try:cpu.emu_start(start,0,count=30000)
        except Exception as exc:error=type(exc).__name__+": "+str(exc)
        finally:
            for h in hs:cpu.hook_del(h)
        after=None
        if side in (0,1) and 0<=num<10:
            entry=BATTLE+side*372+172+36*num
            after=[signed(read(entry+off)) for off in (24,28,32)]
        rows.append({"key":key,"args":[bidx,side,num],"controlled_actor":actor,"controlled_type54":typ,
            "controlled_death_flag8":int(dead),"pending_exp77":exp,"pending_loot_input":items,
            "future_bag_first_empty_hypothesis_not_applied":first_empty,
            "returned":returned,"return_value":signed(cpu.reg_read(UC_X86_REG_EAX)) if returned else None,
            "boundary":boundary,"error":error,"calls":calls,"writes":writes,"loot_after":after,
            "executed_count":len(trace),"last_sites":trace[-20:]})
        if exp_stage:rows[-1]["native_exp_events"]=exp_events
    result={"schema":"stoneage.pet.recovered25.native_getexpgold_entry_probe.r1","source":source,"exe_sha256":sha,
            "function":{"start":start,"end":end,"body_sha256":hashlib.sha256(body).hexdigest(),"call_windows":windows},
            "cases":rows,"scope":"Exact native GetExpGold entry with controlled known numeric actor accessors and zero stack memset. Unknown payout dependencies intentionally stop. Bag hypotheses are not applied. No full inventory delivery, original deployment or production admission.",
            "descendant_receipt_blob":"5675d8490a8705a385d6f17a34183ba5895890c9","official_closures":0,"npc_locked":True}
    if exp_stage:
        result["schema"]="stoneage.pet.recovered25.native_getexpgold_entry_probe.r2"
        result["exp_function"]=exp_contract
        result["scope"]="Original GetExpGold and actual BATTLE_GetExp body; only previously known numeric getters and stack memset admitted. Stop before unknown fields or side effects; no reward or leveling substitute."
    return result

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--work",required=True);p.add_argument("--exp-stage",action="store_true");a=p.parse_args()
    cached=acquire(a.work)
    if a.exp_stage:
        prior_raw=Path("evidence/source-screen/recovered25-native-getexpgold-entry-r1.json").read_bytes()
        assert hashlib.sha256(prior_raw).hexdigest()=="89dbbd567308957a4f7ade870acf823d6c1eb86ebe45f6b17f30a72e54f6256f"
        baseline=derive(a.work,cached=cached)
        prior=json.loads(prior_raw)
        assert baseline["function"]==prior["function"] and baseline["cases"]==prior["cases"]
        result=derive(a.work,exp_stage=True,cached=cached)
        for old,new in zip(baseline["cases"][:10],result["cases"][:10]):
            assert {k:v for k,v in new.items() if k!="native_exp_events"}==old
            assert not new["native_exp_events"]
        result["prior_report_sha256"]=hashlib.sha256(prior_raw).hexdigest()
        result["prior_cases_replayed"]=15
    else:result=derive(a.work,cached=cached)
    print(json.dumps(result,sort_keys=True))
