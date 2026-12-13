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

def derive(work, *, exp_stage=False, field_stage=False, gold_stage=False, gold_return_stage=False, gold_write_stage=False, cached=None, audit=None):
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_OP_REG,X86_REG_EAX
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
    field_contract={}
    gold_config=None
    helper_sites={}
    if field_stage:
        assert exp_stage
        for key in ("getBattleGold","CHAR_getMaxHaveGold","CHAR_GetLevelExp","CHAR_AddMaxExp","CHAR_LevelUpCheck"):
            lo,=byname[key];hi=min(v for v in starts[secs[lo]] if v>lo)
            assert 0<hi-lo<=65536
            hbody=bytes(reader.mem_read(lo,hi-lo))
            hins=list(cs.disasm(hbody,lo));assert hins and hins[-1].address+hins[-1].size==hi
            hc=[]
            for k,v in enumerate(hins):
                if v.mnemonic=="call" and v.operands and v.operands[0].type==X86_OP_IMM:
                    target=v.operands[0].imm
                    item={"site":v.address,"return":v.address+v.size,"target":target,"names":sorted(names[target])}
                    hc.append(item);helper_sites[item["return"]]=item
            field_contract[key]={"start":lo,"end":hi,"body_sha256":hashlib.sha256(hbody).hexdigest(),
                "calls":hc,"prefix":[[v.address,v.mnemonic,v.op_str] for v in hins[:40]]}
            if key=="getBattleGold":
                # Qualify only a simple native absolute 32-bit configuration getter.
                assert lo==0x405f50
                meaningful=[v for v in hins if v.mnemonic not in ("nop","int3")]
                loads=[v for v in meaningful if v.mnemonic=="mov" and len(v.operands)==2
                    and v.operands[0].type==X86_OP_REG and v.operands[0].reg==X86_REG_EAX
                    and v.operands[1].type==X86_OP_MEM and v.operands[1].size==4
                    and not v.operands[1].mem.base and not v.operands[1].mem.index]
                # No guessing if this preserved build uses a different getter.
                if len(loads)==1 and len(meaningful)==2 and meaningful[-1].mnemonic=="ret":
                    gold_config=loads[0].operands[1].mem.disp&0xffffffff
                if gold_stage:
                    assert field_contract[key]["body_sha256"]=="2af70545b2bd5fa472a6b90824ad8a3231eec6a2089e05692f18cbe69fc5a81f"
                    assert len(loads)==1 and not hc and meaningful[-1].mnemonic=="ret"
                    gold_config=loads[0].operands[1].mem.disp&0xffffffff
                    assert gold_config==0x61d088
            if gold_stage and key=="CHAR_getMaxHaveGold":
                assert field_contract[key]["body_sha256"]=="f24478c1d14a7f5f4fa70f247dde2c57d035661f79e37a08eca45476ca8835b6" and not hc
        sites.update(helper_sites)
    setter_contract=None
    if gold_write_stage:
        assert gold_return_stage
        s0,=byname["CHAR_setInt"];s1=min(v for v in starts[secs[s0]] if v>s0)
        assert (s0,s1)==(0x42dcf0,0x42ddc0)
        sb=bytes(reader.mem_read(s0,s1-s0))
        si=list(cs.disasm(sb,s0));assert si and si[-1].address+si[-1].size==s1
        sc=[]
        for v in si:
            if v.mnemonic=="call" and v.operands and v.operands[0].type==X86_OP_IMM:
                target=v.operands[0].imm
                call={"site":v.address,"return":v.address+v.size,"target":target,"names":sorted(names[target])}
                sc.append(call);sites[call["return"]]=call
        setter_contract={"start":s0,"end":s1,"body_sha256":hashlib.sha256(sb).hexdigest(),"calls":sc}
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
    field_controls={}
    if field_stage:
        for bonus,gold,factor in ((0,0,0),(25,0,0),(-10,0,0),(0,100,0),(0,0,1),(25,100,1)):
            key=f"field_bonus{bonus}_gold{gold}_factor{factor}"
            scenarios.append((key,0,0,0,1,False,100,[101],5))
            field_controls[key]=(bonus,gold,factor)
    gold_controls={}
    if gold_stage:
        for bonus,gold,factor,field79 in ((0,0,-1,0),(0,0,101,0),(0,0,100,0),
                (0,1000001,0,0),(0,2800001,0,1),(0,1000001,0,1),(25,0,1,0)):
            key=f"gold_bonus{bonus}_gold{gold}_factor{factor}_f79_{field79}"
            scenarios.append((key,0,0,0,1,False,100,[101],5))
            field_controls[key]=(bonus,gold,factor);gold_controls[key]=field79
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
        stage_live=field_stage and (key.startswith("live_owner_") or key in field_controls)
        bonus,gold,factor=field_controls.get(key,(0,0,0))
        config_before=None
        if stage_live:
            workfields[actor][183]=bonus
            fixed[actor][9]=gold
            if gold_stage:fixed[actor][79]=gold_controls.get(key,0)
            if gold_config is not None:
                config_before=signed(read(gold_config));put(gold_config,factor)
        if audit is not None and stage_live:
            # Keep caller-owned accessors and physical fixture inputs consistent.
            fixed[actor].update(audit.inputs)
        flags={(actor,1):1,(actor,8):int(dead)}
        record=POOL+actor*STRIDE;put(record,1)
        for f,v in fixed[actor].items():put(record+4+f*4,v)
        for f,v in workfields[actor].items():put(record+WORK+f*4,v)
        put(SP,STOP);put(SP+4,bidx);put(SP+8,side);put(SP+12,num)
        for reg,v in ((UC_X86_REG_ESP,SP),(UC_X86_REG_EBP,0),(UC_X86_REG_EFLAGS,2),(UC_X86_REG_FPCW,0x037f)):cpu.reg_write(reg,v)
        # An optional offline audit supplies only empty-slot fixture fields
        # before entry. The original caller runs to its archived stop first.
        if audit is not None and stage_live:
            assert gold_write_stage
            audit.prepare(cpu,key,actor,POOL,STRIDE,WORK,BATTLE,STACK,FIX+SIZE)
        returned=False;boundary=[];calls=[];writes=[];trace=[];error=None
        exp_return=None;exp_events=[];helper_return=None;helper_events=[]
        setter_return=None;setter_events=[];setter_writes=[];setter_before=None;requested_gold=None
        gold_address=record+4+9*4
        def stop(m,kind,**kw):
            boundary.append({"kind":kind,**kw});m.emu_stop()
        def hook(m,addr,n,_):
            nonlocal returned,exp_return,helper_return,setter_return,setter_before,requested_gold
            if addr==STOP:returned=True;m.emu_stop();return
            if len(trace)>=30000:stop(m,"trace_limit");return
            trace.append(addr)
            if gold_write_stage and stage_live:
                if setter_return is not None and addr==setter_return:
                    after=bytes(m.mem_read(POOL,10*STRIDE))
                    expected=bytearray(setter_before)
                    struct.pack_into("<I",expected,actor*STRIDE+4+9*4,requested_gold&0xffffffff)
                    setter_events[-1].update({"returned":True,"return_value":signed(m.reg_read(UC_X86_REG_EAX)),
                        "after":signed(read(gold_address)),"all_other_record_bytes_unchanged":after==expected})
                    if after!=expected:
                        stop(m,"unqualified_gold_record_difference");return
                    fixed[actor][9]=signed(read(gold_address));setter_return=None
                if addr==s0:
                    stk=m.reg_read(UC_X86_REG_ESP);ret=read(stk)
                    args=[signed(read(stk+4*i)) for i in range(1,6)]
                    if setter_return is not None or exp_return is None or ret!=5368461 or args[2:4]!=[actor,9] or args[4]<0:
                        stop(m,"unqualified_gold_setter_entry",return_site=ret,args=args);return
                    setter_return=ret;requested_gold=args[4]
                    setter_before=bytes(m.mem_read(POOL,10*STRIDE))
                    setter_events.append({"site":ret,"args":args,"before":signed(read(gold_address)),"requested":requested_gold})
                if setter_return is not None and s0<=addr<s1:return
            # A nested helper returns INTO GetExp, so observe its return
            # before the enclosing native-body early return.
            if gold_return_stage and stage_live and helper_return is not None and addr==helper_return[0]:
                helper_events[-1]["return_value"]=signed(m.reg_read(UC_X86_REG_EAX))
                helper_return=None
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
            if stage_live:
                if helper_return is not None and addr==helper_return[0]:
                    helper_events[-1]["return_value"]=signed(m.reg_read(UC_X86_REG_EAX))
                    helper_return=None
                if helper_return is None and exp_return is not None:
                    for key2 in ("getBattleGold","CHAR_getMaxHaveGold"):
                        c=field_contract[key2]
                        if addr==c["start"]:
                            ret=read(m.reg_read(UC_X86_REG_ESP))
                            allowed_sites=(5368389,5369016) if key2=="getBattleGold" else (5368400,5368418)
                            if ret not in allowed_sites or key2=="getBattleGold" and gold_config is None:
                                stop(m,"unqualified_helper_entry",name=key2,return_site=ret);return
                            helper_return=(ret,key2)
                            helper_events.append({"name":key2,"site":ret})
                            break
                if helper_return is not None:
                    c=field_contract[helper_return[1]]
                    if c["start"]<=addr<c["end"]:return
            if start<=addr<end:return
            stk=m.reg_read(UC_X86_REG_ESP);ret=read(stk);site=sites.get(ret)
            if not site or site["target"]!=addr:
                stop(m,"unqualified_code",address=addr,return_site=ret,names=sorted(names[addr]));return
            labels=set(site["names"]);args=[signed(read(stk+4*i)) for i in range(1,6)]
            who,field=args[2:4]
            if "CHAR_CHECKINDEX" in labels and -1<=who<10:value=int(who in fixed)
            elif "CHAR_getInt" in labels and args[0] in fixed and args[1] in fixed[args[0]]:value=fixed[args[0]][args[1]]
            elif "CHAR_getFlg" in labels and (who,field) in flags:value=flags[(who,field)]
            elif exp_stage and "CHAR_getWorkInt" in labels and who in workfields and field in workfields[who] and (field!=183 or stage_live and ret in (5368268,5368306)):value=workfields[who][field]
            elif "memset" in labels and STACK<=args[0] and 0<=args[2]<=16384 and args[0]+args[2]<=FIX+SIZE and args[1]==0:
                m.mem_write(args[0],bytes(args[2]));value=args[0]
            else:
                stop(m,"unqualified_call",site=ret,target=addr,names=sorted(labels),args=args);return
            calls.append({"site":ret,"names":sorted(labels),"args":args,"value":value})
            m.reg_write(UC_X86_REG_EAX,value&0xffffffff);m.reg_write(UC_X86_REG_ESP,stk+4);m.reg_write(UC_X86_REG_EIP,ret)
        def write(m,access,addr,n,v,_):
            if gold_write_stage and setter_return is not None and addr==gold_address and n==4 and signed(v)==requested_gold:
                setter_writes.append({"offset":addr-record,"before":signed(read(addr)),"after":signed(v),"pc":m.reg_read(UC_X86_REG_EIP)});return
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
        if stage_live:rows[-1].update({"controlled_field183":bonus,"controlled_gold9":gold,
            "controlled_gold_factor":factor if gold_config is not None else None,
            "image_config_before":config_before,"native_helper_events":helper_events})
        if stage_live and gold_stage:rows[-1]["controlled_field79"]=fixed[actor][79]
        if gold_write_stage and stage_live:
            rows[-1].update({"native_gold_setter_events":setter_events,"native_gold_setter_writes":setter_writes,"gold_record_after":signed(read(gold_address))})
        if audit is not None and stage_live:
            audit.checkpoint(cpu, rows[-1])
    result={"schema":"stoneage.pet.recovered25.native_getexpgold_entry_probe.r1","source":source,"exe_sha256":sha,
            "function":{"start":start,"end":end,"body_sha256":hashlib.sha256(body).hexdigest(),"call_windows":windows},
            "cases":rows,"scope":"Exact native GetExpGold entry with controlled known numeric actor accessors and zero stack memset. Unknown payout dependencies intentionally stop. Bag hypotheses are not applied. No full inventory delivery, original deployment or production admission.",
            "descendant_receipt_blob":"5675d8490a8705a385d6f17a34183ba5895890c9","official_closures":0,"npc_locked":True}
    if exp_stage:
        result["schema"]="stoneage.pet.recovered25.native_getexpgold_entry_probe.r2"
        result["exp_function"]=exp_contract
        result["scope"]="Original GetExpGold and actual BATTLE_GetExp body; only previously known numeric getters and stack memset admitted. Stop before unknown fields or side effects; no reward or leveling substitute."
    if field_stage:
        result["schema"]="stoneage.pet.recovered25.native_getexpgold_entry_probe.r3"
        result["field_helper_contracts"]=field_contract
        result["controlled_gold_config_address"]=gold_config
        result["scope"]="Exact native GetExpGold/GetExp and bounded read-only original gold helpers, controlled numeric work183/gold9 and qualified config getter if simple. Stop at unknown writes, level, EXP setter or other dependencies. No actual saved gold or EXP mutation inferred."
    if gold_stage:
        result["schema"]="stoneage.pet.recovered25.native_getexpgold_entry_probe.r4"
        result["scope"]="Exact native GetExpGold/GetExp and previously observed actual gold config clamp and record-based cap functions. Explicit numeric 183/9/79 and config controls; stop at first unknown call/write, no full EXP/payout claim."
    if gold_return_stage:
        result["schema"]="stoneage.pet.recovered25.native_getexpgold_entry_probe.r5"
        result["scope"]="Corrected nested native helper-return observer; exact clamp/cap functions and explicit config/record controls, stop at unknown payout calls/writes. No actual saved gold/EXP mutation or final delivery inferred."
    if gold_write_stage:
        result["schema"]="stoneage.pet.recovered25.native_getexpgold_entry_probe.r6"
        result["gold_setter_contract"]=setter_contract
        result["scope"]="Exact original GetExpGold/GetExp, gold clamp/cap and actual CHAR_setInt field9 body, with controlled known accessors and strict record-write guard. Stop at unqualified next boundary; no compliance, leveling, EXP award or final delivery claim."
    return result

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--work",required=True);p.add_argument("--exp-stage",action="store_true");p.add_argument("--field-stage",action="store_true");p.add_argument("--gold-stage",action="store_true");p.add_argument("--gold-return-stage",action="store_true");p.add_argument("--gold-write-stage",action="store_true");p.add_argument("--audit-compliance",type=Path)
    p.add_argument("--numeric-controls",type=Path)
    p.add_argument("--status-inputs",type=Path)
    a=p.parse_args()
    assert a.numeric_controls is None or a.audit_compliance is not None
    if a.status_inputs is not None and a.numeric_controls is None:
        p.error("--status-inputs requires --numeric-controls")
    if a.gold_write_stage:a.gold_return_stage=True
    if a.gold_return_stage:a.gold_stage=True
    if a.gold_stage:a.field_stage=True
    if a.field_stage:a.exp_stage=True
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
    if a.field_stage:
        prior2_raw=Path("evidence/source-screen/recovered25-native-getexpgold-entry-r2.json").read_bytes()
        assert hashlib.sha256(prior2_raw).hexdigest()=="abc013de2b5645acce13621411c467c763529df7c8cc78c72061dc90e7acf368"
        prior2=json.loads(prior2_raw)
        assert result["cases"]==prior2["cases"] and result["exp_function"]==prior2["exp_function"]
        stage=derive(a.work,exp_stage=True,field_stage=True,cached=cached)
        assert stage["cases"][:10]==result["cases"][:10]
        stage["prior_report_sha256"]=result["prior_report_sha256"]
        stage["prior_cases_replayed"]=15
        stage["prior_exp_stage_sha256"]=hashlib.sha256(prior2_raw).hexdigest()
        stage["prior_exp_stage_cases_replayed"]=15
        result=stage
    if a.gold_stage:
        prior3_raw=Path("evidence/source-screen/recovered25-native-getexpgold-entry-r3.json").read_bytes()
        assert hashlib.sha256(prior3_raw).hexdigest()=="074d71ce0f73df140ed46fd033baa8f4232512fe9456d1ab7706edac134b718b"
        prior3=json.loads(prior3_raw)
        assert result["cases"]==prior3["cases"] and result["field_helper_contracts"]==prior3["field_helper_contracts"]
        stage4=derive(a.work,exp_stage=True,field_stage=True,gold_stage=True,cached=cached)
        assert stage4["cases"][:10]==result["cases"][:10]
        for k in ("prior_report_sha256","prior_cases_replayed","prior_exp_stage_sha256","prior_exp_stage_cases_replayed"):
            stage4[k]=result[k]
        stage4["prior_field_stage_sha256"]=hashlib.sha256(prior3_raw).hexdigest()
        stage4["prior_field_stage_cases_replayed"]=21
        result=stage4
    if a.gold_return_stage:
        prior4_raw=Path("evidence/source-screen/recovered25-native-getexpgold-entry-r4.json").read_bytes()
        assert hashlib.sha256(prior4_raw).hexdigest()=="3dfa089c0072e8fbda4bcefe9b775091bac377299665c2c839c8c94df8dcdc94"
        prior4=json.loads(prior4_raw)
        assert result["cases"]==prior4["cases"] and result["field_helper_contracts"]==prior4["field_helper_contracts"]
        stage5=derive(a.work,exp_stage=True,field_stage=True,gold_stage=True,gold_return_stage=True,cached=cached)
        assert stage5["cases"][:10]==result["cases"][:10]
        for k in ("prior_report_sha256","prior_cases_replayed","prior_exp_stage_sha256","prior_exp_stage_cases_replayed","prior_field_stage_sha256","prior_field_stage_cases_replayed"):
            stage5[k]=result[k]
        stage5["prior_gold_stage_sha256"]=hashlib.sha256(prior4_raw).hexdigest()
        stage5["prior_gold_stage_cases_replayed"]=28
        result=stage5
    if a.gold_write_stage:
        prior5_raw=Path("evidence/source-screen/recovered25-native-getexpgold-entry-r5.json").read_bytes()
        assert hashlib.sha256(prior5_raw).hexdigest()=="df88bf18425dc556fc6c9b7a20ddb3fd34915a335b56203110b2c8a69446ed09"
        prior5=json.loads(prior5_raw)
        assert result["cases"]==prior5["cases"] and result["field_helper_contracts"]==prior5["field_helper_contracts"]
        stage6=derive(a.work,exp_stage=True,field_stage=True,gold_stage=True,gold_return_stage=True,gold_write_stage=True,cached=cached)
        assert stage6["cases"][:10]==result["cases"][:10]
        for k in ("prior_report_sha256","prior_cases_replayed","prior_exp_stage_sha256","prior_exp_stage_cases_replayed","prior_field_stage_sha256","prior_field_stage_cases_replayed","prior_gold_stage_sha256","prior_gold_stage_cases_replayed"):
            stage6[k]=result[k]
        stage6["prior_gold_return_stage_sha256"]=hashlib.sha256(prior5_raw).hexdigest()
        stage6["prior_gold_return_stage_cases_replayed"]=28
        result=stage6
    print(json.dumps(result,sort_keys=True))
    if a.audit_compliance is not None:
        assert a.gold_write_stage
        from tools.pet_recovered25_payout_compliance_audit import run_audit
        report=run_audit(a.work, cached, derive, result, a.numeric_controls, a.status_inputs)
        a.audit_compliance.write_text(json.dumps(report,sort_keys=True,separators=(",",":"))+"\n",encoding="utf-8")
