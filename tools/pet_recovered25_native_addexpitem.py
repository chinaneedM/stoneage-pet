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

def derive(workdir, *, extended=False, pve=False, follow=False, items=False, overflow=False, overflow_stage2=False, overflow_stage3=False, cached=None):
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
    if follow:requested+=("CHAR_PetAddVariableAi",)
    if overflow_stage3:requested+=("ITEM_endExistItemsOne",)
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
    if overflow_stage3:
        assert windows["ITEM_endExistItemsOne"]["start"]==5206688 and windows["ITEM_endExistItemsOne"]["end"]==5207136
        assert windows["ITEM_endExistItemsOne"]["sha256"]=="d91a76101e239bb135f9e8a3e89c5a850da1079326515221b9416d5464998435"
    if follow:assert windows["CHAR_PetAddVariableAi"]["start"]==4411200
    execute=("BATTLE_AddExpItem","BATTLE_No2Index","BATTLE_Index2No")
    if extended:execute+=("Pet_Check_Die","BATTLE_getRidePet","CHAR_setMaxExp")
    if pve:execute+=("BATTLE_NormalDeadExtra",)
    assert all(v in windows for v in execute)
    FIX=0x26000000;SIZE=0x40000;SP=FIX+0x30000;STOP=FIX+0x100;BATTLE=FIX+0x1000;LIST=FIX+0x10000
    cpu.mem_map(FIX,SIZE)
    ITEM_POOL=0x27000000;ITEM_SIZE=0x80000;ITEM_STRIDE=1924;ITEM_COUNT=204
    if overflow_stage3:cpu.mem_map(ITEM_POOL,ITEM_SIZE)
    cpu.reg_write(UC_X86_REG_FPCW,0x037f);saved=cpu.context_save()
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
    pve_cases={}
    if pve:
        # 0/1 side types and 1/2/3 actor categories are reference-source
        # hypotheses corroborated by the actual binary branches, not assumed
        # to apply to every recovered build. No-item, no-ride, ordinary death.
        for side in (0,1):
            for slot in (0,5):
                for level in (20,25,26,39,40):
                    key=f"pve_side{side}_slot{slot}_level{level}_no_risk"
                    scenarios.append((key,0,side*10+slot,0,0))
                    extra[key]=(1 if slot==0 else 3,level)
                    pve_cases[key]=(side,1,slot)
        for hp,flag,risk in ((500,0,1),(0,1,1),(0,0,0)):
            key=f"pve_pet_hp{hp}_flag{flag}_risk{risk}"
            scenarios.append((key,0,5,hp,flag));extra[key]=(3,20)
            pve_cases[key]=(0,risk,5)
    follow_cases={}
    if follow:
        for side in (0,1):
            for lv in (20,25,26,39,40):
                key=f"follow_owner_side{side}_lv{lv}"
                scenarios.append((key,0,side*10,0,0));extra[key]=(1,lv)
                pve_cases[key]=(side,1,0);follow_cases[key]=0
            for lv,ai in ((19,0),(20,0),(21,0),(19,9990),(20,10000),(20,-10000),(19,-10000)):
                key=f"follow_pet_side{side}_lv{lv}_ai{ai}"
                scenarios.append((key,0,side*10+5,0,0));extra[key]=(3,lv)
                pve_cases[key]=(side,0,5);follow_cases[key]=ai
    item_cases={}
    if items:
        # Same-side owner (slot0) / paired pet (slot5). Empty 3-slot
        # battle loot buffers. At most three drops, no overflow replacement.
        for side in (0,1):
            for slot in (0,5):
                for count in (1,3):
                    key=f"items_side{side}_slot{slot}_n{count}"
                    scenarios.append((key,0,side*10+slot,0,0))
                    extra[key]=(1 if slot==0 else 3,20)
                    pve_cases[key]=(side,1,slot);follow_cases[key]=0
                    item_cases[key]={"slots":[slot],"count":count,"raw_rng":0}
            for raw_rng in (0,0x7fffffff):
                key=f"items_side{side}_mixed_rng{raw_rng}"
                scenarios.append((key,0,side*10,0,0));extra[key]=(1,20)
                pve_cases[key]=(side,1,0);follow_cases[key]=0
                item_cases[key]={"slots":[0,5],"count":2,"raw_rng":raw_rng}
    if overflow:
        # Full and sparse owner buffers; record native behavior, not a presumed replacement rule.
        for side in (0,1):
            for slot in (0,5):
                for initial in ([201,202,203],[201,-1,203]):
                    for raw_rng in (0,0x7fffffff):
                        label='full' if -1 not in initial else 'sparse'
                        key=f"overflow_side{side}_slot{slot}_{label}_rng{raw_rng}"
                        scenarios.append((key,0,side*10+slot,0,0))
                        extra[key]=(1 if slot==0 else 3,20)
                        pve_cases[key]=(side,1,slot);follow_cases[key]=0
                        item_cases[key]={"slots":[slot],"count":2,"raw_rng":raw_rng,"initial_loot":initial}
    if overflow_stage3:
        # Separate overflow decision and replacement-slot raw inputs.
        for raw_slot in (0,0x40000000,0x7fffffff):
            key=f"overflow_slot_probe_pet_side0_rng{raw_slot}"
            scenarios.append((key,0,5,0,0));extra[key]=(3,20)
            pve_cases[key]=(0,1,5);follow_cases[key]=0
            item_cases[key]={"slots":[5],"count":1,"raw_rng":0x7fffffff,"initial_loot":[201,202,203],"slot_rng":raw_slot}
    rows=[]
    for key,idx,recipient,hp,flag in scenarios:
        cpu.context_restore(saved);cpu.mem_write(FIX,bytes(SIZE))
        put(0x2030410,1);put(0x2031a90,BATTLE);put(BATTLE,1)
        is_pve=key in pve_cases
        is_follow=key in follow_cases
        item_case=item_cases.get(key)
        player_side,risk,recipient_slot=pve_cases.get(key,(0,0,recipient))
        if is_pve:
            put(BATTLE+0x14,risk)
            for side in (0,1):put(BATTLE+side*372+160,int(side!=player_side))
        for side in (0,1):
            for slot in range(10):
                who={(player_side,0):7,(player_side,5):9,(1-player_side,0):8}.get((side,slot),-1)
                addr=BATTLE+side*372+172+36*slot
                cpu.mem_write(addr,struct.pack("<i8I",who,0,0,0,0xffffffff,0xffffffff,0xffffffff,0,0))
        put(LIST,recipient);put(LIST+4,-1)
        item_inventory={};item_detaches=[];item_rng=[]
        stage3_case=bool(overflow_stage3 and item_case and "initial_loot" in item_case)
        release_return=None;release_index=None;release_events=[];release_writes=[];live_ids=[]
        if item_case:
            for side in (0,1):
                for slot in range(10):
                    addr=BATTLE+side*372+172+36*slot
                    for offset in (24,28,32):put(addr+offset,-1)
            for i,slot in enumerate(item_case["slots"]):put(LIST+4*i,player_side*10+slot)
            put(LIST+4*len(item_case["slots"]),-1)
            item_inventory={5+i:101+i for i in range(item_case["count"])}
            if "initial_loot" in item_case:
                addr=BATTLE+player_side*372+172
                for offset,value in zip((24,28,32),item_case["initial_loot"]):put(addr+offset,value)
        if stage3_case:
            live_ids=sorted(set(item_inventory.values())|{i for i in item_case["initial_loot"] if i>=0})
            cpu.mem_write(ITEM_POOL,bytes(ITEM_SIZE))
            put(6403648,ITEM_POOL);put(6403664,ITEM_COUNT);put(6403632,len(live_ids))
            for i in live_ids:put(ITEM_POOL+i*ITEM_STRIDE,1)
        def item_pool_state():
            return {"count":read(6403632),"records":{str(i):[read(ITEM_POOL+i*ITEM_STRIDE),signed(read(ITEM_POOL+i*ITEM_STRIDE+1872))] for i in live_ids}}
        def loot_buffer(slot):
            addr=BATTLE+player_side*372+172+36*slot
            return [signed(read(addr+offset)) for offset in (24,28,32)]
        # Numeric fields observed in earlier native attack controls only.
        # Actor category (54) and any unknown field are not guessed here.
        fixed={7:{8:20,10:500},8:{8:20,10:hp},9:{8:20,10:500}}
        work={7:{13:500,62:0},8:{13:500,62:0},9:{13:500,62:0}}
        flags={(7,1):1,(8,1):1,(9,1):1}
        if flag:flags[(8,8)]=1
        is_ext=key in extra
        if is_ext:
            typ,lv=extra[key];recipient_actor=7 if recipient_slot==0 else 9
            for who in fixed:
                fixed[who].update({54:1 if who==7 else 3 if who==9 else 2,
                                   40:0,45:0,58:100 if who==8 else 0})
                work[who].update({77:0,192:-1})
                flags[(who,8)]=int(who==8 and flag)
            fixed[recipient_actor][54]=typ;fixed[recipient_actor][8]=lv
        # Supply controlled inputs before materializing the fixture. Both
        # the accessor table and the actor bytes must start from the same data.
        if is_follow:
            fixed[7][87]=-1  # Test input only. The natural initial value is unknown.
            fixed[9][18]=follow_cases[key]
        # Native setMaxExp was already executed in the accepted EXP setter
        # receipt at the exact same hash. Supply the real record layout only
        # for PvE controls; track every permitted native record write.
        POOL=FIX+0x12000;STRIDE=0x24a4;WORK=0x1f74
        if is_pve:
            put(0x5ab500,10);put(0x6c63f0,POOL)
            for who in fixed:
                fixed[who][53]=88  # ordinary non-special template control
                start=POOL+who*STRIDE
                put(start,1)
                for f,value in fixed[who].items():put(start+4+f*4,value)
                for f,value in work[who].items():put(start+WORK+f*4,value)
            if is_follow and (fixed[7].get(87)!=-1 or fixed[9].get(18)!=follow_cases[key]):
                raise ValueError(f"{key}: incomplete controlled inputs")
            # Independent signed readback after all records have been populated.
            for fields,bias in ((fixed,4),(work,WORK)):
                for who,values in fields.items():
                    for field,want in values.items():
                        got=signed(read(POOL+who*STRIDE+bias+4*field))
                        if got!=want:
                            raise ValueError((key,"initial record mismatch",who,bias,field,got,want))
        native_setmax_return=None
        native_setter_windows=((0x42d960,0x42da60),(0x42db90,0x42dbac),
            (0x42dc30,0x42dcf0),(0x42dcf0,0x42ddc0),
            (0x42ddc0,0x42de30),(0x42de30,0x42deda))
        trace=[];calls=[];boundary=[];writes=[];mutations=[];returned=False
        put(SP,STOP);put(SP+4,idx);put(SP+8,LIST)
        cpu.reg_write(UC_X86_REG_ESP,SP);cpu.reg_write(UC_X86_REG_EBP,0);cpu.reg_write(UC_X86_REG_EFLAGS,2)
        def stop(m,kind,**kw):
            boundary.append({"kind":kind,**kw});m.emu_stop()
        def hook(m,addr,n,_):
            nonlocal returned,native_setmax_return,release_return,release_index
            if addr==STOP:returned=True;m.emu_stop();return
            if len(trace)>=30000:stop(m,"trace_limit");return
            trace.append(addr)
            if is_pve and addr==windows["CHAR_setMaxExp"]["start"]:
                native_setmax_return=read(m.reg_read(UC_X86_REG_ESP))
            if native_setmax_return is not None and addr==native_setmax_return:
                native_setmax_return=None
            if native_setmax_return is not None and any(lo<=addr<hi for lo,hi in native_setter_windows):return
            if stage3_case:
                if release_return is not None and addr==release_return:
                    release_events[-1]["after"]=item_pool_state();release_return=None;release_index=None
                if addr==windows["ITEM_endExistItemsOne"]["start"]:
                    stk=m.reg_read(UC_X86_REG_ESP);ret=read(stk);item=signed(read(stk+4))
                    if release_return is not None or ret not in (5384686,5384723) or item not in live_ids or read(ITEM_POOL+item*ITEM_STRIDE)!=1 or item in item_inventory.values() or item in loot_buffer(0):
                        stop(m,"unqualified_release",return_site=ret,item=item);return
                    release_return=ret;release_index=item;release_events.append({"site":ret,"item":item,"before":item_pool_state()})
                if release_return is not None and windows["ITEM_endExistItemsOne"]["start"]<=addr<windows["ITEM_endExistItemsOne"]["end"]:return
            if any(windows[x]["start"]<=addr<windows[x]["end"] for x in execute):return
            if is_follow and windows["CHAR_PetAddVariableAi"]["start"]<=addr<windows["CHAR_PetAddVariableAi"]["end"]:return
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
            elif is_ext and "CHAR_setInt" in labels and who in fixed and field in ((40,45,58,18) if is_follow else (40,45,58)) and field in fixed[who]:
                before=fixed[who][field];fixed[who][field]=args[4];value=1
                mutations.append({"kind":"int","actor":who,"field":field,"before":before,"after":args[4],"site":ret})
            elif is_ext and "CHAR_setWorkInt" in labels and who in work and field==77:
                before=work[who][field];work[who][field]=args[4];value=1
                mutations.append({"kind":"work","actor":who,"field":field,"before":before,"after":args[4],"site":ret})
            elif item_case and "CHAR_getItemIndex" in labels and who==8 and 5<=field<=14 and ret==5383085:
                value=item_inventory.get(field,-1)
            elif item_case and "ITEM_CHECKINDEX" in labels and ret==5383112 and who in (-1,101,102,103):
                value=int(who in item_inventory.values() and who!=-1)
            elif item_case and "ITEM_getWorkInt" in labels and ret==5383133 and args[0] in item_inventory.values() and args[1]==1:
                value=8+100  # controlled item ownership above fd bound
            elif item_case and "getFdnum" in labels and ret==5383140:
                value=10
            elif item_case and "CHAR_setItemIndex" in labels and ret==5383236 and who==8 and field in item_inventory and item_inventory[field]>0 and args[4]==-1:
                item_detaches.append({"actor":who,"slot":field,"item":item_inventory[field],"site":ret})
                item_inventory[field]=-1;value=1
            elif item_case and "rand" in labels and ret==5383253:
                value=item_case["raw_rng"];item_rng.append(value)
            elif overflow_stage2 and item_case and "initial_loot" in item_case and "rand" in labels and ret==5383354:
                value=item_case["raw_rng"];item_rng.append(value)
            elif stage3_case and "rand" in labels and ret==5383431:
                value=item_case.get("slot_rng",item_case["raw_rng"]);item_rng.append(value)
            elif stage3_case and "getFdnum" in labels and ret==5383526:
                value=10
            elif stage3_case and release_return is not None and "CHAR_getPlayerMaxNum" in labels and ret==5206712:
                value=10
            elif stage3_case and "CHAR_getItemIndex" in labels and ret in (5383634,5206954) and who in fixed and 0<=field<20:
                value=item_inventory.get(field,-1) if who==8 else -1
            elif is_ext and "CHAR_getItemIndex" in labels and who in fixed:value=-1
            elif is_ext and "ITEM_CHECKINDEX" in labels and who==-1:value=0
            elif is_pve and "memset" in labels and FIX<=args[0] and args[0]+args[2]<=FIX+SIZE and args[1]==0 and 0<=args[2]<=512:
                m.mem_write(args[0],bytes(args[2]));value=args[0]
            else:
                stop(m,"unqualified_call",function=site[0],site=ret,names=sorted(labels),args=args);return
            calls.append({"function":site[0],"site":ret,"names":sorted(labels),"args":args,"value":value})
            m.reg_write(UC_X86_REG_EAX,value&0xffffffff);m.reg_write(UC_X86_REG_ESP,stk+4);m.reg_write(UC_X86_REG_EIP,ret)
        def write(m,access,a,n,v,_):
            if stage3_case and release_return is not None and n==4:
                if a==6403632 or a in (ITEM_POOL+release_index*ITEM_STRIDE,ITEM_POOL+release_index*ITEM_STRIDE+1872):
                    release_writes.append([a if a==6403632 else a-ITEM_POOL,read(a),v]);return
            if stage3_case and (ITEM_POOL<=a<ITEM_POOL+ITEM_SIZE or a==6403632):
                stop(m,"unqualified_item_pool_write",address=a,size=n,value=v);return
            if is_pve and POOL<=a<POOL+10*STRIDE:
                who,offset=divmod(a-POOL,STRIDE)
                if native_setmax_return is not None and who==8 and offset==4+58*4 and n==4:
                    before=fixed[who][58];fixed[who][58]=signed(v)
                    mutations.append({"kind":"native_record","actor":who,"field":58,
                                      "before":before,"after":signed(v),"site":m.reg_read(UC_X86_REG_EIP)})
                    return
                stop(m,"unqualified_character_write",actor=who,offset=offset,size=n,value=v,pc=m.reg_read(UC_X86_REG_EIP));return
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
        first_ret=signed(cpu.reg_read(UC_X86_REG_EAX)) if returned else None
        first_returned=returned
        first_trace_len=len(trace)
        first_last_sites=trace[-20:]
        repeat=None
        if is_follow and returned:
            import copy
            snapshot=copy.deepcopy((fixed,work,flags))
            item_before_repeat=(dict(item_inventory),loot_buffer(0),loot_buffer(5),len(item_detaches),len(item_rng)) if item_case else None
            item_pool_before_repeat=item_pool_state() if stage3_case else None
            release_count_before_repeat=len(release_events)
            first_mutations=len(mutations);first_writes=len(writes)
            first_call_count=len(calls)
            # Same battle and character state; only reset stack/registers.
            cpu.context_restore(saved)
            put(SP,STOP);put(SP+4,idx);put(SP+8,LIST)
            cpu.reg_write(UC_X86_REG_ESP,SP);cpu.reg_write(UC_X86_REG_EBP,0);cpu.reg_write(UC_X86_REG_EFLAGS,2)
            returned=False
            hs=[cpu.hook_add(UC_HOOK_CODE,hook),cpu.hook_add(UC_HOOK_MEM_WRITE,write)]
            repeat_error=None
            try:cpu.emu_start(windows["BATTLE_AddExpItem"]["start"],0,count=30000)
            except Exception as exc:repeat_error=type(exc).__name__+": "+str(exc)
            finally:
                for h in hs:cpu.hook_del(h)
            repeat={"returned":returned,"return_value":signed(cpu.reg_read(UC_X86_REG_EAX)) if returned else None,
                    "error":repeat_error,"state_equal":snapshot==(fixed,work,flags),
                    "new_mutations":mutations[first_mutations:],"new_writes":writes[first_writes:],
                    "new_calls":calls[first_call_count:],"executed_count":len(trace)-first_trace_len}
            if item_case:
                repeat["item_state_equal"]=item_before_repeat==(dict(item_inventory),loot_buffer(0),loot_buffer(5),len(item_detaches),len(item_rng))
            if stage3_case:repeat["item_pool_equal"]=item_pool_before_repeat==item_pool_state() and release_count_before_repeat==len(release_events)
            returned=first_returned
        rows.append({"key":key,"battle_index":idx,"recipient_slot":recipient,"enemy_hp":hp,"controlled_flag":flag,
                     "returned":returned,"return_value":first_ret,
                     "error":error,"boundary":boundary,"calls":calls,"writes":writes,
                     "executed_count":first_trace_len,"last_sites":first_last_sites})
        if is_ext:
            rows[-1].update({"controlled_type54":typ,"recipient_level":lv,"mutations":mutations,
                            "fixed_after":fixed,"work_after":work,
                            "death_flag8_after":{str(who):flags[(who,8)] for who in fixed}})
        if is_pve:
            rows[-1].update({"pve_numeric_profile":{"player_side":player_side,"no_risk_word":risk,
                              "recipient_actor":recipient_actor,"template_field53":88,
                              "side_type_values":[int(side!=player_side) for side in (0,1)]},
                              "expected_pending_exp":(0 if hp>0 or flag else
                                100 if lv-20<=5 else max(1,100*(20-(lv-20))//15)),
                              "observed_pending_exp":work[recipient_actor][77],
                              "observed_kill_count":fixed[recipient_actor][45],
                              "enemy_exp_after":fixed[8][58]})
        if is_follow:
            rows[-1].update({"repeat":repeat,"initial_ai":follow_cases[key],
                            "observed_ai":fixed[9][18],
                            "native_ai_entered":any(windows["CHAR_PetAddVariableAi"]["start"]==a for a in trace),
                            "expected_ai":max(-10000,min(10000,follow_cases[key]+(20 if lv<20 else 1))) if recipient_slot==5 and not item_case else follow_cases[key]})
        if item_case:
            rows[-1].update({"item_case":item_case,"item_inventory_after":item_inventory,
                "item_detaches":item_detaches,"item_rng":item_rng,
                "owner_loot":loot_buffer(0),"pet_loot":loot_buffer(5),
                "owner_pending_exp":work[7][77],"pet_pending_exp":work[9][77],
                "owner_kill_count":fixed[7][45],"pet_kill_count":fixed[9][45]})
            if stage3_case:rows[-1].update({"item_pool_after":item_pool_state(),"release_events":release_events,"release_writes":release_writes})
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
    p.add_argument("--extended",action="store_true");p.add_argument("--pve",action="store_true");p.add_argument("--follow",action="store_true");p.add_argument("--items",action="store_true");p.add_argument("--overflow",action="store_true");p.add_argument("--overflow-stage2",action="store_true");p.add_argument("--overflow-stage3",action="store_true");p.add_argument("--baseline",type=Path)
    a=p.parse_args()
    if a.overflow_stage3:a.overflow_stage2=True
    if a.overflow_stage2:a.overflow=True
    if a.overflow:a.items=True
    cached=acquire(a.work)
    if a.baseline:
        baseline=derive(a.work,cached=cached)
        a.baseline.write_text(json.dumps(baseline,sort_keys=True)+"\n")
    r=derive(a.work,extended=a.extended or a.pve or a.follow or a.items,pve=a.pve or a.follow or a.items,follow=a.follow or a.items,items=a.items,overflow=a.overflow,overflow_stage2=a.overflow_stage2,overflow_stage3=a.overflow_stage3,cached=cached)
    if a.baseline:
        assert r["cases"][:10]==baseline["cases"]
    if a.pve or a.follow or a.items:
        prior=json.loads(Path("evidence/source-screen/recovered25-native-addexpitem-r2.json").read_bytes())
        assert json.loads(json.dumps(r["cases"][:30],sort_keys=True))==prior["cases"]
    if a.follow or a.items:
        prior=json.loads(Path("evidence/source-screen/recovered25-native-addexpitem-r3.json").read_bytes())
        assert json.loads(json.dumps(r["cases"][:53],sort_keys=True))==prior["cases"]
    if a.items:
        prior_raw=Path("evidence/source-screen/recovered25-native-addexpitem-r4.json").read_bytes()
        prior=json.loads(prior_raw)
        assert json.loads(json.dumps(r["cases"][:77],sort_keys=True))==prior["cases"]
        # Avoid re-archiving hundreds of kilobytes of identical rows.
        r={"schema":"stoneage.pet.recovered25.native_item_routing.r1","source":r["source"],
           "exe_sha256":r["exe_sha256"],"prior_r4_sha256":hashlib.sha256(prior_raw).hexdigest(),
           "retained_rows":77,"cases":r["cases"][77:],
           "scope":"Original AddExpItem with controlled external inventory accessor, item validity, owner field, fd bound, detach and raw CRT RNG. Native routing writes and reward/death body, no inventory delivery, overflow or full game. NPC locked.",
           "official_closures":0,"npc_locked":True}
    if a.overflow:
        prior_raw=Path("evidence/source-screen/recovered25-native-item-routing-r1.json").read_bytes()
        prior=json.loads(prior_raw)
        assert json.loads(json.dumps(r["cases"][:12],sort_keys=True))==prior["cases"]
        r={"schema":"stoneage.pet.recovered25.native_item_overflow_probe.r1","source":r["source"],
           "exe_sha256":r["exe_sha256"],"prior_item_sha256":hashlib.sha256(prior_raw).hexdigest(),
           "retained_rows":89,"cases":r["cases"][12:],
           "scope":"Full/sparse owner battle loot buffers, two drops, both sides and recipient types; native return or first unqualified external boundary. No assumed replacement/discard, final inventory delivery, or production admission.",
           "official_closures":0,"npc_locked":True}
    if a.overflow_stage2:
        prior_raw=Path("evidence/source-screen/recovered25-native-item-overflow-probe-r1.json").read_bytes()
        assert hashlib.sha256(prior_raw).hexdigest()=="fe3f2c0bd82bdf409db25b6543952d1f96c2cbb002cc1b22bd9a834af254f006"
        prior=json.loads(prior_raw)
        baseline=derive(a.work,extended=True,pve=True,follow=True,items=True,overflow=True,cached=cached)
        assert json.loads(json.dumps(baseline["cases"][89:],sort_keys=True))==prior["cases"]
        assert [v["key"] for v in r["cases"][:16]]==[v["key"] for v in prior["cases"]]
        r["baseline_probe_rows_replayed"]=16
        r["schema"]="stoneage.pet.recovered25.native_item_overflow_probe.r2"
        r["prior_probe_sha256"]=hashlib.sha256(prior_raw).hexdigest()
        r["controlled_overflow_rng_return_site"]=5383354
        r["scope"]="Add only exact observed overflow rand return site under controlled raw input; stop at any later unknown external boundary. No final inventory delivery or production admission."
    if a.overflow_stage3:
        prior_raw=Path("evidence/source-screen/recovered25-native-item-overflow-probe-r2.json").read_bytes()
        assert hashlib.sha256(prior_raw).hexdigest()=="92449dfb7c8294210ff9be364547d7ee7536afc922edcecbbe1cfb2e55b218f3"
        baseline2=derive(a.work,extended=True,pve=True,follow=True,items=True,overflow=True,overflow_stage2=True,cached=cached)
        assert json.loads(json.dumps(baseline2["cases"][89:],sort_keys=True))==json.loads(prior_raw)["cases"]
        r["schema"]="stoneage.pet.recovered25.native_item_overflow_probe.r3"
        r["prior_probe_r2_sha256"]=hashlib.sha256(prior_raw).hexdigest()
        r["stage2_probe_rows_replayed"]=16
        r["scope"]="Exact original AddExpItem plus previously verified native item release body with controlled inventory/character accessors and RNG; full/sparse fixtures, separate slot RNG. Stop at unknown calls/writes; not production admission or final delivery."
    # The prefix checks above do not cover the last item/overflow rows.
    # Compare the complete observations, excluding acquisition-page metadata.
    if a.overflow_stage3 or (a.items and not a.overflow):
        reference="native-item-overflow-probe-r3" if a.overflow_stage3 else "native-item-routing-r1"
        accepted=json.loads(Path(f"evidence/source-screen/recovered25-{reference}.json").read_bytes())
        if (r["exe_sha256"]!=accepted["exe_sha256"] or
                json.loads(json.dumps(r["cases"]))!=accepted["cases"]):
            raise ValueError(f"{reference}: observations differ from the accepted fixture")
    print(json.dumps(r,sort_keys=True))
