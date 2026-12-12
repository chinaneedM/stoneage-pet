"""Observe exact recovered25 player compliance on controlled raw records.

Keep the prior actor and empty-equipment evidence, including the stopped
second-store replay. Admit direct post-equipment calls only at their
recorded sites. Stop on unknown code or effects. No formula substitutes.
"""
import argparse,hashlib,json,struct
from collections import defaultdict
from pathlib import Path
from tools.pet_recovered25_exact_member_recovery import acquire
from tools.pet_recovered25_wild_birth_preflight import code_symbols
from tools.pet_recovered25_wild_birth_replay import map_image

def derive(work):
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_OP_REG
    from unicorn import x86_const as ux
    import pefile
    from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ
    from unicorn.x86_const import UC_X86_REG_EAX,UC_X86_REG_EIP,UC_X86_REG_ESP,UC_X86_REG_EBP,UC_X86_REG_EFLAGS,UC_X86_REG_FPCW
    exe,source=acquire(work);raw=exe.read_bytes()
    assert hashlib.sha256(raw).hexdigest()=="d5b08dbcbf9e8736ba8598e38e5901f123d2bff544a9cae53a9ff88ce1971e00"
    prior_raw=Path("evidence/source-screen/recovered25-native-getexpgold-entry-r6.json").read_bytes()
    assert hashlib.sha256(prior_raw).hexdigest()=="2ef53ef90f67522bf4b5d8ad26e5f8b043360b9ecc846661861a4d712afbe214"
    prior=json.loads(prior_raw)
    # This is a three-argument call. The previous native gold setter
    # leaves its field/value words in the outgoing stack scratch area;
    # preserve them as evidence but do not mistake them for new arguments.
    assert len(prior["cases"][10:])==18
    for v in prior["cases"][10:]:
        assert len(v["boundary"])==1
        b=v["boundary"][0]
        assert b["kind"]=="unqualified_call" and b["names"]==["CHAR_complianceParameter"]
        assert b["site"]==5368482 and b["target"]==4425792 and b["args"][:3]==[7,5926920,2909]
        assert b["args"][3:]==[9,v["gold_record_after"]]

    names=defaultdict(set);labels=defaultdict(set);starts=defaultdict(set)
    for n,a,k,st,sec in code_symbols(raw):
        label=n.lstrip("_");names[label].add((a,sec));labels[a].add(label)
        if n.startswith("_") and (k&32 or st in (2,3)):starts[sec].add(a)
    def window(k):
        (lo,sec),=names[k];hi=min(x for x in starts[sec] if x>lo)
        assert 0<hi-lo<=65536
        return lo,hi
    root="CHAR_complianceParameter";start,end=window(root);assert start==0x438840 and end<=0x4398e0
    # Extend only the first observed setter boundary. The earlier read-only
    # probe is archived exactly, and all other unknown effects still stop.
    allowed={root:(start,end)}
    for k in ("CHAR_CHECKINDEX","CHAR_getInt","CHAR_getWorkInt","CHAR_getFlg","CHAR_getItemIndex",
              "CHAR_getCharPointer","CHAR_CHECKITEMINDEX","CHAR_getCharPetElement","ITEM_CHECKINDEX"):
        if len(names[k])==1:allowed[k]=window(k)
    allowed["prior_char_check"]=(0x42d960,0x42d998)
    prior_probe_raw=Path("evidence/source-screen/recovered25-native-player-compliance-r1.json").read_bytes()
    assert hashlib.sha256(prior_probe_raw).hexdigest()=="7f55f92f0c6c5582bc834c77644dc5e4c90b622b60ea79492a4c22bdda7489e1"
    prior_probe=json.loads(prior_probe_raw)
    assert len(prior_probe["cases"])==6 and prior_probe["returns"]==0
    assert all(not v["writes"] and not v["changed_words"] and v["boundary"][0]["address"]==0x42de30 for v in prior_probe["cases"])
    setter=window("CHAR_setWorkInt");assert setter[0]==0x42de30
    allowed["CHAR_setWorkInt"]=setter
    # R2 establishes the exact first unqualified call after work writes.
    # Admit only its original symbol window; never stub equip effects.
    r2_raw=Path("evidence/source-screen/recovered25-native-player-compliance-r2.json").read_bytes()
    assert hashlib.sha256(r2_raw).hexdigest()=="66313162fd1c28e6664654e8a297e01ec3ea59417d323e312338cc98990c0345"
    r2=json.loads(r2_raw)
    assert len(r2["cases"])==6 and r2["returns"]==0
    for old in r2["cases"]:
        assert old["whole_actor_write_oracle_matches"] and len(old["writes"])==34
        assert len(old["boundary"])==1 and old["boundary"][0]["address"]==0x4fa990
        assert old["boundary"][0]["names"]==["ITEM_equipEffect"]
    equip=window("ITEM_equipEffect");assert equip[0]==0x4fa990
    allowed["ITEM_equipEffect"]=equip
    r5_raw=Path("evidence/source-screen/recovered25-native-player-compliance-r5.json").read_bytes()
    assert hashlib.sha256(r5_raw).hexdigest()=="35a8077b4cbed01b8cdc41b1114da7afb3e05569ca2c0c89bb935c5011536a04"
    r5=json.loads(r5_raw)
    assert len(r5["cases"])==6 and r5["returns"]==0
    for old in r5["cases"]:
        b,=old["boundary"]
        assert b["address"]==0x4faef0 and b["names"]==["Other_DefcharWorkInt"]
        assert b["return_site"]==4427935 and b["args"][0]==old["actor"]
    r6_raw=Path("evidence/source-screen/recovered25-native-player-compliance-r6.json").read_bytes()
    assert hashlib.sha256(r6_raw).hexdigest()=="c0463ca8c8963abbbef20b14f08c54ae3b37dc93d5abc103c126955126959ae2"
    r6=json.loads(r6_raw)
    assert len(r6["cases"])==6 and not r6["returns"]
    r7_raw=Path("evidence/source-screen/recovered25-native-player-compliance-r7.json").read_bytes()
    assert hashlib.sha256(r7_raw).hexdigest()=="e98dfcc62ed174323b13d4efec617ebd7b927e25a237b295a685fe820aac0bbd"
    r7=json.loads(r7_raw)
    assert len(r7["cases"])==len(r7["field145_controls"])==6 and not r7["returns"]
    for old,control in zip(r7["cases"],r7["field145_controls"],strict=True):
        assert old["field_calls"]==control["field_calls"] and old["boundary"]==control["boundary"]
        assert old["field_calls"][5]=={"actor":old["actor"],"field":87,"site":4428510}
        assert old["slot_returns"]==[{"slot":0,"eax":0xffffffff}]
    r8_raw=Path("evidence/source-screen/recovered25-native-player-compliance-r8.json").read_bytes()
    assert hashlib.sha256(r8_raw).hexdigest()=="84d07156b6abaaf05819d06737a13109f8e6b4e260d076a7ccd3d0ef64937e78"
    r8=json.loads(r8_raw)
    assert len(r8["field87_controls"])==12 and not r8["returns"]
    image_fn=0x449030
    for old in r6["cases"]:
        b,=old["boundary"]
        assert b["address"]==image_fn and b["names"]==["CHAR_getNewImagenumberFromEquip"]
        assert b["return_site"]==4428334 and old["other_def_return_observed"]
    # R5 direct caller plus the same member's integer setter (GetExpGold R6)
    # and empty roster getter (starter grant). Never substitute a call result.
    direct={0x4faef0:"Other_DefcharWorkInt",0x42dcf0:"CHAR_setInt",0x42ea10:"CHAR_getCharPet",
            image_fn:"CHAR_getNewImagenumberFromEquip"}
    for address,name in direct.items():
        allowed[name]=window(name)
        assert allowed[name][0]==address
    reader=Uc(UC_ARCH_X86,UC_MODE_32);map_image(reader,raw)
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    contracts={}
    for k,(lo,hi) in allowed.items():
        body=bytes(reader.mem_read(lo,hi-lo));ins=list(cs.disasm(body,lo))
        calls=[{"site":v.address,"return":v.address+v.size,"target":v.operands[0].imm,
                "names":sorted(labels[v.operands[0].imm])} for v in ins
                if v.mnemonic=="call" and v.operands and v.operands[0].type==X86_OP_IMM]
        contracts[k]={"start":lo,"end":hi,"body_sha256":hashlib.sha256(body).hexdigest(),"calls":calls}
    for earlier in (r5,r6,r7,r8):
        assert all(contracts[k]==v for k,v in earlier["contracts"].items())
    assert all(contracts["CHAR_setInt"][k]==prior["gold_setter_contract"][k] for k in ("start","end","body_sha256"))
    calls={c["site"]:c for c in r5["contracts"][root]["calls"] if c["target"] in direct}
    assert {c["target"] for c in calls.values()}==set(direct)
    r3_raw=Path("evidence/source-screen/recovered25-native-player-compliance-r3.json").read_bytes()
    assert hashlib.sha256(r3_raw).hexdigest()=="16b6b61725ea1cba9e13d4fdf88b0e12dcb1f746a8ac24311a0cbc367f7632d9"
    r3=json.loads(r3_raw)
    GADDR,GPC=5801448,5220784
    assert len(r3["cases"])==6 and r3["returns"]==0
    for old in r3["cases"]:
        assert old["prior_r2_write_prefix_matches"] and old["whole_actor_write_oracle_matches"]
        assert old["boundary"]==[{"kind":"unqualified_write","address":GADDR,"pc":GPC,"size":4,"value":0}]
    pe=pefile.PE(data=raw)
    image_base=pe.OPTIONAL_HEADER.ImageBase
    image_size=pe.OPTIONAL_HEADER.SizeOfImage
    section=pe.get_section_by_rva(GADDR-image_base)
    assert section is not None and section.Characteristics & 0x80000000
    assert GADDR+4<=image_base+section.VirtualAddress+max(section.Misc_VirtualSize,section.SizeOfRawData)
    assert equip[0]<=GPC<equip[1]
    instruction,=list(cs.disasm(bytes(reader.mem_read(GPC,15)),GPC,count=1))
    assert instruction.mnemonic=="mov" and instruction.operands[0].type==X86_OP_MEM
    dest,src=instruction.operands
    assert dest.size==4 and not dest.mem.segment and instruction.addr_size==4
    assert dest.mem.scale in (1,2,4,8) and src.type in (X86_OP_IMM,X86_OP_REG)
    # R3 proves an effective address, not an absolute addressing mode.
    # Independently reconstruct the operand from the *pre-instruction* registers.
    def reg_name(reg):
        if not reg:return None
        name=instruction.reg_name(reg)
        assert name in ("eax","ebx","ecx","edx","esi","edi","esp","ebp")
        return name
    base_reg,index_reg=reg_name(dest.mem.base),reg_name(dest.mem.index)
    source_reg=reg_name(src.reg) if src.type==X86_OP_REG else None
    def predict_store(m):
        def value(name):
            return m.reg_read(getattr(ux,"UC_X86_REG_"+name.upper())) if name else 0
        b,i=value(base_reg),value(index_reg)
        data=value(source_reg) if source_reg else src.imm
        return {"base":b,"index":i,"address":(b+i*dest.mem.scale+dest.mem.disp)&0xffffffff,
                "value":data&0xffffffff}
    global_contract={"address":GADDR,"pc":GPC,"size":4,"value":0,
        "section":section.Name.rstrip(b"\x00").decode("ascii"),"section_rva":section.VirtualAddress,
        "section_characteristics":section.Characteristics,"instruction_sha256":hashlib.sha256(bytes(instruction.bytes)).hexdigest(),
        "instruction":instruction.mnemonic+" "+instruction.op_str,
        "base_register":base_reg,"index_register":index_reg,"scale":dest.mem.scale,
        "displacement":dest.mem.disp,"source_register":source_reg}
    r4_raw=Path("evidence/source-screen/recovered25-native-player-compliance-r4.json").read_bytes()
    assert hashlib.sha256(r4_raw).hexdigest()=="78c7b0fe284f094bd5bbee9db4e04f2192cc26b493b5025d6651dba08bd0db77"
    r4=json.loads(r4_raw)
    assert r4["global_contract"]==global_contract and len(r4["cases"])==6
    assert global_contract["base_register"]=="edx" and not index_reg and dest.mem.disp==0
    assert src.type==X86_OP_IMM and src.imm==0
    # The second attempted address is evidence of one stride, not a bound.
    # Decode the actual loop, then require the register sequence and exit.
    for old in r4["cases"]:
        assert old["image_before_unknown_write_matches"] and not old["image_after_stop_matches"]
        assert old["boundary"]==[{"kind":"unqualified_write","address":GADDR+24,"size":4,"pc":GPC,"value":0}]
    block=list(cs.disasm(bytes(reader.mem_read(equip[0],GPC+32-equip[0])),equip[0]))
    idx=next(i for i,x in enumerate(block) if x.address==GPC)
    # The EDX initializer precedes the local REP STOSD and the EAX seed.
    init,clear,seed,store,step,dec,branch=block[idx-3:idx+4]
    shape=[(x.mnemonic,x.op_str) for x in block[idx-3:idx+4]]
    assert init.mnemonic=="mov" and init.operands[0].reg==dest.mem.base and init.operands[1].imm==GADDR,shape
    assert clear.mnemonic=="rep stosd",shape
    assert step.mnemonic=="add" and step.operands[0].reg==dest.mem.base and step.operands[1].imm==24,shape
    assert dec.mnemonic=="dec" and dec.operands[0].type==X86_OP_REG and dec.operands[0].size==4,shape
    counter=dec.operands[0].reg
    assert branch.mnemonic=="jns" and branch.operands[0].imm==GPC,shape
    assert seed.mnemonic=="mov" and seed.operands[0].reg==counter and seed.operands[1].type==X86_OP_IMM,shape
    assert reg_name(counter)=="eax" and seed.operands[1].imm==21,shape
    initial=seed.operands[1].imm
    count=initial+1  # post-decrement JNS executes the zero-counter iteration
    exit_pc=branch.address+branch.size
    limit=GADDR+24*(count-1)+4
    assert limit<=image_base+section.VirtualAddress+section.Misc_VirtualSize
    counter_reg=getattr(ux,"UC_X86_REG_"+reg_name(counter).upper())
    loop={"first":GADDR,"stride":24,"words":count,"end_exclusive":limit,
          "counter":reg_name(counter),"seed":initial,"seed_pc":seed.address,
          "branch":branch.mnemonic,"exit":exit_pc,
          "body_sha256":hashlib.sha256(bytes(reader.mem_read(init.address,exit_pc-init.address))).hexdigest()}
    POOL=0x20000000;STACK=0x21000000;ITEM=0x22000000;TOP=STACK+0x40000;STOP=STACK+0x3f000
    STRIDE=0x24a4;WORK=0x1f74;N=10;SIZE=(N*STRIDE+4095)&~4095
    rows=[];stopped=[];counterfactuals=[]
    # All numeric fixture values deliberately explicit; no assertion that
    # these are a natural player creation record or historical attributes.
    for actor in (1,4,7):
        fixtures=(("baseline",100,[500,500,700,500,0]),("higher_stats",1000000,[900,800,700,600,0]))
        for (variant,gold,base),mode in ((f,s) for f in fixtures for s in ("r4","original","last_slot","minus_one")):
            replay_stop=mode=="r4"
            cpu=Uc(UC_ARCH_X86,UC_MODE_32);map_image(cpu,raw)
            cpu.mem_map(POOL,SIZE);cpu.mem_map(STACK,TOP-STACK);cpu.mem_map(ITEM,0x1000)
            def put(a,*v):cpu.mem_write(a,struct.pack("<"+"I"*len(v),*(i&0xffffffff for i in v)))
            def read(a):return struct.unpack("<i",bytes(cpu.mem_read(a,4)))[0]
            put(0x5ab500,N);put(0x6c63f0,POOL)
            put(0x61b640,ITEM);put(0x61b650,1);put(0x61b630,0)
            rec=POOL+actor*STRIDE;put(rec,1)
            fixed={8:20,9:gold,10:20,11:20,54:1,58:100,79:0}
            fixed.update(dict(zip(range(12,17),base)))
            for k,v in fixed.items():put(rec+4+4*k,v)
            for slot in range(20):put(rec+0x4c0+4*slot,-1)
            for slot in range(5):put(rec+0x1cbc+4*slot,-1)
            put(rec+WORK+83*4,-1)
            # The failed fixture selected empty slot 0. Keep it unchanged and
            # test a single numeric input independently, without assigning a default.
            field87=rec+4+87*4
            assert read(field87)==0
            selector={"last_slot":4,"minus_one":-1}.get(mode,0)
            if selector:put(field87,selector)
            before=bytes(cpu.mem_read(POOL,N*STRIDE));item_before=bytes(cpu.mem_read(ITEM,0x1000))
            if mode=="original":original_input=before
            if selector:
                control=bytearray(original_input)
                struct.pack_into("<i",control,field87-POOL,selector)
                assert control==before
            sp=STACK+0x30000;put(sp,STOP,actor,5926920,2909)
            for reg,v in ((UC_X86_REG_ESP,sp),(UC_X86_REG_EBP,0),(UC_X86_REG_EFLAGS,2),(UC_X86_REG_FPCW,0x037f)):cpu.reg_write(reg,v)
            boundary=[];writes=[];trace=[];error=None;global_writes=[];image_at_boundary=[]
            image_before=bytes(cpu.mem_read(image_base,image_size))
            predictions=[];global_reads=[];loop_exit=[];post_calls=[]
            old5,=[v for v in r5["cases"] if v["actor"]==actor and v["variant"]==variant]
            old6,=[v for v in r6["cases"] if v["actor"]==actor and v["variant"]==variant]
            image_call={};field_calls=[];slot_returns=[];field1=[]
            if selector:
                control8,=[w for w in r8["field87_controls"] if w["actor"]==actor and
                           w["variant"]==variant and w["only_input_delta"]["to"]==selector]
            def compare_state(m,old):
                assert trace[-15:]==old["last_sites"] and len(trace)==old["executed_count"]
                checkpoint=bytearray(before)
                for w in old["changed_words"]:
                    assert w["actor"]==actor
                    struct.pack_into("<I",checkpoint,actor*STRIDE+w["offset"],w["after"])
                assert bytes(m.mem_read(POOL,N*STRIDE))==checkpoint
                checkpoint=bytearray(image_before)
                for w in old["global_writes"]:
                    struct.pack_into("<I",checkpoint,w["address"]-image_base,w["after"])
                assert bytes(m.mem_read(image_base,image_size))==checkpoint
                assert bytes(m.mem_read(ITEM,0x1000))==item_before
                assert global_reads==old["global_reads"] and writes==old["writes"]
            def observe_read(m,access,a,n,v,_):
                if a<limit and a+n>GADDR:
                    global_reads.append({"address":a,"size":n,"pc":m.reg_read(UC_X86_REG_EIP)})
            def hook(m,a,n,_):
                if a==allowed["CHAR_getInt"][0] and image_call.get("returned"):
                    cur=m.reg_read(UC_X86_REG_ESP)
                    who,field=read(cur+4),read(cur+8)
                    field_calls.append({"site":trace[-1],"actor":who,"field":field})
                    if who!=actor:
                        boundary.append({"kind":"unqualified_actor_read","address":a,**field_calls[-1]})
                        m.emu_stop();return
                if a==4428527:
                    assert post_calls[-1]["entry"]==0x42ea10
                    slot_returns.append({"slot":post_calls[-1]["stack_words"][1],
                                         "eax":m.reg_read(UC_X86_REG_EAX)})
                if a in direct:
                    cur=m.reg_read(UC_X86_REG_ESP)
                    call=calls.get(trace[-1])
                    args=[read(cur+4*i) for i in range(1,6)]
                    valid=call and call["target"]==a and call["return"]==read(cur)
                    if a==0x4faef0:
                        valid=valid and not post_calls and args==old5["boundary"][0]["args"]
                        compare_state(m,old5)
                    elif a==image_fn:
                        # These are the five observed words, not a claim of five arguments.
                        valid=valid and not image_call and args==old6["boundary"][0]["args"]
                        assert post_calls==old6["post_equipment_calls"]
                        compare_state(m,old6)
                        image_call.update(entry_sp=cur,write_count=len(writes),returned=False)
                    elif a==0x42dcf0:
                        if selector==-1 and read(cur)==4429777:
                            prior_call,=control8["boundary"]
                            assert prior_call["return_site"]==read(cur) and prior_call["address"]==a
                            assert args==prior_call["stack_words"]==[5852632,3030,actor,1,0]
                            assert len(trace)==control8["executed_count"] and trace[-15:]==control8["last_sites"]
                            assert not field1 and not slot_returns and writes==old6["writes"]
                            field1.append({"sp":cur,"returned":False})
                        else:
                            valid=valid and args[2]==actor and args[3] in (10,11)
                    else:
                        valid=valid and args[0]==actor and 0<=args[1]<5
                    if not valid:
                        boundary.append({"kind":"unqualified_call","address":a,"names":[direct[a]],
                                         "return_site":read(cur),"stack_words":args})
                        m.emu_stop();return
                    post_calls.append({"entry":a,"site":trace[-1],"return_site":read(cur),
                                       "stack_words":args,"actor_writes_before":len(writes)})
                if a==4429777:
                    assert len(field1)==1 and m.reg_read(UC_X86_REG_ESP)==field1[0]["sp"]+4
                    assert len(writes)==90 and writes[-1]["offset"]==8 and read(rec+8)==0
                    field1[0].update(returned=True,eax=m.reg_read(UC_X86_REG_EAX))
                if a==4428334:
                    assert image_call and not image_call["returned"]
                    assert m.reg_read(UC_X86_REG_ESP)==image_call["entry_sp"]+4
                    assert len(writes)==image_call["write_count"]
                    image_call.update(returned=True,eax=m.reg_read(UC_X86_REG_EAX))
                if not any(lo<=a and a+n<=hi for lo,hi in allowed.values()):
                    cur=m.reg_read(UC_X86_REG_ESP)
                    boundary.append({"kind":"unqualified_code","address":a,"names":sorted(labels[a]),"return_site":read(cur),
                                     "args":[read(cur+4*i) for i in range(1,6)]});m.emu_stop();return
                if a==GPC:
                    i=len(predictions)
                    assert i<count and n==instruction.size and len(global_writes)==i
                    assert m.reg_read(counter_reg)==initial-i
                    predictions.append(predict_store(m))
                    assert predictions[-1]["address"]==GADDR+24*i and predictions[-1]["value"]==0
                if a==exit_pc:
                    assert len(global_writes)==count and init.address in trace and seed.address in trace
                    assert trace[-4*count:]==[GPC,step.address,dec.address,branch.address]*count
                    assert m.reg_read(counter_reg)==(initial-count)&0xffffffff
                    loop_exit.append(True)
                trace.append(a)
            def write(m,access,a,n,v,_):
                if STACK<=a and a+n<=TOP:return
                # Strict physical field range, record-scoped. This admits
                # observed derived fields but does not label them semantically.
                pc=m.reg_read(UC_X86_REG_EIP)
                work_store=setter[0]<=pc<setter[1] and rec+WORK<=a and a+n<=rec+STRIDE and (a-rec-WORK)%4==0
                exact_field1=field1 and not field1[0]["returned"] and a==rec+8 and v==0 and len(writes)==89
                int_store=allowed["CHAR_setInt"][0]<=pc<allowed["CHAR_setInt"][1] and (a in (rec+4+10*4,rec+4+11*4) or exact_field1)
                if n==4 and (work_store or int_store):
                    if int_store:
                        last=post_calls[-1]
                        assert last["entry"]==0x42dcf0 and last["stack_words"][3:]==[(a-rec-4)//4, v if v<2**31 else v-2**32]
                    writes.append({"offset":a-rec,"before":read(a),"after":v&0xffffffff,"pc":pc});return
                i=len(global_writes)
                if pc==GPC and n==4 and v==0 and i<(1 if replay_stop else count) and a==GADDR+i*24:
                    prediction=predictions[i]
                    assert (prediction["address"],prediction["value"])==(a,v)
                    global_writes.append({"address":a,"pc":pc,"size":n,"before":read(a),"after":v})
                    return
                # A stopped Unicorn store may complete; preserve the pre-store image.
                image_at_boundary.append(bytes(m.mem_read(image_base,image_size)))
                boundary.append({"kind":"unqualified_write","address":a,"size":n,"value":v,"pc":pc})
                m.emu_stop()
            hs=[cpu.hook_add(UC_HOOK_CODE,hook),cpu.hook_add(UC_HOOK_MEM_WRITE,write),
                cpu.hook_add(UC_HOOK_MEM_READ,observe_read,begin=GADDR-15,end=limit-1)]
            try:cpu.emu_start(start,STOP,count=50000)
            except Exception as exc:error=type(exc).__name__+": "+str(exc)
            finally:
                for h in hs:cpu.hook_del(h)
            returned=cpu.reg_read(UC_X86_REG_EIP)==STOP and cpu.reg_read(UC_X86_REG_ESP)==sp+4
            after=bytes(cpu.mem_read(POOL,N*STRIDE))
            # Compare the complete actor array against sequential observed writes.
            # A stopped unknown write is not silently accepted by the oracle.
            expected=bytearray(before)
            for w in writes:
                off=actor*STRIDE+w["offset"]
                assert struct.unpack_from("<I",expected,off)[0]==(w["before"]&0xffffffff)
                struct.pack_into("<I",expected,off,w["after"])
            oracle_matches=bytes(expected)==after
            changed=[]
            for i in range(0,N*STRIDE,4):
                old,new=struct.unpack_from("<I",before,i)[0],struct.unpack_from("<I",after,i)[0]
                if old!=new:changed.append({"actor":i//STRIDE,"offset":i%STRIDE,"before":old,"after":new})
            old,=[v for v in r2["cases"] if v["actor"]==actor and v["variant"]==variant]
            prior_prefix_matches=(writes[:len(old["writes"])]==old["writes"] and fixed=={int(k):v for k,v in old["fixed_numeric_inputs"].items()})
            old3,=[v for v in r3["cases"] if v["actor"]==actor and v["variant"]==variant]
            prior_r3_prefix=(writes[:len(old3["writes"])]==old3["writes"] and trace[:old3["executed_count"]][-15:]==old3["last_sites"])
            image_expected=bytearray(image_before)
            for g in global_writes:
                off=g["address"]-image_base
                assert struct.unpack_from("<i",image_expected,off)[0]==g["before"]
                struct.pack_into("<I",image_expected,off,g["after"])
            image_after=bytes(cpu.mem_read(image_base,image_size))
            pre_unknown_matches=bytes(image_expected)==(image_at_boundary[0] if image_at_boundary else image_after)
            old4,=[v for v in r4["cases"] if v["actor"]==actor and v["variant"]==variant]
            assert trace[:old4["executed_count"]][-15:]==old4["last_sites"]
            assert predictions[:2]==old4["store_operands"] and global_writes[:1]==old4["global_writes"]
            assert writes[:len(old4["writes"])]==old4["writes"]
            if replay_stop:
                assert not error and not returned and boundary==old4["boundary"] and pre_unknown_matches
                assert len(trace)==old4["executed_count"] and writes==old4["writes"] and not global_reads
                assert oracle_matches and after==bytes(expected) and bytes(cpu.mem_read(ITEM,0x1000))==item_before
                off=GADDR+24-image_base
                second_before=struct.unpack_from("<I",image_expected,off)[0]
                assert second_before!=0
                struct.pack_into("<I",image_expected,off,0)
                assert bytes(image_expected)==image_after
                stopped.append({"actor":actor,"variant":variant,"second_before":second_before,
                                "image_matches_only_second_store_added":True})
                continue
            assert loop_exit==[True] and len(global_writes)==count and len(predictions)==count
            assert (global_writes[1]["before"]&0xffffffff)==stopped[-1]["second_before"]
            assert trace[:old5["executed_count"]][-15:]==old5["last_sites"]
            assert trace[old5["executed_count"]]==0x4faef0 and post_calls[0]["actor_writes_before"]==77
            assert global_writes==old5["global_writes"]
            assert trace[old6["executed_count"]]==image_fn
            if selector:
                assert prior_prefix_matches and prior_r3_prefix and oracle_matches and pre_unknown_matches
                assert not error and (returned or boundary) and bytes(cpu.mem_read(ITEM,0x1000))==item_before,(error,boundary,trace[-10:])
                assert read(rec+4+9*4)==gold and read(rec+4+58*4)==100 and read(field87)==selector
                assert all(w["actor"]==actor for w in changed)
                if selector==4:
                    assert not field1 and boundary==control8["boundary"] and slot_returns==control8["slot_returns"]
                else:
                    assert field1 and field1[0]["returned"] and not slot_returns
                counterfactuals.append({"actor":actor,"variant":variant,"only_input_delta":{"integer_field":87,"from":0,"to":selector},
                    "field1_calls":field1,
                    "field87_reads":[w for w in field_calls if w["field"]==87],
                    "slot_returns":slot_returns,"numeric_image_call":image_call,
                    "post_calls":post_calls[len(old6["post_equipment_calls"]):],"writes_after_r6":writes[89:],
                    "changed_words":changed,"returned":returned,"return_value":cpu.reg_read(UC_X86_REG_EAX) if returned else None,
                    "boundary":boundary,"executed_count":len(trace),"last_sites":trace[-15:],
                    "whole_actor_write_oracle_matches":oracle_matches,"whole_image_matches":bytes(image_expected)==image_after})
                continue
            assert read(field87)==0
            old7,=[v for v in r7["cases"] if v["actor"]==actor and v["variant"]==variant]
            assert field_calls==old7["field_calls"] and slot_returns==old7["slot_returns"]
            assert trace[-15:]==old7["last_sites"] and len(trace)==old7["executed_count"]
            assert writes==old7["writes"] and boundary==old7["boundary"] and post_calls==old7["post_equipment_calls"]
            rows.append({"prior_r3_prefix_matches":prior_r3_prefix,
                         "prior_r7_zero_replayed":True,"slot_returns":slot_returns,"integer_field87":0,
                         "prior_r6_prefix_matches":True,"numeric_image_call":image_call,
                         "prior_r5_prefix_matches":True,"post_equipment_calls":post_calls,
                         "other_def_return_observed":4427935 in trace,
                         "prior_r4_prefix_matches":True,"loop_exit_verified":True,
                         "store_operands":predictions,"global_reads":global_reads,
                         "global_writes":global_writes,"image_before_unknown_write_matches":pre_unknown_matches,
                         "image_after_stop_matches":bytes(image_expected)==image_after,
                         "prior_r2_write_prefix_matches":prior_prefix_matches,
                         "equip_entry_executed":equip[0] in trace,
                         "equip_instruction_count":sum(equip[0]<=a<equip[1] for a in trace),
                         "actor":actor,"variant":variant,"fixed_numeric_inputs":fixed,"empty_equipment_and_bag":True,
                         "returned":returned,"return_value":cpu.reg_read(UC_X86_REG_EAX) if returned else None,
                         "boundary":boundary,"error":error,"writes":writes,"changed_words":changed,
                         "whole_actor_write_oracle_matches":oracle_matches,
                         "gold_before":gold,"gold_after":read(rec+4+9*4),"exp_before":100,"exp_after":read(rec+4+58*4),
                         "item_pool_unchanged":bytes(cpu.mem_read(ITEM,0x1000))==item_before,
                         "other_actors_unchanged":all(v["actor"]==actor for v in changed),
                         "executed_count":len(trace),"last_sites":trace[-15:]})
    return {"schema":"stoneage.pet.recovered25.native_player_compliance_probe.r9","source":source,
            "prior_r8_report_sha256":hashlib.sha256(r8_raw).hexdigest(),
            "field87_controls":counterfactuals,"prior_r7_report_sha256":hashlib.sha256(r7_raw).hexdigest(),
            "prior_r6_report_sha256":hashlib.sha256(r6_raw).hexdigest(),
            "prior_r5_report_sha256":hashlib.sha256(r5_raw).hexdigest(),
            "initialization_loop":loop,"r4_stop_replays":stopped,"prior_r4_report_sha256":hashlib.sha256(r4_raw).hexdigest(),
            "global_contract":global_contract,"prior_r3_report_sha256":hashlib.sha256(r3_raw).hexdigest(),
            "prior_r2_report_sha256":hashlib.sha256(r2_raw).hexdigest(),
            "prior_gold_write_report_sha256":hashlib.sha256(prior_raw).hexdigest(),
            "prior_read_only_probe_sha256":hashlib.sha256(prior_probe_raw).hexdigest(),"contracts":contracts,"cases":rows,
            "returns":sum(v["returned"] for v in rows),
            "scope":"Recovered25 player compliance on controlled empty equipment, bag and roster records. Exact initialization loop, stopped-store replay, direct post-equipment calls, bounded actor writes and paired synthetic integer 87 inputs. No natural selector default assumed. No equipped-item behavior, native payout join or official claim.",
            "official_closures":0,"npc_locked":True}
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--work",required=True);a=p.parse_args()
    print(json.dumps(derive(a.work),sort_keys=True))
