"""Execute recovered25 event predicates on controlled flag words.

Compare the native dispatcher and flag helpers with the existing fixed-descendant
condition model. The five-argument dispatcher convention is a source hypothesis,
not an asserted binary fact. Unknown calls stop; no synthetic quest success.
"""
import argparse
from collections import defaultdict
from hashlib import sha256
import itertools
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as cap
from tools.pet_recovered25_wild_birth_replay import map_image
from tools.pet_recovered25_wild_birth_preflight import code_symbols
from tools.stoneage_exchangeman_condition_model import ExchangeState, evaluate_term, evaluate_event_expression

ROOT=Path(__file__).resolve().parents[1]
POOL=0x20000000
STACK=0x21000000
STOP=STACK+0x7000
TOKEN=STACK+0x6000
N=5
ACTOR=1
FLAGS=(4,69,70)
PRIOR_SHA="302a9fa1749135669dff7fddf295963dff2ea427dfb291825130be8af4832128"
MODEL_BLOB="4479740184627fd31c7d474c58b73b3269f91ab7"
GATE="ENDEV=4&ENDEV=69&NOWEV=70"
END_FIELDS={4:(67,16),69:(69,32),70:(69,64)}
NOW_FIELDS={4:(73,16),69:(75,32),70:(75,64)}
DISPATCH=4887328
END_SET=0x4900d0


def derive(archive,exe,*,compound=False,selection=False):
    if selection:compound=True
    stack_size=0x40000 if selection else 0x8000
    stack_top=STACK+stack_size
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_REG_EBP
    from unicorn import Uc,UcError,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
    from unicorn.x86_const import (UC_X86_REG_EAX,UC_X86_REG_EIP,UC_X86_REG_ESP,
        UC_X86_REG_EBP,UC_X86_REG_EFLAGS,UC_X86_REG_FPCW)
    raw=exe.read_bytes()
    _,take,_,_,_=cap.original_image(raw,cap.SYMBOLS)
    cap.verify_archive(archive,json.loads(cap.REPORT.read_bytes())["source_member"],raw)
    prior=(ROOT/"evidence/source-screen/recovered25-helper718-native-flags.json").read_bytes()
    assert sha256(prior).hexdigest()==PRIOR_SHA
    j=json.loads(prior)
    assert j["all_target_named_clear_toggles_verified"] and j["coexistence_and_actor_isolation_verified"]
    assert all(4+4*NOW_FIELDS[x["flag"]][0]==x["offset"] and NOW_FIELDS[x["flag"]][1]==x["mask"] for x in j["now_flag_checks"])
    model=(ROOT/".shared-governance/tools/stoneage_exchangeman_condition_model.py").read_bytes()
    from hashlib import sha1
    assert sha1(b"blob "+str(len(model)).encode()+b"\0"+model).hexdigest()==MODEL_BLOB
    labels=defaultdict(set);names=defaultdict(set);starts=defaultdict(set)
    for name,va,kind,storage,section in code_symbols(raw):
        key=name.lstrip("_").split("@",1)[0]
        names[key].add((va,section));labels[va].add(key)
        if name.startswith("_") and (kind&0x20 or storage in (2,3)):
            starts[section].add(va)
    def window(name):
        matches=names[name];assert len(matches)==1,(name,matches)
        lo,section=next(iter(matches))
        hi=min(x for x in starts[section] if x>lo)
        assert 0<hi-lo<=65536
        return lo,hi
    dispatcher=window("NPC_EventFreeIfCheck")
    assert dispatcher[0]==DISPATCH
    endsetter=window("NPC_EventSetFlg")
    assert endsetter[0]==END_SET
    allowed_names=("NPC_ENDEventNoCheck","NPC_NOWEventNoCheck","NPC_EventBigSmallLastCheck",
                   "NPC_EventCheckFlg","NPC_NowEventCheckFlg")
    helper_windows={name:window(name) for name in allowed_names if len(names[name])==1}
    assert helper_windows["NPC_EventCheckFlg"][0]==4783200
    assert helper_windows["NPC_NowEventCheckFlg"][0]==4783552
    compound_names=("NPC_ExChangeManEventCheck","NPC_EventBigSmallCheck","NPC_Util_GetStrFromStrWithDelim","getStringFromIndexWithDelim_body")
    compound_windows={name:window(name) for name in compound_names} if compound else {}
    if compound:
        if selection:
            compound_windows["NPC_EventFile"]=window("NPC_EventFile")
            assert compound_windows["NPC_EventFile"][0]==4890000
            compound_windows["chkstk"]=window("chkstk")
            assert compound_windows["chkstk"][0]==5614944
        compound_windows["strcpysafe"]=window("strcpysafe")
        assert compound_windows["strcpysafe"][0]==4219552
        if len(names["ScanOneByte"])==1:
            compound_windows["ScanOneByte"]=window("ScanOneByte")
    windows=(dispatcher,endsetter,*helper_windows.values(),*compound_windows.values(),(0x42d960,0x42d998),
             (0x42db90,0x42dbac),(0x42dc30,0x42deda))
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    facts={}
    for name,(lo,hi) in {"NPC_EventFreeIfCheck":dispatcher,"NPC_EventSetFlg":endsetter,**helper_windows,**compound_windows}.items():
        ins=list(cs.disasm(take(lo,hi-lo),lo))
        facts[name]=dict(window=[lo,hi],window_sha256=sha256(take(lo,hi-lo)).hexdigest(),
            positive_ebp_offsets=sorted({op.mem.disp for x in ins for op in x.operands
                if op.type==X86_OP_MEM and op.mem.base==X86_REG_EBP and op.mem.disp>=8}),
            direct_calls=[dict(site=x.address,target=x.operands[0].imm,symbols=sorted(labels[x.operands[0].imm]))
                for x in ins if x.mnemonic=="call" and len(x.operands)==1 and x.operands[0].type==X86_OP_IMM])
    strcmp_addresses={x["target"] for x in facts["NPC_EventFreeIfCheck"]["direct_calls"] if "strcmp" in x["symbols"]}
    strstr_addresses={x["target"] for x in facts["NPC_EventFreeIfCheck"]["direct_calls"] if "strstr" in x["symbols"]}
    assert strstr_addresses=={5615920}
    compound_calls={};compound_tail_jumps={}
    if compound:
        for name in compound_windows:
            for call in facts[name]["direct_calls"]:
                for label in call["symbols"]:
                    if label in ("strcmp","strstr","atoi","strlen","strncmp","strcpy","strncpy","memcpy","memset","strchr"):
                        compound_calls[(call["site"]+5,call["target"])]=label
        # Optimized safe-copy functions may tail-jump directly to libc.
        # Admit only an observed direct JMP instruction in the allowed body.
        lo,hi=compound_windows["strcpysafe"]
        for x in cs.disasm(take(lo,hi-lo),lo):
            if x.mnemonic=="jmp" and len(x.operands)==1 and x.operands[0].type==X86_OP_IMM:
                target=x.operands[0].imm
                for label in labels[target]:
                    if label in ("strcpy","strncpy"):
                        compound_tail_jumps[(x.address,target)]=label
    selection_calls={}
    if selection:
        for key in ("NPC_EventFile","NPC_EventFreeIfCheck"):
            for call in facts[key]["direct_calls"]:
                for label in call["symbols"]:
                    if label in ("NPC_Util_GetArgStr","CHAR_setWorkInt","CHAR_getItemIndex","ITEM_CHECKINDEX","ITEM_getInt","getreent","fwrite"):
                        selection_calls[(call["site"]+5,call["target"])]=label
    cpu=Uc(UC_ARCH_X86,UC_MODE_32);map_image(cpu,raw)
    pool_size=(N*cap.CHAR_STRIDE+4095)&~4095
    cpu.mem_map(POOL,pool_size);cpu.mem_map(STACK,stack_size)
    def put(addr,*values):cpu.mem_write(addr,struct.pack("<"+"I"*len(values),*(v&0xffffffff for v in values)))
    def get(addr,n=1):return struct.unpack("<"+"I"*n,cpu.mem_read(addr,4*n))
    def rec(i):return POOL+i*cap.CHAR_STRIDE
    def cstr(addr):
        out=bytearray()
        for k in range(16384 if selection else (512 if compound else 64)):
            b=bytes(cpu.mem_read(addr+k,1))
            if b==b"\0":return bytes(out)
            out+=b
        raise ValueError("unbounded strcmp")
    def reset(end_flags,now_flags,actor=ACTOR):
        cpu.mem_write(POOL,bytes(pool_size));cpu.mem_write(STACK,bytes(stack_size))
        put(0x5ab500,N);put(0x6c63f0,POOL)
        for i in range(N):
            put(rec(i),1);put(rec(i)+4+54*4,1);put(rec(i)+4+8*4,1)
        for flags,fields in ((end_flags,END_FIELDS),(now_flags,NOW_FIELDS)):
            for flag in flags:
                field,mask=fields[flag];addr=rec(actor)+4+4*field
                put(addr,get(addr)[0]|mask)
    def replay(entry,args,token=None,*,controlled_adv=False,source_projection=None,carried_item=False):
        sp=STACK+(0x30000 if selection else 0x4000)
        put(sp,STOP,*args)
        if token is not None:cpu.mem_write(TOKEN,token.encode("ascii")+b"\0")
        before=bytes(cpu.mem_read(POOL,N*cap.CHAR_STRIDE))
        for reg,v in ((UC_X86_REG_ESP,sp),(UC_X86_REG_EBP,0),(UC_X86_REG_EFLAGS,2),(UC_X86_REG_FPCW,0x037f)):
            cpu.reg_write(reg,v)
        blocked=[];trace=[];getters={};executed=set();previous=[None]
        def code_hook(machine,addr,n,_):
            prev=previous[0];previous[0]=addr
            if addr in getters:
                event=getters.pop(addr);event["value"]=machine.reg_read(UC_X86_REG_EAX);trace.append(event)
            current_sp=machine.reg_read(UC_X86_REG_ESP)
            if addr==0x42db90:
                ret,actor,field=get(current_sp,3)
                getters[ret]=dict(kind="getInt",actor=actor,field=field)
            if addr==0x42dcf0:
                words=get(current_sp+12,3)
                trace.append(dict(kind="setInt",actor=words[0],field=words[1],value=words[2]))
            if controlled_adv and addr==4783952:
                # Exact previously observed native side-effect call; only its
                # caller continuation is tested. Clan contribution mutation
                # remains unexecuted. Preserve unadapted stop cases separately.
                ret,=get(current_sp)
                assert ret==4784481+5 and entry==END_SET
                trace.append(dict(kind="controlled_AddFMAdv_return",call_return=ret,
                                  first_three_stack_words=list(get(current_sp+4,3)),return_value=0))
                machine.reg_write(UC_X86_REG_EAX,0)
                machine.reg_write(UC_X86_REG_ESP,current_sp+4)
                machine.reg_write(UC_X86_REG_EIP,ret)
                return
            selection_call=selection_calls.get((get(current_sp)[0],addr)) if selection else None
            if selection_call:
                ret,=get(current_sp);a,b,c,d,e=get(current_sp+4,5)
                event=dict(kind="controlled_selection_dependency",function=selection_call,call_return=ret)
                if selection_call=="NPC_Util_GetArgStr":
                    assert source_projection is not None and a==0
                    payload=source_projection.encode("ascii")+b"\0"
                    assert STACK<=b and len(payload)<=c<=stack_top-b,(a,b,c,len(payload))
                    cpu.mem_write(b,payload);v=b
                elif selection_call=="getreent":
                    assert ret-5==4890505
                    v=TOKEN+0x3000;cpu.mem_write(v,bytes(256))
                elif selection_call=="fwrite":
                    assert ret-5==4890542
                    v=c;event["controlled_no_effect_diagnostic"]=True
                elif selection_call=="CHAR_setWorkInt":
                    # Source selector resets an NPC interaction scratch field.
                    # Preserve raw words but do not claim real work-field mutation.
                    assert addr==0x42de30 and c==ACTOR
                    event.update(field=d,value=e);v=0
                elif selection_call=="CHAR_getItemIndex":
                    assert addr==0x42e2e0 and c==ACTOR and 0<=d<256
                    v=103 if carried_item and d==5 else -1
                    event.update(slot=d,controlled_index=v)
                elif selection_call=="ITEM_CHECKINDEX":
                    assert addr==0x4f71b0
                    v=int(c==103 and carried_item)
                else:
                    # Exact recovered binary ITEM_getInt calling convention is
                    # observed at this boundary; only fixture item identity.
                    assert carried_item and 103 in (a,c),(a,b,c,d,e)
                    v=19624;event["controlled_template_id"]=v
                trace.append(event)
                machine.reg_write(UC_X86_REG_EAX,v&0xffffffff)
                machine.reg_write(UC_X86_REG_ESP,current_sp+4);machine.reg_write(UC_X86_REG_EIP,ret)
                return
            tail=compound_tail_jumps.get((prev,addr)) if compound else None
            if compound and ((get(current_sp)[0],addr) in compound_calls or tail):
                ret,=get(current_sp)
                kind=tail or compound_calls[(ret,addr)]
                if tail:
                    assert any(c["site"]+5==ret and c["target"]==4219552 for k in compound_windows for c in facts[k]["direct_calls"]), (prev,addr,ret)
                    trace.append(dict(kind="native_tail_jump",site=prev,target=addr,function=tail))
                a,b,c=get(current_sp+4,3)
                if kind in ("strstr","strcmp","strncmp"):
                    left,right=cstr(a),cstr(b)
                    if kind=="strstr":
                        i=left.find(right);v=a+i if i>=0 else 0
                    else:
                        if kind=="strncmp":
                            # Both operands already bounded and NUL-terminated;
                            # a larger count does not extend either C string.
                            left,right=left[:c],right[:c]
                        v=(left>right)-(left<right)
                elif kind=="atoi":
                    import re
                    m=re.match(rb"\s*[+-]?\d+",cstr(a));v=int(m[0]) if m else 0
                elif kind=="strlen":v=len(cstr(a))
                elif kind=="strchr":
                    i=(cstr(a)+b"\0").find(bytes([b&255]));v=a+i if i>=0 else 0
                else:
                    if kind=="strcpy":payload=cstr(b)+b"\0"
                    else:
                        # The native utility clears its whole local buffer;
                        # bound the actual destination, not the expression size.
                        assert STACK<=a<=stack_top and c<=stack_top-a, (kind,ret,a,c)
                        if kind=="strncpy":payload=cstr(b)[:c].ljust(c,b"\0")
                        elif kind=="memcpy":payload=bytes(cpu.mem_read(b,c))
                        else:payload=bytes([b&255])*c
                    assert STACK<=a and a+len(payload)<=stack_top
                    cpu.mem_write(a,payload);v=a
                trace.append(dict(kind="controlled_c_library",function=kind,call_return=ret))
                machine.reg_write(UC_X86_REG_EAX,v&0xffffffff)
                machine.reg_write(UC_X86_REG_ESP,current_sp+4)
                machine.reg_write(UC_X86_REG_EIP,ret)
                return
            if addr in strstr_addresses:
                ret,left,right=get(current_sp,3)
                assert dispatcher[0]<=ret<dispatcher[1]
                a,b=cstr(left),cstr(right)
                index=a.find(b)
                result=left+index if index>=0 else 0
                machine.reg_write(UC_X86_REG_EAX,result)
                machine.reg_write(UC_X86_REG_ESP,current_sp+4)
                machine.reg_write(UC_X86_REG_EIP,ret)
                trace.append(dict(kind="controlled_strstr",matched=index>=0))
                return
            if addr in strcmp_addresses:
                ret,left,right=get(current_sp,3)
                a,b=cstr(left),cstr(right)
                result=(a>b)-(a<b)
                machine.reg_write(UC_X86_REG_EAX,result&0xffffffff)
                machine.reg_write(UC_X86_REG_ESP,current_sp+4)
                machine.reg_write(UC_X86_REG_EIP,ret)
                trace.append(dict(kind="controlled_strcmp",equal=a==b))
                return
            if not any(lo<=addr and addr+n<=hi for lo,hi in windows):
                blocked.append(dict(kind="unadmitted_dependency",address=addr,symbols=sorted(labels[addr])))
                machine.emu_stop()
            elif addr in {lo for lo,hi in windows}:
                executed.add(addr)
        def write_hook(machine,access,addr,n,value,_):
            if not (POOL<=addr and addr+n<=POOL+N*cap.CHAR_STRIDE or STACK<=addr and addr+n<=stack_top):
                blocked.append(dict(kind="unadmitted_write",address=addr,size=n));machine.emu_stop()
        h=cpu.hook_add(UC_HOOK_CODE,code_hook);m=cpu.hook_add(UC_HOOK_MEM_WRITE,write_hook)
        try:cpu.emu_start(entry,STOP,count=400000 if selection else 15000)
        except UcError as e:blocked.append(dict(kind="cpu_fault",address=cpu.reg_read(UC_X86_REG_EIP),detail=str(e)))
        finally:cpu.hook_del(h);cpu.hook_del(m)
        returned=cpu.reg_read(UC_X86_REG_EIP)==STOP and cpu.reg_read(UC_X86_REG_ESP)==sp+4
        if not returned and not blocked:blocked.append(dict(kind="instruction_budget",address=cpu.reg_read(UC_X86_REG_EIP)))
        after=bytes(cpu.mem_read(POOL,N*cap.CHAR_STRIDE))
        changes=[]
        for i in range(0,len(before)-3,4):
            a,b=struct.unpack_from("<I",before,i)[0],struct.unpack_from("<I",after,i)[0]
            if a!=b:changes.append(dict(actor=i//cap.CHAR_STRIDE,offset=i%cap.CHAR_STRIDE,before=a,after=b))
        out=dict(returned=returned,result=cpu.reg_read(UC_X86_REG_EAX) if returned else None,
            blocked=blocked,record_changes=changes,trace=trace,executed_entries=sorted(executed))
        if selection and returned:
            from tools.stoneage_exchangeman_condition_model import get_arg_field
            selected=cstr(TOKEN).decode("ascii")
            out["selected_condition"]=get_arg_field(selected,"EVENT")
            out["selected_type"]=get_arg_field(selected,"TYPE")
        return out
    def predicate(kind,flag,op,end_flags,now_flags,actor=ACTOR):
        reset(end_flags,now_flags)
        result=replay(DISPATCH,(0,actor,TOKEN,flag,{"=":0,"!=":3}[op]),kind)
        expected=evaluate_term(kind+op+str(flag),ExchangeState(end_flags=frozenset(end_flags),now_flags=frozenset(now_flags)) if actor==ACTOR else ExchangeState())
        result.update(term=kind+op+str(flag),actor=actor,end_flags=sorted(end_flags),now_flags=sorted(now_flags),
            fixed_descendant_expected=expected,comparable=result["returned"] and not result["blocked"] and result["result"] in (0,1) and not result["record_changes"])
        result["matches_model"]=result["comparable"] and bool(result["result"])==expected
        return result
    if selection:
        from tools.stoneage_exchangeman_condition_model import ItemState
        quest=(ROOT/".shared-governance/research/recovered/STONEAGE-QUEST29-SPIRIT-KING-EVENT69-SOURCE-R1.json").read_bytes()
        assert sha1(b"blob "+str(len(quest)).encode()+b"\0"+quest).hexdigest()=="97edf42813e4457efcae3f28b58d15dead8aff03"
        script,=[x for x in json.loads(quest)["source_event_scripts"] if x["path"]=="king/event69_7"]
        rows=script["events"]
        assert len(rows)==16 and all(x["event_no"]==-1 and x["exact_EventEnd_found"] for x in rows)
        assert rows[12]["condition_literal"]==GATE
        blocks=["EventNo:-1|TYPE:"+x["type"]+"|EVENT:"+x["condition_literal"]+"|" for x in rows]
        projection="EventEnd|".join(blocks)+"EventEnd|"
        # Run actual selector and original compound parser; item identity and
        # argument loader are explicitly controlled. Source numeric projection
        # omits dialogue and command payloads, not a native file-loading claim.
        cases=[]
        for bits in itertools.product((False,True),repeat=5):
            ends={f for f,on in zip((4,69,70),bits[:3]) if on}
            nows={70} if bits[3] else set()
            state=ExchangeState(end_flags=frozenset(ends),now_flags=frozenset(nows),items=(ItemState(19624),) if bits[4] else ())
            expected=next(((x["ordinal"],x["type"],v) for x in rows if (v:=evaluate_event_expression(x["condition_literal"],state))!=-1),None)
            reset(ends,nows)
            result=replay(compound_windows["NPC_EventFile"][0],(0,ACTOR,TOKEN),source_projection=projection,carried_item=bits[4])
            if result["returned"]:
                value=result["result"]
                actual=next(((x["ordinal"],x["type"],value) for x in rows if x["condition_literal"]==result["selected_condition"] and x["type"]==result["selected_type"]),None)
                if value==0xffffffff:actual=None
            else:actual=None
            result.update(bits=list(bits),model_selection=expected,native_selection=actual)
            result["matches"]=result["returned"] and not result["blocked"] and not result["record_changes"] and actual==expected and (expected is not None or result["result"]==0xffffffff)
            cases.append(result)
        full_report=dict(schema="stoneage.pet.recovered25.helper718_native_ordered_selection.r1",exe_sha256=cap.EXE_SHA,archive_sha256=cap.ARCHIVE_SHA,
            source_quest_git_blob="97edf42813e4457efcae3f28b58d15dead8aff03",source_block_count=16,
            previous_blocked_run=48064608438,selector_source_facts=facts["NPC_EventFile"],cases=cases,matched_count=sum(x["matches"] for x in cases),
            returned_count=sum(x["returned"] for x in cases),controlled_arg_loader_and_work_fields=True,
            controlled_inventory_identity=True,source_numeric_projection_only=True,
            original_file_loading_verified=False,original_item_event_effects_executed=False,
            full_quest_execution_verified=False,historical_official_deployment_verified=False,official_closures=0,npc_locked=True)
        # Preserve exact prior raw witness without repeating multi-megabyte traces.
        # Any semantic or trace drift fails the regression before compact publication.
        from collections import Counter
        raw_full=(json.dumps(full_report,sort_keys=True)+"\n").encode()
        full_sha=sha256(raw_full).hexdigest()
        assert full_sha=="815460bfc0a257549b90a1cf941fa5e46e7e17b27cabb105178a9be6922cba7b",full_sha
        compact=[]
        for case in cases:
            trace=case["trace"]
            trace_raw=json.dumps(trace,sort_keys=True,separators=(",",":")).encode()
            counts=Counter((event["kind"]+":"+event.get("function","")) for event in trace)
            row={k:v for k,v in case.items() if k!="trace"}
            row.update(trace_count=len(trace),trace_sha256=sha256(trace_raw).hexdigest(),
                trace_kind_counts=dict(sorted(counts.items())))
            compact.append(row)
        assert full_report["returned_count"]==full_report["matched_count"]==32
        out={**full_report,"schema":"stoneage.pet.recovered25.helper718_native_ordered_selection.r2",
             "cases":compact,"exact_full_r1_sha256":full_sha,"exact_full_r1_bytes":len(raw_full),
             "prior_full_r1_artifact":16169856981,"full_r1_regression_byte_identical":True}
        assert len(json.dumps(out,sort_keys=True))<100000
        return out
    if compound:
        prior_compound=(ROOT/"evidence/source-screen/recovered25-helper718-native-predicates.json").read_bytes()
        assert sha256(prior_compound).hexdigest()=="5ae58801d1095c69dc87105ff096398efbf6347dc2f1bea3bc35ecd19f093251"
        parser=compound_windows["NPC_ExChangeManEventCheck"][0]
        cases=[]
        # Source reward gate plus OR/AND ordering and negation controls.
        expressions=(GATE,"ENDEV=4,NOWEV=70","ENDEV=4&ENDEV=69,NOWEV=70","ENDEV!=4&NOWEV!=70")
        for expression,bits in itertools.product(expressions,itertools.product((False,True),repeat=3)):
            ends={f for f,b in zip((4,69),bits[:2]) if b}
            nows={70} if bits[2] else set()
            reset(ends,nows)
            result=replay(parser,(0,ACTOR,TOKEN),"EVENT:"+expression+"|")
            expected=evaluate_event_expression(expression,ExchangeState(end_flags=frozenset(ends),now_flags=frozenset(nows)))
            result.update(expression=expression,bits=list(bits),expected_branch=expected)
            result["native_branch"]=(result["result"] if result["result"]!=0xffffffff else -1) if result["returned"] else None
            result["matches"]=result["returned"] and not result["blocked"] and not result["record_changes"] and result["native_branch"]==expected
            cases.append(result)
        return dict(schema="stoneage.pet.recovered25.helper718_native_compound.r1",exe_sha256=cap.EXE_SHA,archive_sha256=cap.ARCHIVE_SHA,
            prior_atomic_sha256=sha256(prior_compound).hexdigest(),model_git_blob=MODEL_BLOB,
            previous_safe_copy_blocked_run=48061155155,
            prior_blocked_diagnostic_sha256="7be0310f5a2797a0f09ebba39bdd0f0315e40f681896009bb2d05ec5e3102611",
            native_compound_source_facts={k:facts[k] for k in compound_windows},cases=cases,
            matched_count=sum(x["matches"] for x in cases),returned_count=sum(x["returned"] for x in cases),
            actual_reward_gate_parser_verified=all(x["matches"] for x in cases if x["expression"]==GATE),
            all_compound_cases_verified=all(x["matches"] for x in cases),
            controlled_c_library_adapters=True,original_npc_block_selection_verified=False,
            full_quest_execution_verified=False,historical_official_deployment_verified=False,official_closures=0,npc_locked=True)
    matrix=[]
    for kind,flag,op,present in itertools.product(("ENDEV","NOWEV"),FLAGS,("=","!="),(False,True)):
        e={flag} if present and kind=="ENDEV" else set()
        n={flag} if present and kind=="NOWEV" else set()
        matrix.append(predicate(kind,flag,op,e,n))
    # Actual gate's truth table combines individually executed native predicates;
    # not an assertion that the original compound expression parser has executed.
    truth=[]
    for bits in itertools.product((False,True),repeat=3):
        e={flag for flag,on in zip((4,69),bits[:2]) if on}
        n={70} if bits[2] else set()
        atoms=[predicate(k,f,"=",e,n) for k,f in (("ENDEV",4),("ENDEV",69),("NOWEV",70))]
        comparable=all(x["comparable"] for x in atoms)
        observed=all(bool(x["result"]) for x in atoms) if comparable else None
        expected=evaluate_event_expression(GATE,ExchangeState(end_flags=frozenset(e),now_flags=frozenset(n)))==1
        truth.append(dict(bits=list(bits),atoms=atoms,combined_native_atoms=observed,model_expected=expected,
                          matches=comparable and observed==expected))
    isolated=predicate("NOWEV",70,"=",{4,69},{70},actor=2)
    end_cases=[]
    for flag,present in itertools.product(FLAGS,(False,True)):
        reset({flag} if present else set(),set())
        result=replay(END_SET,(ACTOR,flag))
        result.update(flag=flag,initially_set=present)
        end_cases.append(result)
    end_continuations=[]
    for flag in FLAGS:
        reset(set(),set())
        result=replay(END_SET,(ACTOR,flag),controlled_adv=True)
        result.update(flag=flag,controlled_external_return=True)
        end_continuations.append(result)
    assert len(matrix)==24 and all(x["matches_model"] for x in matrix), [x for x in matrix if not x["matches_model"]]
    assert len(truth)==8 and all(x["matches"] for x in truth)
    assert isolated["matches_model"] and isolated["result"]==0
    for x in end_continuations:
        field,mask=END_FIELDS[x["flag"]]
        assert x["returned"] and not x["blocked"]
        assert x["record_changes"]==[dict(actor=ACTOR,offset=4+4*field,before=0,after=mask)]
    return dict(schema="stoneage.pet.recovered25.helper718_native_predicates.r3",
        exe_sha256=cap.EXE_SHA,archive_sha256=cap.ARCHIVE_SHA,prior_flags_sha256=PRIOR_SHA,
        condition_model_git_blob=MODEL_BLOB,initial_diagnostic_sha256="d958131fd97490536ef328a4d2ac7475e11032345c07fd74f6c5261ca5efc6d0",
        partial_diagnostic_sha256="f1d0d360b3dedc37a1727e90e86d49a6080704748cdc40b14134849e29f714ce",
        descendant_argument_convention=["npc","actor","token","flag","operator"],
        native_source_facts=facts,atomic_predicate_cases=matrix,
        atomic_comparable_count=sum(x["comparable"] for x in matrix),
        atomic_model_match_count=sum(x["matches_model"] for x in matrix),
        gate_truth_table=truth,gate_native_atoms_match_model=all(x["matches"] for x in truth),
        actor_isolation=isolated,end_setter_boundary_cases=end_cases,
        end_setter_controlled_external_return_cases=end_continuations,
        addfmadv_original_side_effect_executed=False,
        original_compound_parser_executed=False,actual_quest_admission_verified=False,
        end_setter_complete_semantics_verified=False,native_quest_execution_verified=False,
        native_client_execution=False,historical_official_deployment_verified=False,
        original_assets_published=False,official_closures=0,npc_locked=True)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    p.add_argument("--compound",action="store_true")
    p.add_argument("--selection",action="store_true")
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe,compound=a.compound,selection=a.selection),sort_keys=True))
