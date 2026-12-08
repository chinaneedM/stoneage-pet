"""Native ACCEPT reward orchestration with explicit controlled dependency returns.

Execute only original NPC_AcceptDel caller instructions. The selected source
block, capacity outcome, pet/item grant outcomes and UI/refresh calls are
controlled. This is not real NPC selection, pet allocation or item creation.
"""
import argparse
from collections import defaultdict
from hashlib import sha1,sha256
import itertools
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as cap
from tools.pet_recovered25_wild_birth_replay import map_image
from tools.pet_recovered25_wild_birth_preflight import code_symbols
from tools.pet_recovered25_quest_grant_candidate import load_source_gate_contract
from tools.stoneage_exchangeman_condition_model import get_arg_field
from tools.stoneage_exchangeman_mutation_model import accept_del_trace

ROOT=Path(__file__).resolve().parents[1]
ENTRY=4917600
STACK=0x21000000
STOP=STACK+0x9000
POOL=0x20000000
ACTOR=1
NPC=2
MUTATION_BLOB="205924bd24db6e642cc74abb1f68dfcb62e5f6e9"
SCREEN_BLOB="327784400ab5210feba2ea9cd4fe031733ac921c"
NAMES={"NPC_EventFile","NPC_ItemFullCheck","NPC_MsgDisp",
       "NPC_Util_GetStrFromStrWithDelim","NPC_EventAddPet","NPC_EventAddItem",
       "CHAR_complianceParameter","CHAR_send_P_StatusString"}


def gitblob(raw):return sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()


def derive(archive,exe,*,capacity_probe=False):
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    from unicorn import Uc,UcError,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
    from unicorn.x86_const import (UC_X86_REG_EAX,UC_X86_REG_EIP,UC_X86_REG_ESP,
        UC_X86_REG_EBP,UC_X86_REG_EFLAGS,UC_X86_REG_FPCW)
    raw=exe.read_bytes()
    _,take,_,_,_=cap.original_image(raw,cap.SYMBOLS)
    cap.verify_archive(archive,json.loads(cap.REPORT.read_bytes())["source_member"],raw)
    screen=(ROOT/"evidence/source-screen/recovered25-getpet-handler-screen.json").read_bytes()
    assert gitblob(screen)==SCREEN_BLOB
    model=(ROOT/".shared-governance/tools/stoneage_exchangeman_mutation_model.py").read_bytes()
    assert gitblob(model)==MUTATION_BLOB
    source=load_source_gate_contract()
    # Payload-free projection of the original numeric fields; not the complete
    # NPC dialogue, source argument bytes or a genuine EventFile selection.
    block="EventNo:-1|TYPE:ACCEPT|EVENT:"+source["condition_literal"]+"|GetPet:1479|GetItem:19624|EndSetFlg:70|"
    accepted,=[x for x in json.loads(screen)["candidate_functions"] if x["symbol"]=="NPC_AcceptDel"]
    assert accepted["entry_va"]==ENTRY
    entry=4890576 if capacity_probe else ENTRY
    target_name="NPC_ItemFullCheck" if capacity_probe else "NPC_AcceptDel"
    starts=defaultdict(set);labels=defaultdict(set);sections=set()
    for name,va,kind,storage,section in code_symbols(raw):
        key=name.lstrip("_").split("@",1)[0]
        labels[va].add(key)
        if key==target_name and va==entry:sections.add(section)
        if name.startswith("_") and (kind&0x20 or storage in (2,3)):starts[section].add(va)
    section,=sections
    hi=min(x for x in starts[section] if x>entry)
    assert 0<hi-entry<=65536
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    ins=list(cs.disasm(take(entry,hi-entry),entry))
    actual={(x.address,x.operands[0].imm) for x in ins if x.mnemonic=="call"
            and len(x.operands)==1 and x.operands[0].type==X86_OP_IMM}
    if capacity_probe:
        return capacity_cases(raw,cap,entry,hi,take,actual,labels,block)
    adapters={}
    for c in accepted["outgoing"]:
        if c["callee"] in NAMES:
            assert (c["call_va"],c["callee_va"]) in actual
            adapters[(c["call_va"]+5,c["callee_va"])]=c["callee"]
    assert set(adapters.values())==NAMES
    def execute(mode,selected,capacity,pet_ok,item_ok):
        cpu=Uc(UC_ARCH_X86,UC_MODE_32);map_image(cpu,raw)
        cpu.mem_map(STACK,0x10000)
        pool_size=(5*cap.CHAR_STRIDE+4095)&~4095
        cpu.mem_map(POOL,pool_size)
        def put(addr,*values):cpu.mem_write(addr,struct.pack("<"+"I"*len(values),*(v&0xffffffff for v in values)))
        def get(addr,n=1):return struct.unpack("<"+"I"*n,cpu.mem_read(addr,n*4))
        def cstr(addr):
            out=bytearray()
            for k in range(4096):
                b=bytes(cpu.mem_read(addr+k,1))
                if not b[0]:return bytes(out).decode("ascii")
                out+=b
            raise ValueError("unterminated controlled ASCII")
        def write(addr,payload,capacity=4096):
            data=payload.encode("ascii")+b"\0"
            assert 0<len(data)<=capacity<=4096
            assert STACK<=addr and addr+len(data)<=STACK+0x10000
            cpu.mem_write(addr,data)
        sp=STACK+0x8000
        put(sp,STOP,NPC,ACTOR,mode)
        for reg,v in ((UC_X86_REG_ESP,sp),(UC_X86_REG_EBP,0),(UC_X86_REG_EFLAGS,2),(UC_X86_REG_FPCW,0x037f)):cpu.reg_write(reg,v)
        blocked=[];trace=[]
        def hook(machine,addr,n,_):
            current=machine.reg_read(UC_X86_REG_ESP)
            ret,=get(current)
            name=adapters.get((ret,addr))
            if name:
                args=get(current+4,5);result=0
                event=dict(name=name,site=ret-5)
                if name=="NPC_EventFile":
                    assert args[:2]==(NPC,ACTOR)
                    if selected:write(args[2],block,2048)
                    result=1 if selected else -1
                elif name=="NPC_ItemFullCheck":
                    assert args[:2]==(NPC,ACTOR) and cstr(args[2])==block
                    event.update(mode=args[3],event_branch=args[4])
                    result=int(capacity)
                elif name=="NPC_Util_GetStrFromStrWithDelim":
                    assert cstr(args[0])==block
                    key=cstr(args[1]);value=get_arg_field(block,key)
                    event.update(key=key,found=value is not None)
                    if value is not None:
                        write(args[2],value,args[3]);result=args[2]
                elif name=="NPC_EventAddPet":
                    assert args[:2]==(NPC,ACTOR)
                    event.update(literal=int(cstr(args[2])),mode=args[3])
                    assert event["literal"]==1479
                    result=int(pet_ok)
                elif name=="NPC_EventAddItem":
                    assert args[:2]==(NPC,ACTOR)
                    event.update(literal=int(cstr(args[2])))
                    assert event["literal"]==19624
                    result=int(item_ok)
                elif name=="NPC_MsgDisp":
                    event.update(npc=args[0],actor=args[1],message_index=args[2])
                else:
                    assert args[0]==ACTOR
                    event.update(actor=args[0])
                event["controlled_return"]=result if name!="NPC_Util_GetStrFromStrWithDelim" else bool(result)
                trace.append(event)
                machine.reg_write(UC_X86_REG_EAX,result&0xffffffff)
                machine.reg_write(UC_X86_REG_ESP,current+4)
                machine.reg_write(UC_X86_REG_EIP,ret)
                return
            if not ENTRY<=addr<hi or addr+n>hi:
                blocked.append(dict(kind="unadmitted_dependency",address=addr,symbols=sorted(labels[addr])))
                machine.emu_stop()
        def write_hook(machine,access,addr,n,value,_):
            if not STACK<=addr or addr+n>STACK+0x10000:
                blocked.append(dict(kind="unadmitted_write",address=addr,size=n));machine.emu_stop()
        h=cpu.hook_add(UC_HOOK_CODE,hook);m=cpu.hook_add(UC_HOOK_MEM_WRITE,write_hook)
        try:cpu.emu_start(ENTRY,STOP,count=20000)
        except UcError as exc:blocked.append(dict(kind="cpu_fault",address=cpu.reg_read(UC_X86_REG_EIP),detail=str(exc)))
        finally:cpu.hook_del(h);cpu.hook_del(m)
        returned=cpu.reg_read(UC_X86_REG_EIP)==STOP and cpu.reg_read(UC_X86_REG_ESP)==sp+4
        if not returned and not blocked:blocked.append(dict(kind="instruction_budget",address=cpu.reg_read(UC_X86_REG_EIP)))
        effects=[x for x in trace if x["name"] not in ("NPC_Util_GetStrFromStrWithDelim","NPC_EventFile","NPC_MsgDisp","CHAR_send_P_StatusString")]
        expected=(accept_del_trace(block,mode=mode,level=1,gold=0,max_gold=100,
            carried_item_ids=(None,) if capacity else (999,),event_branch_index=1,
            outcomes={"add_pet":pet_ok,"add_item":item_ok}) if selected else None)
        return dict(mode=mode,selected=selected,capacity=capacity,pet_ok=pet_ok,item_ok=item_ok,
            returned=returned,result=cpu.reg_read(UC_X86_REG_EAX) if returned else None,
            blocked=blocked,effects=effects,trace=trace,descendant_model=expected)
    cases=[execute(mode,*args) for mode,args in itertools.product((0,1),(
        (False,True,True,True),(True,False,True,True),(True,True,False,True),
        (True,True,True,False),(True,True,True,True)))]
    return dict(schema="stoneage.pet.recovered25.helper718_native_accept_orchestration.r1",
        exe_sha256=cap.EXE_SHA,archive_sha256=cap.ARCHIVE_SHA,screen_git_blob=SCREEN_BLOB,
        mutation_model_git_blob=MUTATION_BLOB,entry=ENTRY,window=[ENTRY,hi],
        window_sha256=sha256(take(ENTRY,hi-ENTRY)).hexdigest(),source_block_ordinal=source["ordinal"],
        source_event_no=source["event_no"],source_gate=source["condition_literal"],cases=cases,
        returned_count=sum(x["returned"] for x in cases),
        original_accept_caller_executed=True,controlled_selected_block_and_dependency_returns=True,
        original_item_capacity_executed=False,original_pet_allocation_in_this_probe=False,
        original_item_creation_executed=False,original_player_status_refresh_executed=False,
        original_npc_selection_verified=False,full_quest_execution_verified=False,
        historical_official_deployment_verified=False,official_closures=0,npc_locked=True)

def capacity_cases(raw,cap,entry,hi,take,actual,labels,block):
    """Actual native capacity branch, controlled inventory accessor and string helpers."""
    from tools.stoneage_exchangeman_mutation_model import item_capacity_projection
    from unicorn import Uc,UcError,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
    from unicorn.x86_const import (UC_X86_REG_EAX,UC_X86_REG_EIP,UC_X86_REG_ESP,
        UC_X86_REG_EBP,UC_X86_REG_EFLAGS,UC_X86_REG_FPCW)
    permitted={"NPC_Util_GetStrFromStrWithDelim","getStringFromIndexWithDelim_body",
               "strstr","strchr","atoi","CHAR_getItemIndex","ITEM_CHECKINDEX","strlen","strcmp"}
    adapters={(site+5,dest):name for site,dest in actual for name in labels[dest] if name in permitted}
    assert "CHAR_getItemIndex" in adapters.values()
    def execute(mode,free):
        cpu=Uc(UC_ARCH_X86,UC_MODE_32);map_image(cpu,raw);cpu.mem_map(STACK,0x10000)
        def put(addr,*values):cpu.mem_write(addr,struct.pack("<"+"I"*len(values),*(x&0xffffffff for x in values)))
        def get(addr,n=1):return struct.unpack("<"+"I"*n,cpu.mem_read(addr,4*n))
        def cstr(addr):
            out=bytearray()
            for k in range(2048):
                v=bytes(cpu.mem_read(addr+k,1))
                if v==b"\0":return out.decode("ascii")
                out+=v
            raise ValueError("unterminated bounded string")
        def write(addr,text,capacity):
            payload=text.encode("ascii")+b"\0"
            assert len(payload)<=capacity<=4096 and STACK<=addr and addr+len(payload)<=STACK+0x10000
            cpu.mem_write(addr,payload)
        sp=STACK+0x8000;arg=STACK+0xa000
        write(arg,block,2048);put(sp,STOP,NPC,ACTOR,arg,mode,1)
        for reg,v in ((UC_X86_REG_ESP,sp),(UC_X86_REG_EBP,0),(UC_X86_REG_EFLAGS,2),(UC_X86_REG_FPCW,0x037f)):cpu.reg_write(reg,v)
        blocked=[];trace=[];slots=[];valid_items=set()
        def hook(machine,addr,n,_):
            current=machine.reg_read(UC_X86_REG_ESP);ret,=get(current)
            name=adapters.get((ret,addr))
            if name:
                a,b,c,d,e=get(current+4,5);event=dict(name=name,site=ret-5)
                v=0
                if name=="NPC_Util_GetStrFromStrWithDelim":
                    key=cstr(b);value=get_arg_field(cstr(a),key)
                    if value is not None:write(c,value,d);v=c
                    event.update(key=key,found=value is not None)
                elif name=="getStringFromIndexWithDelim_body":
                    source,delimiter=cstr(a),cstr(b)
                    assert delimiter in (",","*","&")
                    parts=source.split(delimiter)
                    if 1<=c<=len(parts):
                        write(d,parts[c-1],e);v=1
                    else:write(d,"",e)
                    event.update(index=c,success=bool(v))
                elif name=="CHAR_getItemIndex":
                    # Native debug macro prepends file and line to actor/slot.
                    assert addr==0x42e2e0 and c==ACTOR and 0<=d<256, (addr,a,b,c,d)
                    if d not in slots:slots.append(d)
                    is_free=free=="all" or free=="one" and d==slots[0]
                    v=-1 if is_free else 100+d
                    if not is_free:valid_items.add(v)
                    event.update(slot=d,controlled_item_index=v,debug_macro_arguments=True)
                elif name=="ITEM_CHECKINDEX":
                    assert addr==0x4f71b0, (addr,a,b,c)
                    v=int(c in valid_items);event.update(valid=bool(v),checked_index=c,debug_macro_arguments=True)
                elif name=="strstr":
                    index=cstr(a).find(cstr(b));v=a+index if index>=0 else 0
                elif name=="strchr":
                    index=(cstr(a)+"\0").find(chr(b&255));v=a+index if index>=0 else 0
                elif name=="strlen":v=len(cstr(a))
                elif name=="strcmp":
                    left,right=cstr(a),cstr(b);v=(left>right)-(left<right)
                elif name=="atoi":
                    import re
                    m=re.match(r"\s*[+-]?\d+",cstr(a));v=int(m[0]) if m else 0
                trace.append(event)
                machine.reg_write(UC_X86_REG_EAX,v&0xffffffff)
                machine.reg_write(UC_X86_REG_ESP,current+4);machine.reg_write(UC_X86_REG_EIP,ret)
                return
            if not entry<=addr<hi or addr+n>hi:
                blocked.append(dict(kind="unadmitted_dependency",address=addr,symbols=sorted(labels[addr])));machine.emu_stop()
        def write_hook(machine,access,addr,n,value,_):
            if not STACK<=addr or addr+n>STACK+0x10000:
                blocked.append(dict(kind="unadmitted_write",address=addr,size=n));machine.emu_stop()
        h=cpu.hook_add(UC_HOOK_CODE,hook);m=cpu.hook_add(UC_HOOK_MEM_WRITE,write_hook)
        try:cpu.emu_start(entry,STOP,count=20000)
        except UcError as e:blocked.append(dict(kind="cpu_fault",address=cpu.reg_read(UC_X86_REG_EIP),detail=str(e)))
        finally:cpu.hook_del(h);cpu.hook_del(m)
        returned=cpu.reg_read(UC_X86_REG_EIP)==STOP and cpu.reg_read(UC_X86_REG_ESP)==sp+4
        if not returned and not blocked:blocked.append(dict(kind="instruction_budget",address=cpu.reg_read(UC_X86_REG_EIP)))
        result=cpu.reg_read(UC_X86_REG_EAX) if returned else None
        # If mode1 bypasses scan, use the one-slot minimum model fixture;
        # mode1 should not depend on physical capacity for this block.
        count=max(1,len(slots))
        items=tuple(None if free=="all" or free=="one" and i==0 else 999 for i in range(count))
        expected=item_capacity_projection(block,mode=mode,event_branch_index=1,carried_item_ids=items)
        return dict(mode=mode,free_fixture=free,returned=returned,result=result,blocked=blocked,
                    visited_slots=slots,trace=trace,model_allowed=expected.allowed,
                    matches=returned and not blocked and result==int(expected.allowed))
    cases=[execute(mode,free) for mode,free in itertools.product((0,1),("none","one","all"))]
    return dict(schema="stoneage.pet.recovered25.helper718_native_item_capacity.r1",
                exe_sha256=cap.EXE_SHA,archive_sha256=cap.ARCHIVE_SHA,
                native_entry=entry,window=[entry,hi],window_sha256=sha256(take(entry,hi-entry)).hexdigest(),
                reward_item=19624,controlled_inventory_and_string_helpers=True,
                prior_failed_run=48061474888,prior_failure_macro_argument_positions_corrected=True,
                prior_partial_diagnostic_sha256="23c2c42a1deab00e27788bb968006199a2e5285fcf89e080724c2e2cf5e1d949",
                cases=cases,matched_count=sum(x["matches"] for x in cases),
                original_item_instances_created=False,original_npc_selection_verified=False,
                full_quest_execution_verified=False,historical_official_deployment_verified=False,
                official_closures=0,npc_locked=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True);p.add_argument("--exe",type=Path,required=True)
    p.add_argument("--capacity",action="store_true")
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe,capacity_probe=a.capacity),sort_keys=True))
