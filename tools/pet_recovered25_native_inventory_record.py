"""Discover and test actual native inventory record reads/writes.

Use verified recovered25 character pool ABI, not descendant struct offsets.
Only item-index references are written into isolated character records;
item metadata/ownership remain controlled or unexecuted.
"""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as cap
from tools.pet_recovered25_wild_birth_replay import map_image
from tools.pet_recovered25_wild_birth_preflight import code_symbols

POOL=0x20000000
STACK=0x21000000
TOP=STACK+0x40000
STOP=STACK+0x3f000
ACTOR=1
N=5

def derive(archive,exe):
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    from unicorn import Uc,UcError,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ
    from unicorn.x86_const import (UC_X86_REG_EAX,UC_X86_REG_EIP,UC_X86_REG_ESP,
        UC_X86_REG_EBP,UC_X86_REG_EFLAGS,UC_X86_REG_FPCW)
    raw=exe.read_bytes();_,take,_,_,_=cap.original_image(raw,cap.SYMBOLS)
    cap.verify_archive(archive,json.loads(cap.REPORT.read_bytes())["source_member"],raw)
    labels=defaultdict(set);starts=defaultdict(set);names=defaultdict(set)
    for name,va,kind,storage,section in code_symbols(raw):
        key=name.lstrip("_").split("@",1)[0]
        labels[va].add(key);names[key].add((va,section))
        if name.startswith("_") and (kind&0x20 or storage in (2,3)):starts[section].add(va)
    def window(key,expected=None):
        lo,section=next(iter(names[key]))
        assert len(names[key])==1 and (expected is None or lo==expected)
        hi=min(x for x in starts[section] if x>lo);assert 0<hi-lo<=65536
        return lo,hi
    roots={"CHAR_getItemIndex":0x42e2e0,"CHAR_setItemIndex":0x4323e0,
           "CHAR_findEmptyItemBox":0x473bc0,"CHAR_addItemSpecificItemIndex":4676944,
           "ITEM_makeItemAndRegist":5220304,"ITEM_endExistItemsOne":5206688}
    source_windows={k:window(k,v) for k,v in roots.items()}
    active={k:v for k,v in source_windows.items() if k.startswith("CHAR_")}
    for key in ("CHAR_CHECKINDEX","CHAR_CHECKITEMINDEX","CHAR_findEmptyItemBoxFromChar","CHAR_getCharPointer"):
        if len(names[key])==1:active[key]=window(key)
    active["prior_verified_char_check_window"]=(0x42d960,0x42d998)
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    def direct_calls(lo,hi):
        return [(x.address,x.operands[0].imm) for x in cs.disasm(take(lo,hi-lo),lo)
            if x.mnemonic=="call" and len(x.operands)==1 and x.operands[0].type==X86_OP_IMM]
    call_contract={key:dict(window=list(pair),sha256=sha256(take(pair[0],pair[1]-pair[0])).hexdigest(),
                            direct_calls=[dict(site=a,target=b,symbols=sorted(labels[b])) for a,b in direct_calls(*pair)])
                   for key,pair in source_windows.items()}
    permitted={"ITEM_CHECKINDEX","ITEM_getChar","ITEM_setWorkInt","ITEM_setItemUniCode","ITEM_getWorkInt","CHAR_sendItemData"}
    adapters={(site+5,dest):name for pair in active.values() for site,dest in direct_calls(*pair)
              for name in labels[dest] if name in permitted}
    cpu=Uc(UC_ARCH_X86,UC_MODE_32);map_image(cpu,raw)
    size=(N*cap.CHAR_STRIDE+4095)&~4095
    cpu.mem_map(POOL,size);cpu.mem_map(STACK,TOP-STACK)
    def put(addr,*values):cpu.mem_write(addr,struct.pack("<"+"I"*len(values),*(x&0xffffffff for x in values)))
    def get(addr):return struct.unpack("<I",cpu.mem_read(addr,4))[0]
    def rec(i):return POOL+i*cap.CHAR_STRIDE
    def reset():
        cpu.mem_write(POOL,bytes(size));cpu.mem_write(STACK,bytes(TOP-STACK))
        put(0x5ab500,N);put(0x6c63f0,POOL)
        for i in range(N):
            put(rec(i),1);put(rec(i)+4+54*4,1);put(rec(i)+4+8*4,1)
        cpu.mem_write(STACK+0x100,b"inventory_fixture\0")
    def invoke(key,args):
        sp=STACK+0x30000;put(sp,STOP,*args)
        for reg,v in ((UC_X86_REG_ESP,sp),(UC_X86_REG_EBP,0),(UC_X86_REG_EFLAGS,2),(UC_X86_REG_FPCW,0x037f)):cpu.reg_write(reg,v)
        before=bytes(cpu.mem_read(POOL,N*cap.CHAR_STRIDE))
        reads=[];trace=[];blocked=[]
        def hook(machine,addr,n,_):
            cur=machine.reg_read(UC_X86_REG_ESP);ret=get(cur)
            label=adapters.get((ret,addr))
            if label:
                a,b,c,d,e=[get(cur+4+4*i) for i in range(5)]
                if label=="ITEM_CHECKINDEX":
                    assert addr==0x4f71b0
                    value=int(0<=c<10000);event=dict(item_index=c,valid=bool(value))
                elif label=="ITEM_getChar":
                    # Controlled null metadata: never create a unique code or item string.
                    value=0;event=dict(raw_arguments=[a,b,c,d,e],controlled_null_metadata=True)
                elif label=="ITEM_setItemUniCode":
                    assert addr==4399872 and a==103
                    value=0;event=dict(item_index=a,controlled_unique_code_write=True)
                elif label=="ITEM_getWorkInt":
                    # Exact setter time-limit query, controlled already initialized value.
                    assert addr==5209552 and ret-5==4400292 and a==103
                    value=0;event=dict(item_index=a,field=b,controlled_existing_work_value=0)
                elif label=="CHAR_sendItemData":
                    assert addr==4666688 and ret-5==4677233 and a==ACTOR
                    value=0;event=dict(actor=a,raw_arguments=[a,b,c,d,e],controlled_no_effect_notification=True)
                else:
                    value=0;event=dict(raw_arguments=[a,b,c,d,e],controlled_owner_write=True)
                trace.append(dict(name=label,site=ret-5,**event))
                machine.reg_write(UC_X86_REG_EAX,value);machine.reg_write(UC_X86_REG_ESP,cur+4)
                machine.reg_write(UC_X86_REG_EIP,ret);return
            if not any(lo<=addr and addr+n<=hi for lo,hi in active.values()):
                blocked.append(dict(address=addr,symbols=sorted(labels[addr])));machine.emu_stop()
        def memread(machine,access,addr,n,value,_):
            if rec(ACTOR)<=addr and addr+n<=rec(ACTOR+1) and n==4:
                reads.append(addr-rec(ACTOR))
        def memwrite(machine,access,addr,n,value,_):
            if not (STACK<=addr and addr+n<=TOP or POOL<=addr and addr+n<=POOL+N*cap.CHAR_STRIDE):
                blocked.append(dict(kind="unadmitted_write",address=addr,size=n));machine.emu_stop()
        h=cpu.hook_add(UC_HOOK_CODE,hook);m=cpu.hook_add(UC_HOOK_MEM_WRITE,memwrite);q=cpu.hook_add(UC_HOOK_MEM_READ,memread)
        try:cpu.emu_start(active[key][0],STOP,count=30000)
        except UcError as e:blocked.append(dict(kind="cpu_fault",address=cpu.reg_read(UC_X86_REG_EIP),detail=str(e)))
        finally:
            for x in (h,m,q):cpu.hook_del(x)
        returned=cpu.reg_read(UC_X86_REG_EIP)==STOP and cpu.reg_read(UC_X86_REG_ESP)==sp+4
        after=bytes(cpu.mem_read(POOL,N*cap.CHAR_STRIDE))
        changes=[]
        for i in range(N):
            for off in range(0,cap.CHAR_STRIDE-3,4):
                loc=i*cap.CHAR_STRIDE+off
                a,b=struct.unpack_from("<I",before,loc)[0],struct.unpack_from("<I",after,loc)[0]
                if a!=b:changes.append(dict(actor=i,offset=off,before=a,after=b))
        return dict(returned=returned,result=cpu.reg_read(UC_X86_REG_EAX) if returned else None,
                    blocked=blocked,actor_read_offsets=reads,record_changes=changes,controlled_item_calls=trace)
    def getter(slot):return invoke("CHAR_getItemIndex",(STACK+0x100,1,ACTOR,slot))
    reset()
    discovery=[getter(slot) for slot in range(20)]
    common=set(discovery[0]["actor_read_offsets"])
    for x in discovery:common.intersection_update(x["actor_read_offsets"])
    candidates=[sorted(set(x["actor_read_offsets"])-common) for x in discovery]
    discovered=all(x["returned"] and not x["blocked"] and not x["record_changes"] for x in discovery) and all(len(x)==1 for x in candidates)
    offsets=[x[0] for x in candidates] if discovered else []
    contiguous=discovered and offsets==list(range(offsets[0],offsets[0]+80,4))
    out=dict(schema="stoneage.pet.recovered25.native_inventory_record.r1",exe_sha256=cap.EXE_SHA,
             archive_sha256=cap.ARCHIVE_SHA,call_contract=call_contract,slot_discovery=discovery,
             distinct_contiguous_native_slots_verified=bool(contiguous),slot_offsets=offsets,
             native_slot_readback_verified=False,actual_setter_write_verified=False,
             native_attachment_record_verified=False,actual_item_allocation_executed=False,
             original_item_owner_mutation_executed=False,original_unique_code_mutation_executed=False,prior_partial_run=48071975844,prior_second_partial_run=48072439977,full_quest_execution_verified=False,
             historical_official_deployment_verified=False,official_closures=0,npc_locked=True)
    if not contiguous:return out
    def seed(values):
        reset()
        for off,value in zip(offsets,values):put(rec(ACTOR)+off,value)
    seed(range(200,220))
    reread=[getter(i) for i in range(20)]
    readback=all(x["returned"] and x["result"]==200+i and not x["record_changes"] for i,x in enumerate(reread))
    out.update(readback=reread,native_slot_readback_verified=readback)
    if not readback:return out
    seed(range(200,220))
    cleared=invoke("CHAR_setItemIndex",(STACK+0x100,1,ACTOR,8,-1))
    after_clear=getter(8)
    attached=invoke("CHAR_setItemIndex",(STACK+0x100,1,ACTOR,8,103))
    after_attach=getter(8)
    expected_clear=[dict(actor=ACTOR,offset=offsets[8],before=208,after=0xffffffff)]
    expected_attach=[dict(actor=ACTOR,offset=offsets[8],before=0xffffffff,after=103)]
    writes=cleared["returned"] and attached["returned"] and cleared["record_changes"]==expected_clear and attached["record_changes"]==expected_attach and after_clear["result"]==0xffffffff and after_attach["result"]==103
    out.update(setter_clear=cleared,setter_clear_readback=after_clear,setter_attach=attached,setter_attach_readback=after_attach,actual_setter_write_verified=writes)
    if not writes:return out
    cases=[]
    for free in (None,5,8,19):
        values=list(range(200,220))
        if free is not None:values[free]=-1
        seed(values)
        result=invoke("CHAR_addItemSpecificItemIndex",(ACTOR,103))
        expected=20 if free is None else free
        changes=[] if free is None else [dict(actor=ACTOR,offset=offsets[free],before=0xffffffff,after=103)]
        result.update(free_slot=free,expected_return=expected,verified=result["returned"] and result["result"]==expected and result["record_changes"]==changes)
        cases.append(result)
    out.update(attachment_cases=cases,native_attachment_record_verified=all(x["verified"] for x in cases))
    return out

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True);p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe),sort_keys=True))
