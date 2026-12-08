"""Bounded original reward item caller; reuse existing factory lineage.

Only numeric source identity and control-flow evidence are exported. Original
allocator and inventory attachment are controlled returns; a successful attach
stops at the first metadata/notification dependency instead of faking I/O.
"""
import argparse
from collections import defaultdict
from hashlib import sha1,sha256
import json
from pathlib import Path
import struct
from tools import stoneage_capture_roster_source as cap
from tools.pet_recovered25_wild_birth_replay import map_image
from tools.pet_recovered25_wild_birth_preflight import code_symbols
from tools.pet_recovered25_quest_grant_candidate import load_source_gate_contract

ROOT=Path(__file__).resolve().parents[1]
ENTRY=4892704
STACK=0x21000000
STOP=STACK+0x9000
ARG=STACK+0xa000
NPC,ACTOR=2,1
ITEM_ID=19624
ITEM_INDEX=103
SCREEN="327784400ab5210feba2ea9cd4fe031733ac921c"
FACTORY="709d607ee7199ebf4724ae7a21dec6b8f8c0e2ed"
QUEST="97edf42813e4457efcae3f28b58d15dead8aff03"

def blob(raw):return sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()

def derive(archive,exe,metadata_probe=False):
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    from unicorn import Uc,UcError,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
    from unicorn.x86_const import (UC_X86_REG_EAX,UC_X86_REG_EIP,UC_X86_REG_ESP,
        UC_X86_REG_EBP,UC_X86_REG_EFLAGS,UC_X86_REG_FPCW)
    raw=exe.read_bytes()
    _,take,_,_,_=cap.original_image(raw,cap.SYMBOLS)
    cap.verify_archive(archive,json.loads(cap.REPORT.read_bytes())["source_member"],raw)
    source=load_source_gate_contract()
    assert source["commands"]["GetItem"]==[str(ITEM_ID)]
    factory=(ROOT/".shared-governance/research/recovered/STONEAGE-ITEM-FACTORY-ACCEPTANCE-R1.json").read_bytes()
    assert blob(factory)==FACTORY
    f=json.loads(factory)
    assert f["native_factory_encounters"]==2 and f["native_factory_whole_item_actor_arena_and_table_oracles"]
    assert f["retained_allocator_native_rerun"]
    quest=(ROOT/".shared-governance/research/recovered/STONEAGE-QUEST29-SPIRIT-KING-EVENT69-SOURCE-R1.json").read_bytes()
    assert blob(quest)==QUEST
    item,=[x for x in json.loads(quest)["source_items"] if x["item_ID"]==ITEM_ID]
    assert item["original_rows_identical"] and len(item["source_rows"])==2
    screen=(ROOT/"evidence/source-screen/recovered25-getpet-handler-screen.json").read_bytes()
    assert blob(screen)==SCREEN
    target,=[x for x in json.loads(screen)["candidate_functions"] if x["symbol"]=="NPC_EventAddItem"]
    assert target["entry_va"]==ENTRY
    labels=defaultdict(set);starts=defaultdict(set);sections=set()
    for name,va,kind,storage,section in code_symbols(raw):
        key=name.lstrip("_").split("@",1)[0];labels[va].add(key)
        if key=="NPC_EventAddItem" and va==ENTRY:sections.add(section)
        if name.startswith("_") and (kind&0x20 or storage in (2,3)):starts[section].add(va)
    section,=sections
    hi=min(x for x in starts[section] if x>ENTRY)
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    calls={(x.address,x.operands[0].imm) for x in cs.disasm(take(ENTRY,hi-ENTRY),ENTRY)
           if x.mnemonic=="call" and len(x.operands)==1 and x.operands[0].type==X86_OP_IMM}
    dispatch={}
    for c in target["outgoing"]:
        assert (c["call_va"],c["callee_va"]) in calls
        dispatch[c["call_va"]+5,c["callee_va"]]=c["callee"]
    admitted={"getStringFromIndexWithDelim_body","strchr","atoi","ITEM_makeItemAndRegist",
              "CHAR_addItemSpecificItemIndex","ITEM_endExistItemsOne","getreent","fprintf"}
    metadata={"ITEM_getInt","ITEM_getChar","CHAR_getInt","CHAR_getChar","LogItem"}
    if metadata_probe:
        pool_path=ROOT/"evidence/source-screen/recovered25-native-item-pool-final.json"
        pool_pin=json.loads(pool_path.read_bytes())
        assert cap.EXE_SHA==pool_pin["exe_sha256"] and cap.ARCHIVE_SHA==pool_pin["archive_sha256"]
        assert pool_pin["linear_pool_stride_verified"] and pool_pin["native_use_flag_verified"]
        stride=pool_pin["observed_stride"]
        assert stride%4==0
        getter_target=next(c["callee_va"] for c in target["outgoing"] if c["call_va"]==4893667)
        assert dispatch[4893672,getter_target]=="ITEM_getInt"
        getter_end=min(address for address in starts[section] if address>getter_target)
        check=pool_pin["source_contract"]["ITEM_CHECKINDEX"]
        assert check["sha256"]==sha256(take(check["window"][0],check["window"][1]-check["window"][0])).hexdigest()
        getter_windows=[(getter_target,getter_end),tuple(check["window"])]
    def execute(allocation,attachment,marker_base=None):
        cpu=Uc(UC_ARCH_X86,UC_MODE_32);map_image(cpu,raw);cpu.mem_map(STACK,0x10000)
        def put(addr,*values):cpu.mem_write(addr,struct.pack("<"+"I"*len(values),*(v&0xffffffff for v in values)))
        def get(addr,n=1):return struct.unpack("<"+"I"*n,cpu.mem_read(addr,4*n))
        probe={};pool_reads=[]
        if marker_base is not None:
            pool=0x22000000
            count=ITEM_INDEX+2
            pool_size=(count*stride+4095)&~4095
            cpu.mem_map(pool,pool_size)
            put(pool_pin["pool_pointer_global"],pool)
            put(pool_pin["pool_size_global"],count)
            record=pool+ITEM_INDEX*stride
            # Give adjacent slots different values so a misindexed read is detectable.
            for slot_delta in (-1,0,1):
                fields=[marker_base+(slot_delta+1)*stride+offset for offset in range(4,stride,4)]
                put(record+slot_delta*stride,1,*fields)
        def cstr(addr):
            b=bytearray()
            for i in range(256):
                c=bytes(cpu.mem_read(addr+i,1))
                if c==b"\0":return b.decode("ascii")
                b+=c
            raise ValueError("unbounded ASCII")
        def write(addr,text,size):
            b=text.encode("ascii")+b"\0"
            assert len(b)<=size<=4096 and STACK<=addr and addr+len(b)<=STACK+0x10000
            cpu.mem_write(addr,b)
        write(ARG,str(ITEM_ID),32)
        sp=STACK+0x8000;put(sp,STOP,NPC,ACTOR,ARG)
        for reg,v in ((UC_X86_REG_ESP,sp),(UC_X86_REG_EBP,0),(UC_X86_REG_EFLAGS,2),(UC_X86_REG_FPCW,0x037f)):cpu.reg_write(reg,v)
        trace=[];blocked=[]
        def hook(machine,addr,n,_):
            if probe:
                if addr==4893672:
                    probe["returned"]=True
                    probe["value"]=machine.reg_read(UC_X86_REG_EAX)
                    machine.emu_stop();return
                if not any(lo<=addr and addr+n<=hi for lo,hi in getter_windows):
                    blocked.append(dict(kind="unadmitted_metadata_dependency",address=addr,symbols=sorted(labels[addr])))
                    machine.emu_stop()
                return
            current=machine.reg_read(UC_X86_REG_ESP);ret,=get(current)
            name=dispatch.get((ret,addr))
            if name in admitted:
                a,b,c,d,e=get(current+4,5);event=dict(name=name,site=ret-5);v=0
                if name=="getStringFromIndexWithDelim_body":
                    parts=cstr(a).split(cstr(b))
                    valid=1<=c<=len(parts)
                    write(d,parts[c-1] if valid else "",e);v=int(valid)
                elif name=="strchr":
                    i=(cstr(a)+"\0").find(chr(b&255));v=a+i if i>=0 else 0
                elif name=="atoi":
                    v=int(cstr(a));assert v==ITEM_ID
                elif name=="ITEM_makeItemAndRegist":
                    assert a==ITEM_ID
                    v=ITEM_INDEX if allocation else -1
                    event.update(template=a,controlled_index=v)
                elif name=="CHAR_addItemSpecificItemIndex":
                    assert (a,b)==(ACTOR,ITEM_INDEX)
                    v=attachment;event.update(actor=a,controlled_index=b,controlled_slot=v)
                elif name=="getreent":
                    assert ret-5 in (4894071,4894147)
                    # Only an isolated zeroed diagnostic reentrancy record.
                    # No real standard stream or host I/O is invoked.
                    v=STACK+0xb000;cpu.mem_write(v,bytes(256))
                    event["controlled_diagnostic_return"]=True
                elif name=="fprintf":
                    assert ret-5 in (4894105,4894177)
                    event["controlled_no_effect_diagnostic"]=True
                else:
                    # Original debug macro order differs by carrier; preserve
                    # all raw argument words, require allocated index present.
                    assert ITEM_INDEX in (a,b,c), (a,b,c)
                    event.update(raw_first_three_args=[a,b,c],allocated_index=ITEM_INDEX)
                trace.append(event)
                machine.reg_write(UC_X86_REG_EAX,v&0xffffffff)
                machine.reg_write(UC_X86_REG_ESP,current+4);machine.reg_write(UC_X86_REG_EIP,ret)
                return
            if name in metadata:
                if marker_base is not None and name=="ITEM_getInt" and ret==4893672:
                    probe.update(call_site=ret-5,entry=addr,returned=False)
                    return
                blocked.append(dict(kind="metadata_after_attachment_boundary",name=name,address=addr,call_site=ret-5))
                machine.emu_stop();return
            if not ENTRY<=addr<hi or addr+n>hi:
                blocked.append(dict(kind="unadmitted_dependency",address=addr,symbols=sorted(labels[addr])))
                machine.emu_stop()
        def write_hook(machine,access,addr,n,value,_):
            if not STACK<=addr or addr+n>STACK+0x10000:
                blocked.append(dict(kind="unadmitted_write",address=addr,size=n));machine.emu_stop()
        def read_hook(_machine,_access,addr,n,_value,_data):
            if probe and pool<=addr<pool+pool_size:
                pool_reads.append(dict(relative_to_selected_record=addr-record,size=n))
        h=cpu.hook_add(UC_HOOK_CODE,hook);m=cpu.hook_add(UC_HOOK_MEM_WRITE,write_hook)
        if marker_base is not None:
            read_handle=cpu.hook_add(UC_HOOK_MEM_READ,read_hook)
        try:cpu.emu_start(ENTRY,STOP,count=15000)
        except UcError as exc:blocked.append(dict(kind="cpu_fault",address=cpu.reg_read(UC_X86_REG_EIP),detail=str(exc)))
        finally:
            cpu.hook_del(h);cpu.hook_del(m)
            if marker_base is not None:
                cpu.hook_del(read_handle)
        if marker_base is not None:
            matching_offsets=[r["relative_to_selected_record"] for r in pool_reads
                              if r["size"]==4 and 0<r["relative_to_selected_record"]<stride
                              and probe.get("value")==marker_base+stride+r["relative_to_selected_record"]]
            return dict(probe=probe,pool_reads=pool_reads,matching_offsets=sorted(set(matching_offsets)),
                        blocked=blocked,controlled_calls=trace)
        returned=cpu.reg_read(UC_X86_REG_EIP)==STOP and cpu.reg_read(UC_X86_REG_ESP)==sp+4
        if not returned and not blocked:blocked.append(dict(kind="instruction_budget",address=cpu.reg_read(UC_X86_REG_EIP)))
        return dict(allocation_fixture=allocation,attachment_fixture=attachment,
                    returned=returned,result=cpu.reg_read(UC_X86_REG_EAX) if returned else None,
                    blocked=blocked,trace=trace)
    if metadata_probe:
        cases=[execute(True,8,base) for base in (10000,20000)]
        offsets={tuple(case["matching_offsets"]) for case in cases}
        verified=all(case["probe"].get("returned") and not case["blocked"] for case in cases)
        verified=verified and len(offsets)==1 and len(next(iter(offsets)))==1
        return dict(schema="stoneage.pet.recovered25.reward_item_metadata.r1", cases=cases,
                    metadata_getter_selected_field_verified=bool(verified),
                    exe_sha256=cap.EXE_SHA, archive_sha256=cap.ARCHIVE_SHA,
                    getter_window=[getter_target,getter_end],
                    getter_sha256=sha256(take(getter_target,getter_end-getter_target)).hexdigest(),
                    item_pool_git_blob=blob(pool_path.read_bytes()), fixture_item_index=ITEM_INDEX,
                    fixture_attachment_slot=8, original_factory_executed=False,
                    original_item_source_rows_loaded=False, original_notification_executed=False,
                    full_quest_execution_verified=False,historical_official_deployment_verified=False,
                    official_closures=0,npc_locked=True)
    cases=[execute(False,-1),execute(True,-1),execute(True,8),execute(True,255)]
    def names(x):return [e["name"] for e in x["trace"]]
    failed_allocation=cases[0]["returned"] and cases[0]["result"]==0 and "CHAR_addItemSpecificItemIndex" not in names(cases[0])
    failed_attach=[x["returned"] and x["result"]==0 and "ITEM_endExistItemsOne" in names(x) for x in (cases[1],cases[3])]
    success_boundary=any(x["kind"]=="metadata_after_attachment_boundary" for x in cases[2]["blocked"]) and "ITEM_endExistItemsOne" not in names(cases[2])
    assert failed_allocation and all(failed_attach) and success_boundary, cases
    return dict(schema="stoneage.pet.recovered25.helper718_native_reward_item_boundary.r2",
        exe_sha256=cap.EXE_SHA,archive_sha256=cap.ARCHIVE_SHA,
        source_reward_block=source["ordinal"],source_item_identity=item,source_quest_git_blob=QUEST,
        prior_descendant_factory_acceptance_git_blob=FACTORY,
        prior_descendant_factory_profiles=f["native_profiles"],
        native_entry=ENTRY,window=[ENTRY,hi],window_sha256=sha256(take(ENTRY,hi-ENTRY)).hexdigest(),
        cases=cases,failed_allocation_stops=failed_allocation,failed_attachment_cleanup=failed_attach,
        controlled_diagnostic_adapters=True,prior_blocked_diagnostic_sha256="e8cda552f7ca92f1ab63babab29a45e71c32c8d0bc8d0e131b9719615ce64f38",
        successful_attachment_metadata_boundary=success_boundary,
        actual_item_allocation_executed=False,actual_item_attachment_executed=False,
        original_metadata_and_notification_executed=False,
        full_quest_execution_verified=False,historical_official_deployment_verified=False,
        original_assets_published=False,official_closures=0,npc_locked=True)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True);p.add_argument("--exe",type=Path,required=True)
    p.add_argument("--metadata-probe",action="store_true")
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe,a.metadata_probe),sort_keys=True))
