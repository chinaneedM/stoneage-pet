"""Bounded native item-use dispatcher on the actual loaded item 19624 instance.

The original CHAR_ItemUse and ITEM_petFollow execute with real item and
character getters where admitted. The placement return is deliberately
controlled, not a world mutation; observation of a dispatcher return cannot
establish actual placement or original client/network behavior. Unknown
dependencies and writes stop the case and are retained.
"""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import struct

from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_wild_birth_preflight import code_symbols

OWNER, TARGET, OTHER, SLOT = 1, 2, 3, 6
CHAR_POOL, STACK, STACK_SIZE = 0x2A000000, 0x2B000000, 0x10000
STOP, DIAG = STACK+0x100, STACK+0x200
DISPATCH = 0x4746E0
ROSTER, ITEMS = 0x1CBC, 0x4C0
NATIVE_NAMES = {
    "CHAR_ItemUse", "ITEM_petFollow", "CHAR_CHECKINDEX", "CHAR_CHECKPETINDEX",
    "CHAR_CHECKITEMINDEX", "CHAR_getInt", "CHAR_getIntStrict", "CHAR_getWorkInt",
    "CHAR_setWorkInt", "CHAR_getFlg", "CHAR_getChar", "CHAR_getCharPet", "CHAR_getCharPetElement",
    "CHAR_getItemIndex", "CHAR_CHECKJOINENEMY", "CHAR_getDX", "CHAR_getDY",
    "ITEM_CHECKINDEX", "ITEM_getInt", "ITEM_getChar", "ITEM_getFunctionPointer",
}
CONTROLLED_NOTICE_NAMES = {
    "CHAR_talkToCli", "CHAR_sendAction", "CHAR_sendActionToCli",
    "CHAR_sendStatusString", "CHAR_sendStatusStringToAround",
    "CHAR_sendItemDataOne", "CHAR_sendItemData", "CHAR_sendItemDataToCli",
    "LogItem", "getfdFromCharaIndex", "getfdFromchar_index",
}
DELETE_NAMES = {"CHAR_DelItem", "ITEM_endExistItemsOne", "ITEM_endExistItemsOneCheck"}


def observe_dispatch(cpu, take, raw, old_names, callback, item_index,
                     argument_pointer, level_limit, item_pool, item_stride,
                     item_capacity, count_global, *, placement_runner=None):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE
    from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_EFLAGS
    assert callback == 0x502A40 and old_names[callback] == "ITEM_petFollow"
    assert item_stride == 1924 and level_limit == 80
    assert argument_pointer == item_pool+item_index*item_stride+0x1CC
    names, sections, starts = defaultdict(set), {}, defaultdict(set)
    for name, address, kind, storage, section in code_symbols(raw):
        if name == ".text":
            continue
        names[address].add(name.lstrip("_"))
        sections[address] = section
        if name.startswith("_") and (kind & 32 or storage in (2,3)):
            starts[section].add(address)
    assert "CHAR_ItemUse" in names[DISPATCH]
    cs=Cs(CS_ARCH_X86, CS_MODE_32)
    cs.detail=True
    windows={}
    edges={}
    for address, aliases in sorted(list(names.items())):
        if not aliases & NATIVE_NAMES:
            continue
        end=min(x for x in starts[sections[address]] if x>address)
        assert 0<end-address<=65536
        data=take(address,end-address)
        insns=list(cs.disasm(data,address))
        assert insns and insns[-1].address+insns[-1].size==end, (aliases,address,end)
        windows[address]={"end":end,"names":sorted(aliases),"sha256":sha256(data).hexdigest()}
        for i in insns:
            if i.mnemonic=="call" and i.operands and i.operands[0].type==X86_OP_IMM:
                target=i.operands[0].imm
                edges[target,i.address+i.size]=sorted(names[target])
    assert DISPATCH in windows and callback in windows
    assert sha256(take(callback,0x260)).hexdigest()=="b1b73219b21fdc87097fc9746bc3f0862769755d12d07383906033f12de8e8b0"
    stride,work=capture.CHAR_STRIDE,capture.WORK_OFFSET
    owner=CHAR_POOL+OWNER*stride
    pet=CHAR_POOL+TARGET*stride
    pool_bytes=4*stride
    item_bytes=item_capacity*item_stride
    cpu.mem_map(CHAR_POOL,(pool_bytes+4095)&~4095)
    cpu.mem_map(STACK,STACK_SIZE)
    joined = placement_runner is not None
    if joined:
        from tools import pet_recovered25_native_follow_placement as placement
        from tools import pet_recovered25_native_map_link_fixture as mf
        for address,size in ((placement.OBJECTS,4096),(mf.LOOKUP,0x2000),
                             (mf.TILES,mf.TILE_BYTES),(mf.NODES,0x1000)):
            cpu.mem_map(address,size)
        tile=mf.TILES+4*(122*mf.WIDTH+121)
    original_items=bytes(cpu.mem_read(item_pool,item_bytes))
    original_count=bytes(cpu.mem_read(count_global,4))
    def put(address,*values):
        cpu.mem_write(address,struct.pack(f"<{len(values)}i",*values))
    def get(address,n=1):
        return struct.unpack(f"<{n}i",cpu.mem_read(address,4*n))
    def trial(*,level=80,owned=True,battle=0,follower=-1,stale=False,has_item=True,drop_result=1,map_mode='empty',object_full=False):
        cpu.mem_write(CHAR_POOL,bytes(pool_bytes))
        cpu.mem_write(item_pool,original_items)
        cpu.mem_write(count_global,original_count)
        cpu.mem_write(STACK,bytes(STACK_SIZE))
        put(0x5AB500,4)
        put(0x6C63F0,CHAR_POOL)
        for index,kind in ((OWNER,1),(TARGET,3),(OTHER,3)):
            actor=CHAR_POOL+index*stride
            put(actor,int(index!=OTHER or not stale))
            put(actor+4+0x36*4,kind)
            put(actor+4+8*4,level if index==TARGET else 80)
            put(actor+4+10*4,100,10)
            put(actor+ITEMS,*([-1]*20))
            put(actor+ROSTER,*([-1]*5))
            for field in range(7):
                cpu.mem_write(actor+capture.STRINGS_OFFSET+64*field,
                              f'actor{index}-field{field}'.encode().ljust(64,b'\0'))
        put(owner+work,battle)
        put(owner+work+0x74*4,follower)
        put(owner+ROSTER,*([-1]*4+[TARGET if owned else -1]))
        put(owner+ITEMS+SLOT*4,item_index if has_item else -1)
        # Explicit fixture coordinates, not original map occupancy.
        put(owner+4+4*4,20,120,121,3)
        put(pet+4+4*4,20,121,122,3)
        if joined:
            put(owner+4+0x57*4,-1)
            put(pet+work+0x46*4,-1)
            for actor,field,value in ((OWNER,2,b"account-alpha"),(OWNER,0,b"name-beta"),
                                      (TARGET,3,b"account-alpha"),(TARGET,4,b"name-beta"),
                                      (TARGET,6,b"123456789i240")):
                cpu.mem_write(CHAR_POOL+actor*stride+capture.STRINGS_OFFSET+field*64,
                              value.ljust(64,b"\0"))
            put(0x5ab4e0,41);put(0x6bf390,123456789)
            cpu.mem_write(placement.OBJECTS,bytes(4096))
            cpu.mem_write(mf.LOOKUP,bytes(0x2000))
            cpu.mem_write(mf.TILES,bytes(mf.TILE_BYTES))
            cpu.mem_write(mf.NODES,bytes(0x1000))
            put(placement.OBJECT_CURSOR,1)
            put(0x5AB250,placement.OBJECTS);put(0x5AB260,4)
            for i in range(4):
                put(placement.OBJECTS+i*placement.OBJECT_STRIDE,int(i==1 or object_full))
            put(mf.FLOOR_MAX,mf.FLOOR);put(mf.FLOOR_LOOKUP,mf.LOOKUP);put(mf.MAP_RECORDS,mf.RECORD)
            put(mf.LOOKUP,*([-1]*(mf.FLOOR+1)));put(mf.LOOKUP+mf.FLOOR*4,0)
            put(mf.RECORD+4,mf.WIDTH,mf.HEIGHT);put(mf.RECORD+0x54,mf.TILES)
            if map_mode=="occupied":
                put(tile,mf.OLD);put(mf.OLD,1,0)
        before_chars=bytes(cpu.mem_read(CHAR_POOL,pool_bytes))
        before_items=bytes(cpu.mem_read(item_pool,item_bytes))
        slot_before=get(owner+ITEMS+SLOT*4)[0]
        count_before=get(count_global)[0]
        sp=STACK+0xD000
        put(sp,STOP,OWNER,TARGET,SLOT)
        cpu.reg_write(UC_X86_REG_ESP,sp)
        cpu.reg_write(UC_X86_REG_EFLAGS,2)
        entries=[];controlled=[];boundaries=[];writes=[];delete_requests=[]
        pending=[];placement_results=[]
        def dispatch(machine,address,size,_):
            if address==STOP:
                machine.emu_stop()
                return
            cur=machine.reg_read(UC_X86_REG_ESP)
            if address in windows:
                ret,*args=get(cur,6)
                entries.append({"address":address,"names":windows[address]["names"],"return_site":ret,"args":args})
            if any(lo<=address and address+size<=w["end"] for lo,w in windows.items()):
                return
            ret,*args=get(cur,6)
            aliases=names[address]
            if aliases & DELETE_NAMES:
                delete_requests.append({"address":address,"names":sorted(aliases),"return_site":ret,"args":args})
            if (address,ret) not in edges:
                boundaries.append({"kind":"unadmitted_edge","address":address,"names":sorted(aliases),"return_site":ret})
                machine.emu_stop()
                return
            value=0
            if "PET_dropPetFollow" in aliases:
                assert args==[OWNER,4,-1,-1,-1]
                if joined:
                    pending.append({"address":address,"return_site":ret,"args":args})
                    machine.emu_stop()
                    return
                value=drop_result
            elif "sscanf" in aliases:
                assert args[0]==argument_pointer and take(args[1],3)==b"%d\0" and STACK<=args[2]<=STACK+STACK_SIZE-4
                put(args[2],level_limit)
                value=1
            elif "getreent" in aliases:
                value=DIAG
            elif "fprintf" in aliases:
                value=0
            elif aliases & CONTROLLED_NOTICE_NAMES:
                # Record external notification/log request only; no delivery.
                value=23 if aliases & {"getfdFromCharaIndex","getfdFromchar_index"} else 0
            else:
                boundaries.append({"kind":"unadmitted_dependency","address":address,"names":sorted(aliases),"return_site":ret})
                machine.emu_stop()
                return
            controlled.append({"address":address,"names":sorted(aliases),"return_site":ret,"args":args,"return":value})
            machine.reg_write(UC_X86_REG_EAX,value&0xffffffff)
            machine.reg_write(UC_X86_REG_ESP,cur+4)
            machine.reg_write(UC_X86_REG_EIP,ret)
        def write(machine,access,address,size,value,_):
            if STACK<=address and address+size<=STACK+STACK_SIZE:
                return
            if (CHAR_POOL<=address and address+size<=CHAR_POOL+pool_bytes or
                item_pool<=address and address+size<=item_pool+item_bytes or
                address==count_global and size==4):
                writes.append({"address":address,"size":size,"value":value&((1<<(size*8))-1)})
                return
            boundaries.append({"kind":"unadmitted_write","address":address,"size":size})
            raise RuntimeError("write outside explicit dispatcher fixture")
        def execute(entry):
            hooks=(cpu.hook_add(UC_HOOK_CODE,dispatch),cpu.hook_add(UC_HOOK_MEM_WRITE,write))
            try:
                cpu.emu_start(entry,STOP,count=30000)
            finally:
                for hook in hooks:
                    cpu.hook_del(hook)
        error=None
        try:
            execute(DISPATCH)
            if pending:
                assert joined and len(pending)==1
                request=pending[0]
                assert cpu.reg_read(UC_X86_REG_EIP)==request["address"]
                cur=cpu.reg_read(UC_X86_REG_ESP)
                context=cpu.context_save()
                snapshot=bytes(cpu.mem_read(STACK,STACK_SIZE))
                same_machine, placed=placement_runner(shared=cpu,shared_mode=True,native_object=True,
                                                      map_mode=map_mode,notice_return=0,player_notice=True)
                assert same_machine is cpu
                placement_results.append(placed)
                assert placed["native_return"] in (0,1) and placed["stopped_before"] is None
                cpu.context_restore(context)
                cpu.mem_write(STACK,snapshot)
                cpu.reg_write(UC_X86_REG_EAX,placed["native_return"])
                cpu.reg_write(UC_X86_REG_ESP,cur+4)
                cpu.reg_write(UC_X86_REG_EIP,request["return_site"])
                execute(request["return_site"])
                assert len(pending)==1
        except Exception as exc:
            error=type(exc).__name__+": "+str(exc)
            if joined:
                import traceback
                error += "\n"+traceback.format_exc()
        eip=cpu.reg_read(UC_X86_REG_EIP)
        returned=eip==STOP and cpu.reg_read(UC_X86_REG_ESP)==sp+4 and error is None and not boundaries
        result={"fixture":{"level":level,"owned":owned,"battle_work0":battle,"existing_follower":follower,
                           "stale":stale,"has_item":has_item,"controlled_drop_result":drop_result},
                "returned":returned,"eip":eip,"error":error,"boundaries":boundaries,"native_entries":entries,
                "controlled_calls":controlled,"delete_requests":delete_requests,"native_writes":writes,
                "callback_entered":any(e["address"]==callback for e in entries),
                "drop_requests":[e for e in controlled if "PET_dropPetFollow" in e["names"]],
                "inventory_slot_before":slot_before,"inventory_slot_after":get(owner+ITEMS+SLOT*4)[0],
                "item_pool_count_before":count_before,"item_pool_count_after":get(count_global)[0],
                "item_live_after":get(item_pool+item_index*item_stride)[0],
                "item_pool_changed":before_items!=bytes(cpu.mem_read(item_pool,item_bytes)),
                "character_pool_changed":before_chars!=bytes(cpu.mem_read(CHAR_POOL,pool_bytes))}
        if joined:
            chain=[];node=get(tile)[0];seen=set()
            while node:
                assert node in (mf.OLD,mf.NEW) and node not in seen
                seen.add(node);oid,node=get(node,2);chain.append(oid)
            result.update(native_placement_requests=pending,native_placement_results=placement_results,
                          map_mode=map_mode,object_full=object_full,
                          owner_roster=list(get(owner+ROSTER,5)),
                          owner_follow=get(owner+work+0x74*4)[0],
                          pet_object=get(pet+work+0x46*4)[0],tile_chain=chain,
                          object_flags=[get(placement.OBJECTS+i*placement.OBJECT_STRIDE)[0] for i in range(4)])
        return result
    cases={} if joined else {
        "successful_drop_request":trial(),
        "failed_drop_request":trial(drop_result=0),
        "over_level":trial(level=81),
        "not_owned":trial(owned=False),
        "battle":trial(battle=1),
        "already_following":trial(follower=OTHER),
        "stale_following":trial(follower=OTHER,stale=True),
        "empty_inventory_slot":trial(has_item=False),
    }
    if joined:
        cases={"empty":trial(),"occupied":trial(map_mode="occupied"),
               "object_full":trial(object_full=True),"battle":trial(battle=1),
               "over_level":trial(level=81),"not_owned":trial(owned=False),
               "empty_slot":trial(has_item=False)}
    cpu.mem_write(item_pool,original_items)
    cpu.mem_write(count_global,original_count)
    if joined:
        return {"schema":"stoneage.pet.recovered25.native_follow_dispatch_placement.r1",
                "item_id":19624,"source_item_native_factory_used":True,
                "cases":cases,"actual_placement_executed":any(c["native_placement_results"] for c in cases.values()),
                "official_closures":0,"npc_locked":True,
                "scope":"Same-machine original dispatcher/callback, native placement and resume on a source-loaded item; controlled external map node allocation, diagnostics and notices. No live server or official deployment."}
    return {"schema":"stoneage.pet.recovered25.native_follow_dispatch.r2",
            "prior_r1":{"artifact_id":16249532998,"raw_blob":"c388a0d7ff15421b50831319c2e4d1fd0a82af91","raw_sha256":"9aa53034ceec3e1a29d50973a79c00f83d40d7f9fa7b241c83c8ec90258c06ce","returned":1,"stopped_before_CHAR_getChar":7},
            "native_windows":{str(a):w for a,w in windows.items()},
            "item_id":19624,"source_item_native_factory_used":True,
            "cases":cases,"case_counts":{"total":len(cases),
              "returned":sum(c["returned"] for c in cases.values()),
              "callback_entered":sum(c["callback_entered"] for c in cases.values()),
              "drop_requested":sum(bool(c["drop_requests"]) for c in cases.values())},
            "actual_placement_executed":False,"original_client_or_server_started":False,
            "official_closures":0,"npc_locked":True,
            "scope":"Exact dispatcher/callback and admitted helpers on a native-allocated source item. Controlled placement result and external notice requests; incomplete cases and delete requests are observations, not completed consumption behavior."}


def derive(archive,executable,*,joined=False):
    from tools.pet_recovered25_native_item_loader import derive as load
    probe=True
    if joined:
        from functools import partial
        from tools.pet_recovered25_native_follow_placement import derive as placement
        runner=placement(archive,executable,post_notice=True,post_getchar=True,post_log=True,return_runner=True)
        probe=partial(observe_dispatch,placement_runner=runner)
    full=load(archive,executable,dispatch_probe=probe)
    allocated=full["loaded_item_factory"]["cases"]["allocated"]
    result=allocated["follow_dispatch"]
    result.update(archive_sha256=full["archive_sha256"],executable_sha256=full["executable_sha256"],
                  itemset_sha256=full["itemset_sha256"],source_line_sha256=full["source_line_sha256"],
                  instance_numeric_prefix=allocated["instance_numeric_prefix"],
                  instance_use_callback_symbol=allocated["instance_use_callback_symbol"],
                  instance_use_argument=allocated["instance_use_argument"])
    assert result["instance_use_callback_symbol"]=="ITEM_petFollow" and result["instance_numeric_prefix"][0]==19624
    return result


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    p.add_argument("--joined",action="store_true")
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe,joined=a.joined),sort_keys=True))
