"""Original mixed25 pickup gates and isolated map removal, independent fixtures.

Actor pickup stops before object deletion/notification; map removal executes
separately against synthetic tile chains, with freeMemory and diagnostics controlled.
"""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture
from tools import pet_recovered25_native_map_link_fixture as mf
from tools.pet_recovered25_native_pickup_boundary import setup, PICKUP, ENDOBJECT, DELETE
from tools.pet_recovered25_wild_birth_replay import map_image
from tools.pet_recovered25_native_follow_callers import decoded_edges

POOL, STACK, STACK_SIZE, STOP = 0x2A000000, 0x2B000000, 0x10000, 0x2B000100
OWNER, PET, ACTORS, ROSTER = 1, 2, 9, 0x1CBC
REMOVE = (0x4f5150, 0x4f52f0, "0b17d9a1a9141912de04cfa52d430d9a3487871640ef0881e9c53cd278c38948")


def native_pickup(archive, executable, *, joined=False, post_status=False, baseline=None, post_talk=False, post_log=False, return_runner=False):
    assert not post_log or post_talk
    assert not post_talk or post_status
    assert not post_status or joined and baseline is not None
    from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
    from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_EFLAGS
    raw,take,names,starts,cs = setup(archive,executable)
    admitted_names = {"CHAR_pickupFollowPet","CHAR_CHECKINDEX","CHAR_getCharPetElement",
        "CHAR_getCharPet","CHAR_getWorkInt","CHAR_getInt","CHAR_getIntStrict","CHAR_setWorkInt","CHAR_getChar"}
    if joined:
        admitted_names.update({"CHAR_setCharPet","CHAR_setPetUniCode","CHAR_setChar","CHAR_setInt","CHAR_ObjectDelete","endObjectOne","MAP_removeObj",
                               "OBJECT_getType","OBJECT_getIndex","OBJECT_getFloor","OBJECT_getX","OBJECT_getY","CHECKOBJECT","CHECKOBJECTUSE"})
    windows = []
    for addresses in starts.values():
        ordered = sorted(addresses)
        for lo,hi in zip(ordered,ordered[1:]):
            if names[lo]&admitted_names:
                windows.append((lo,hi))
    assert (PICKUP[0],PICKUP[1]) in windows
    edges = {}
    instructions = set()
    fingerprints = []
    for lo,hi in windows:
        body = take(lo,hi-lo)
        ops,end,calls = decoded_edges(cs,body,lo,set(names))
        assert end == hi
        instructions.update(i.address for i in ops)
        fingerprints.append({"start":lo,"end":hi,"sha256":sha256(body).hexdigest(),"aliases":sorted(names[lo])})
        for e in calls:
            if e["kind"]=="call":
                edges[e["target"],e["site"]+5] = names[e["target"]]
    if joined:
        # Exact source windows independently replayed by pinned capture roster
        # acceptance, not inferred from the pickup caller alone.
        for a,b,digest in ((0x431fa0,0x43222b,"b7b21c0307e22e7a22eab2dd9d1518d7f6a158fbb5d8dcaeec3d15181ac4dd20"),
                           (0x432230,0x4322fb,"beef329978e5836bb9e7ab16709d1d1554da29d6fdc9b72e2564585109a16290")):
            assert sha256(take(a,b-a)).hexdigest()==digest
        for lo,hi,digest in (DELETE,ENDOBJECT,REMOVE):
            assert (lo,hi) in windows and sha256(take(lo,hi-lo)).hexdigest()==digest
    stride,work,strings = capture.CHAR_STRIDE,capture.WORK_OFFSET,capture.STRINGS_OFFSET
    objbase,objstride=0x2C000000,296
    tile_index=122*mf.WIDTH+121
    tile=mf.TILES+4*tile_index
    sentinel=mf.NODES+0x300

    def trial(*, actor=OWNER, selector=PET, follower=PET, full=False, mismatch=False,
              inactive_pet=False, other_slot=False, empty_roster=False, identity_variant=None, occupied=False, notice_return=0, serial_seed=b"123456789i240", serial_counter=41, status_return=0, shared=None, stale_after_cleanup=False, moved_shared=False):
        if stale_after_cleanup and (shared is None or selector != -1):
            raise ValueError("Stale cleanup mode requires the existing machine and implicit pickup")
        assert not moved_shared or (shared is not None and not stale_after_cleanup and joined and post_log)
        px,py=121,122
        tile_index=py*mf.WIDTH+px
        tile=mf.TILES+4*tile_index
        target_obj=2
        actor_count=ACTORS if shared is None else 4
        cpu = shared if shared is not None else Uc(UC_ARCH_X86,UC_MODE_32)
        if shared is None:
            map_image(cpu,raw)
            cpu.mem_map(POOL,(ACTORS*stride+4095)&~4095)
            cpu.mem_map(STACK,STACK_SIZE)
        def put(addr,*values):
            cpu.mem_write(addr,struct.pack("<"+"I"*len(values),*(v&0xffffffff for v in values)))
        def get(addr,n=1):
            return struct.unpack("<"+"i"*n,cpu.mem_read(addr,4*n))
        def rec(a): return POOL+a*stride
        if shared is None:
            put(0x5AB500,ACTORS)
            put(0x6C63F0,POOL)
            for a in range(1,8):
                put(rec(a),int(not(inactive_pet and a==PET)))
                put(rec(a)+ROSTER,*([-1]*5))
                put(rec(a)+work+0x74*4,-1)
                put(rec(a)+work+0x46*4,-1)
                for f in range(7):
                    # Synthetic identities: no historical source strings are inferred.
                    word = b"other" if mismatch and a==PET else b"same"
                    cpu.mem_write(rec(a)+strings+64*f,word+b"\0")
            if joined:
                # All fields differ except the two observed identity pairs.
                for a in range(1,8):
                    for field in range(7):
                        cpu.mem_write(rec(a)+strings+64*field,f"actor{a}-field{field}".encode().ljust(63,b"!")+b"\0")
                def set_identity(a,field,value):
                    cpu.mem_write(rec(a)+strings+64*field,value.ljust(64,b"\0"))
                set_identity(OWNER,2,b"account-alpha")
                set_identity(OWNER,0,b"name-beta")
                set_identity(PET,3,b"account-alpha" if identity_variant not in ("account","swapped") else b"name-beta")
                set_identity(PET,4,b"name-beta" if identity_variant not in ("name","swapped") else b"account-alpha")
                set_identity(PET,6,serial_seed)
                put(0x6bf390,123456789);put(0x5ab4e0,serial_counter)
                for addr,size in ((objbase,4096),(mf.LOOKUP,0x2000),(mf.TILES,mf.TILE_BYTES),(mf.NODES,0x1000)):
                    cpu.mem_map(addr,size)
                put(0x5AB250,objbase);put(0x5AB260,4)
                for oid in (1,2,3):
                    put(objbase+oid*objstride,1)
                    put(objbase+oid*objstride+280,121,122,mf.FLOOR)
                put(mf.FLOOR_MAX,mf.FLOOR);put(mf.FLOOR_LOOKUP,mf.LOOKUP);put(mf.MAP_RECORDS,mf.RECORD)
                put(mf.LOOKUP,*([-1]*(mf.FLOOR+1)));put(mf.LOOKUP+4*mf.FLOOR,0)
                put(mf.RECORD+4,mf.WIDTH,mf.HEIGHT);put(mf.RECORD+0x54,mf.TILES)
                put(mf.NEW,target_obj,0)
                if occupied:
                    put(mf.OLD,1,mf.NEW);put(tile,mf.OLD)
                else:put(tile,mf.NEW)
                put(sentinel,99,0);put(tile+4,sentinel)
                initial_map=bytes(cpu.mem_read(mf.TILES,mf.TILE_BYTES))
                initial_nodes=bytes(cpu.mem_read(mf.NODES,0x1000))
                initial_records=bytes(cpu.mem_read(mf.LOOKUP,0x2000))
                initial_objects=bytes(cpu.mem_read(objbase,4096))
                put(rec(PET)+20,mf.FLOOR,121,122)
                # Observed post-placement state from accepted report; the fixture
                # does not execute the forward placement within this trial.
                put(rec(PET)+8392,1,0)
                put(rec(PET)+336,1)
            roster = [3,4,5,6,7] if full else [-1]*5 if empty_roster else [3,4,-1,5,6]
            if other_slot:
                roster[0]=PET
            put(rec(OWNER)+ROSTER,*roster)
            put(rec(OWNER)+work+0x74*4,follower)
            put(rec(PET)+work+0x46*4,target_obj if joined else 7)
        else:
            assert joined and post_log and get(0x5AB500)[0]==actor_count and get(0x6C63F0)[0]==POOL
            roster=list(get(rec(OWNER)+ROSTER,5));follower=get(rec(OWNER)+work+0x74*4)[0]
            target_obj=get(rec(PET)+work+0x46*4)[0]
            assert follower==PET and 0<=target_obj<4 and target_obj!=1
            if stale_after_cleanup:
                assert get(rec(PET))[0] == 0 and get(objbase+target_obj*objstride)[0] == 0 and get(tile)[0] == 0
            else:
                assert get(objbase+target_obj*objstride)[0]!=0
            if moved_shared:
                floor,px,py=get(rec(PET)+20,3)
                assert floor==mf.FLOOR and 0<=px<mf.WIDTH and 0<=py<mf.HEIGHT and (px,py)!=(121,122)
                assert max(abs(px-121),abs(py-122))==1
                tile_index=py*mf.WIDTH+px
                tile=mf.TILES+4*tile_index
                assert get(mf.TILES+4*(122*mf.WIDTH+121))[0]==0
            assert get(objbase+target_obj*objstride+280,3)==(px,py,mf.FLOOR)
            assert get(rec(PET)+20,3)==(mf.FLOOR,px,py)
            assert PET not in roster and -1 in roster
            occupied=get(tile)[0]==mf.OLD
            serial_seed=bytes(cpu.mem_read(rec(PET)+strings+384,64)).split(b'\0',1)[0]
            serial_counter=get(0x5ab4e0)[0]
            initial_map=bytes(cpu.mem_read(mf.TILES,mf.TILE_BYTES))
            initial_nodes=bytes(cpu.mem_read(mf.NODES,0x1000))
            initial_records=bytes(cpu.mem_read(mf.LOOKUP,0x2000))
            initial_objects=bytes(cpu.mem_read(objbase,4096))
        if moved_shared:
            node=get(tile)[0]; initial_chain=[]; seen=set()
            while node:
                assert node in (mf.OLD,mf.NEW) and node not in seen
                seen.add(node);oid,node=get(node,2);initial_chain.append(oid)
            assert initial_chain==([1,target_obj] if occupied else [target_obj])
        before = bytes(cpu.mem_read(POOL,actor_count*stride))
        sp = STACK+0xD000
        put(sp,STOP,actor,selector)
        cpu.reg_write(UC_X86_REG_ESP,sp)
        cpu.reg_write(UC_X86_REG_EFLAGS,2)
        writes,controlled,stops,entered = [],[],[],[]
        map_writes,obj_writes,freed,map_calls,delete_calls=[],[],[],[],[]
        serial_writes,serial_adapters=[],[]
        status_formats,status_calls=[],[]
        third_formats,talk_calls=[],[]
        controlled_logs,full_notices=[],[]
        def cstring(addr):
            for length in range(64):
                b=bytes(cpu.mem_read(addr+length,1))
                if b==b"\0": return bytes(cpu.mem_read(addr,length)) if length else b""
            raise ValueError("unterminated fixture compare")
        def write(_machine,_access,addr,size,val,_data):
            if STACK <= addr <= STACK+STACK_SIZE-size: return
            if joined and addr==0x5ab4e0:
                assert size==4
                serial_writes.append([get(addr)[0],val&0xffffffff]);return
            if joined and addr in (tile,mf.OLD+4,mf.NEW+4):
                assert size==4
                map_writes.append([addr,get(addr)[0],val&0xffffffff]);return
            if joined and addr==objbase+target_obj*objstride:
                assert size==4
                obj_writes.append([get(addr)[0],val&0xffffffff]);return
            if not (POOL <= addr <= POOL+actor_count*stride-size and size==4):
                raise ValueError(f"pickup unexpected write {addr:#x}/{size}")
            a,offset=divmod(addr-POOL,stride)
            if a not in (OWNER,PET): raise ValueError(f"pickup wrote unrelated actor {a}")
            writes.append({"actor":a,"offset":offset,"before":get(addr)[0],
                           "after":struct.unpack("<i",struct.pack("<I",val&0xffffffff))[0]})
        def dispatch(machine,addr,size,_data):
            if addr in instructions:
                if joined and addr in (DELETE[0],ENDOBJECT[0],REMOVE[0]):
                    cur=machine.reg_read(UC_X86_REG_ESP)
                    assert STACK<=cur<=STACK+STACK_SIZE-20
                    if addr==REMOVE[0]:map_calls.append(list(get(cur+4,4)))
                    else:delete_calls.append([addr,get(cur+4)[0]])
                if addr in names and names[addr]&admitted_names:
                    entered.append({"address":addr,"aliases":sorted(names[addr])})
                return
            cur=machine.reg_read(UC_X86_REG_ESP)
            if not STACK<=cur<=STACK+STACK_SIZE-24: raise ValueError("unexpected stack")
            ret,*args=get(cur,6)
            ret &= 0xffffffff
            aliases=edges.get((addr,ret),set())
            if "getreent" in aliases:
                label,value="getreent",STACK+0x200
            elif "fprintf" in aliases:
                label,value="fprintf",0
            elif joined and "CHAR_sendCDArroundChar_Main" in aliases and addr==4436560:
                assert args[:4]==[mf.FLOOR,px,py,target_obj]
                label,value="controlled_delete_notification",notice_return
            elif joined and "freeMemory" in aliases:
                assert args[0]==mf.NEW and not freed
                freed.append(args[0]);label,value="freeMemory",0
            elif post_log and addr==4293136 and ret==4678705 and "LogPet" in aliases:
                assert not controlled_logs and len(talk_calls)==1
                assert STACK<=cur<=STACK+STACK_SIZE-52
                words=list(get(cur+4,12))
                # Existing fixtures seed zero here. A moved follower carries
                # nonzero actor data (including level). Keep the other four
                # exact pointer/constant checks, and verify the fourth word
                # against the explicitly seeded original actor field8.
                # The hypothesis must pass on original execution; do not
                # silently accept an arbitrary logging argument.
                expected_word=get(rec(PET)+4+8*4)[0] if moved_shared else 0
                expected_words=[rec(OWNER)+strings,rec(OWNER)+strings+128,rec(PET)+strings,expected_word,5868689]
                assert words[:5]==expected_words,{"actual":words,"expected_prefix":expected_words,"moved_shared":moved_shared,"position":[px,py]}
                if moved_shared:
                    callops,_,_=decoded_edges(cs,take(PICKUP[0],PICKUP[1]-PICKUP[0]),PICKUP[0],set(names))
                    ci=next(i for i,op in enumerate(callops) if op.address==ret-5)
                    from tools.pet_recovered25_native_pickup_boundary import summarize
                    controlled_log_setup=[summarize(op) for op in callops[max(0,ci-48):ci+1]]
                # Capture full stack words; only the observed leading five
                # are qualified here, not an inferred complete LogPet ABI.
                controlled_logs.append({"site":ret-5,"raw_stack_words":words,"controlled_return":status_return})
                if moved_shared:controlled_logs[-1].update(expected_prefix=expected_words,caller_setup=controlled_log_setup)
                label,value="controlled_pickup_log",status_return
            elif post_log and addr==4661136 and ret==4678791 and "CHAR_talkToCli" in aliases:
                assert full and not writes and not delete_calls and args[:4]==[OWNER,-1,5868712,4]
                full_notices.append({"site":ret-5,"raw_args":args,"controlled_return":status_return})
                label,value="controlled_full_roster_talk",status_return
            elif post_talk and addr==5615136 and ret==4678368 and "snprintf" in aliases:
                dest,capacity,fmt,source=args[:4]
                assert capacity==256 and fmt==5868681
                assert source==rec(PET)+strings+64
                assert STACK<=dest<=STACK+STACK_SIZE-capacity
                template=bytes(cpu.mem_read(fmt,256)).split(b"\0",1)[0]
                # Only one source string conversion is admitted. All other
                # formats fail closed, preserving exact format bytes.
                third_formats.append({"site":ret-5,"format_hex":template.hex(),
                                      "capacity":capacity,"source_pointer":source,"source_hex":cstring(source).hex()})
                assert template.count(b"%s")==1 and b"%" not in template.replace(b"%%",b"").replace(b"%s",b""),template.hex()
                payload=template%cstring(source)
                clipped=payload[:capacity-1]
                cpu.mem_write(dest,clipped+b"\0")
                third_formats[-1].update(destination=dest,payload_hex=clipped.hex(),would_write=len(payload))
                label,value="controlled_pickup_talk_formatter",len(payload)
            elif post_talk and addr==4661136 and ret==4678403 and "CHAR_talkToCli" in aliases:
                assert len(third_formats)==1 and args[0]==OWNER and args[2]==third_formats[0]["destination"]
                payload=bytes(cpu.mem_read(args[2],256)).split(b"\0",1)[0]
                assert payload.hex()==third_formats[0]["payload_hex"]
                talk_calls.append({"site":ret-5,"raw_args":args,"payload_hex":payload.hex(),"controlled_return":status_return})
                label,value="controlled_pickup_talk",status_return
            elif post_status and addr==5615136 and ret in (4678070,4678136) and "snprintf" in aliases:
                # Exact caller/format, narrow ABI, controlled formatter only.
                # Neither the third formatter nor actual client notification is admitted.
                dest,capacity,fmt,slot=args[:4]
                template=cstring(fmt)
                assert template in (b"K%d",b"W%d"),(hex(fmt),template)
                assert capacity==3 and slot==roster.index(-1)
                assert STACK<=dest<=STACK+STACK_SIZE-capacity
                payload=template%slot
                cpu.mem_write(dest,payload+b"\0")
                status_formats.append({"site":ret-5,"format_pointer":fmt,"format_hex":template.hex(),
                                       "capacity":capacity,"slot":slot,"payload_hex":payload.hex()})
                label,value="controlled_status_formatter",len(payload)
            elif post_status and addr==4425680 and ret in (4678100,4678168) and "CHAR_sendStatusString" in aliases:
                assert args[0]==OWNER and len(status_formats)==len(status_calls)+1
                assert STACK<=args[1]<=STACK+STACK_SIZE-3
                payload=cstring(args[1])
                assert payload.hex()==status_formats[-1]["payload_hex"]
                status_calls.append({"site":ret-5,"owner":args[0],"payload_hex":payload.hex(),"controlled_return":status_return})
                label,value="controlled_status_notice",status_return
            elif joined and addr in (0x404e80,0x4062a0,0x55ae10,0x55b000,0x55af70,0x55b150) and aliases:
                # Reuse the independently verified capture-roster ABI, with
                # strict destination guards and explicit controlled dependency
                # trace. No generic dependency return is admitted.
                label=sorted(aliases)[0]
                def safe_write(dest,payload):
                    in_stack=STACK<=dest<=STACK+STACK_SIZE-len(payload)
                    in_serial=rec(PET)+strings+384<=dest<=rec(PET)+strings+448-len(payload)
                    in_identity=rec(PET)+strings+192<=dest<=rec(PET)+strings+320-len(payload)
                    assert in_stack or in_serial or in_identity,(hex(dest),len(payload))
                    previous=bytes(cpu.mem_read(dest,len(payload)))
                    cpu.mem_write(dest,payload)
                    serial_adapters.append({"symbol":label,"dest":dest,"before_hex":previous.hex(),"after_hex":payload.hex()})
                if addr==0x404e80:
                    value=2
                elif addr==0x55ae10:
                    if args[0]:safe_write(args[0],struct.pack("<I",123456789))
                    value=123456789
                elif addr==0x55b000:
                    dest,fmt,timestamp,sep,server,counter=get(cur+4,6)
                    assert cstring(fmt)==b"%ld%s%d%d"
                    assert timestamp==123456789 and server==2 and 0<=counter<=999
                    payload=b"%d%s%d%d"%(timestamp,cstring(sep),server,counter)
                    safe_write(dest,payload+b"\0");value=len(payload)
                elif addr==0x4062a0:
                    dest,capacity,source=args[:3]
                    assert 0<capacity<=64
                    safe_write(dest,cstring(source)[:capacity-1]+b"\0");value=dest
                elif addr==0x55af70:
                    source,needle=args[:2]
                    assert 0<=needle<=255
                    at=cstring(source).find(bytes([needle]));value=source+at if at>=0 else 0
                else:
                    dest,source,count=args[:3]
                    assert 0<=count<=64
                    safe_write(dest,bytes(cpu.mem_read(source,count)));value=dest
                serial_adapters.append({"symbol":label,"address":addr,"return_site":ret,"result":value})
            elif "strcmp" in aliases:
                label="strcmp"
                left,right=cstring(args[0]),cstring(args[1])
                value=(left>right)-(left<right)
                controlled.append({"name":label,"args":args[:2],"left_hex":left.hex(),"right_hex":right.hex(),"result":value})
            else:
                stops.append({"address":addr,"aliases":sorted(aliases),"return_site":ret,"raw_args":args})
                machine.emu_stop()
                return
            if label!="strcmp": controlled.append({"name":label,"return_site":ret})
            machine.reg_write(UC_X86_REG_EAX,value&0xffffffff)
            machine.reg_write(UC_X86_REG_ESP,cur+4)
            machine.reg_write(UC_X86_REG_EIP,ret)
        hooks=[cpu.hook_add(UC_HOOK_CODE,dispatch),cpu.hook_add(UC_HOOK_MEM_WRITE,write)]
        error=None
        try: cpu.emu_start(PICKUP[0],STOP,count=50000)
        except (UcError,ValueError) as e: error=str(e)
        finally:
            for hook in hooks:cpu.hook_del(hook)
        returned=cpu.reg_read(UC_X86_REG_EIP)==STOP and cpu.reg_read(UC_X86_REG_ESP)==sp+4 and error is None
        after=bytes(cpu.mem_read(POOL,actor_count*stride))
        result={"args":[actor,selector],"initial_follower":follower,"initial_roster":roster,
            "returned":returned,"eax":struct.unpack("<i",struct.pack("<I",cpu.reg_read(UC_X86_REG_EAX)))[0] if returned else None,
            "stops":stops,"error":error,"writes":writes,"controlled":controlled,"native_entries":entered,
            "roster_after":list(get(rec(OWNER)+ROSTER,5)),"follower_after":get(rec(OWNER)+work+0x74*4)[0],
            "pet_object_after":get(rec(PET)+work+0x46*4)[0],
            "unrelated_records_unchanged":all(before[a*stride:(a+1)*stride]==after[a*stride:(a+1)*stride] for a in range(actor_count) if a not in (OWNER,PET))}
        if joined:
            final_map=bytes(cpu.mem_read(mf.TILES,mf.TILE_BYTES))
            final_nodes=bytes(cpu.mem_read(mf.NODES,0x1000))
            final_objects=bytes(cpu.mem_read(objbase,4096))
            chain,seen=[],set();node=get(tile)[0]
            while node:
                assert node in (mf.OLD,mf.NEW) and node not in seen
                seen.add(node);obj,node=get(node,2);chain.append(obj)
            result.update(identity_variant=identity_variant,notice_return=notice_return,
                          serial_before=serial_seed.decode("ascii"),serial_after=cstring(rec(PET)+strings+384).decode("ascii"),
                          serial_counter_before=serial_counter,serial_counter_after=get(0x5ab4e0)[0],serial_writes=serial_writes,serial_adapters=serial_adapters,
                          initial_tile_chain=[] if stale_after_cleanup else [1,target_obj] if occupied else [target_obj],tile_chain=chain,
                          object_type_after=get(objbase+target_obj*objstride)[0],map_calls=map_calls,delete_calls=delete_calls,
                          object_writes=obj_writes,map_writes=map_writes,freed=freed,
                          unrelated_map_unchanged=initial_map[:4*tile_index]==final_map[:4*tile_index] and initial_map[4*(tile_index+1):]==final_map[4*(tile_index+1):],
                          unrelated_node_bytes_unchanged=all(initial_nodes[i:i+4]==final_nodes[i:i+4] for i in range(0,0x1000,4) if i not in (mf.OLD-mf.NODES+4,mf.NEW-mf.NODES+4)),
                          map_records_unchanged=initial_records==bytes(cpu.mem_read(mf.LOOKUP,0x2000)),
                          unrelated_object_bytes_unchanged=all(initial_objects[i:i+4]==final_objects[i:i+4] for i in range(0,4096,4) if i!=target_obj*objstride))
        if moved_shared:
            result.update(moved_shared_position=[mf.FLOOR,px,py],actual_initial_tile_chain=initial_chain)
        if post_status:
            result.update(status_formats=status_formats,status_calls=status_calls,status_return=status_return)
        if post_talk:
            result.update(third_formats=third_formats,talk_calls=talk_calls)
        if post_log:result.update(controlled_logs=controlled_logs,full_notices=full_notices)
        return result
    if return_runner:
        assert joined and post_log
        return trial
    target_obj=2
    if joined:
        cases={"empty_explicit":trial(empty_roster=True),"empty_implicit":trial(empty_roster=True,selector=-1),
               "middle_occupied_notice0":trial(occupied=True,notice_return=0),"middle_occupied_notice1":trial(occupied=True,notice_return=1),
               "account_mismatch":trial(identity_variant="account"),"name_mismatch":trial(identity_variant="name"),
               "swapped_fields":trial(identity_variant="swapped"),"full_roster":trial(full=True,occupied=True),
               "invalid_owner":trial(actor=-1),"stale_implicit":trial(selector=-1,follower=8),
               "empty_serial":trial(empty_roster=True,serial_seed=b""),
               "serial_wrap":trial(occupied=True,serial_seed=b"",serial_counter=999)}
        success=("empty_explicit","empty_implicit","middle_occupied_notice0","middle_occupied_notice1","empty_serial","serial_wrap")
        mismatch=("account_mismatch","name_mismatch","swapped_fields")
        def restored(c):
            expected=list(c["initial_roster"]);expected[expected.index(-1)]=PET
            return (c["error"] is None and c["roster_after"]==expected and c["follower_after"]==-1
                    and c["delete_calls"]==[[DELETE[0],target_obj],[ENDOBJECT[0],target_obj]]
                    and c["map_calls"]==[[mf.FLOOR,121,122,target_obj]] and c["freed"]==[mf.NEW]
                    and c["object_type_after"]==0 and c["tile_chain"]==[x for x in c["initial_tile_chain"] if x!=target_obj])
        def unchanged_map(c):
            return (not c["delete_calls"] and not c["map_calls"] and not c["freed"]
                    and c["object_type_after"]==1 and c["tile_chain"]==c["initial_tile_chain"]
                    and c["roster_after"]==c["initial_roster"])
        gates={"original_roster_map_object_join":all(restored(cases[k]) for k in success),
               "distinct_identity_mismatches_complete_refusal":all(unchanged_map(cases[k]) and cases[k]["returned"] and cases[k]["eax"]==0 and cases[k]["follower_after"]==-1 for k in mismatch),
               "full_roster_no_delete_before_named_notification":unchanged_map(cases["full_roster"]) and cases["full_roster"]["follower_after"]==PET and len(cases["full_roster"]["stops"])==1 and "CHAR_talkToCli" in cases["full_roster"]["stops"][0]["aliases"],
               "invalid_and_stale_no_delete":all(unchanged_map(cases[k]) and cases[k]["returned"] and cases[k]["eax"]==0 for k in ("invalid_owner","stale_implicit")),
               "unrelated_state_preserved":all(all(c[k] for k in ("unrelated_records_unchanged","unrelated_map_unchanged","unrelated_node_bytes_unchanged","map_records_unchanged","unrelated_object_bytes_unchanged")) for c in cases.values())}
        if post_status:
            # Add controlled-notification return differentials without changing
            # the archived baseline cases or the original source fingerprints.
            cases["empty_status1"]=trial(empty_roster=True,status_return=1)
            cases["middle_status1"]=trial(occupied=True,status_return=1)
            success+=("empty_status1","middle_status1")
            raw_baseline=baseline.read_bytes()
            assert sha256(raw_baseline).hexdigest()=="0c69ce90c9daec4ad58a66fa98cfaad67b8c4dcf4efa60ab9ff3d0b283db47d7"
            prior=json.loads(raw_baseline)
            assert prior["archive_sha256"]==capture.ARCHIVE_SHA and prior["executable_sha256"]==capture.EXE_SHA
            stable=("roster_after","follower_after","tile_chain","map_calls","delete_calls","map_writes",
                    "object_writes","freed","object_type_after","serial_after","serial_counter_after")
            gates["prior_roster_map_serial_state_and_write_prefix_preserved"]=all(
                all(cases[k][q]==v[q] for q in stable) and cases[k]["writes"][:len(v["writes"])]==v["writes"]
                for k,v in prior["cases"].items())
            gates["two_source_formats_and_status_requests"]=all(
                [bytes.fromhex(v["format_hex"]) for v in cases[k]["status_formats"]]==[b"K%d",b"W%d"]
                and len(cases[k]["status_calls"])==2
                and all(v["slot"]==cases[k]["initial_roster"].index(-1) for v in cases[k]["status_formats"])
                for k in success)
            gates["refusals_do_not_emit_status_requests"]=all(
                not cases[k]["status_calls"] and not cases[k]["status_formats"] for k in cases if k not in success)
            gates["post_status_successful_state"]=all(
                restored(cases[k]) and cases[k]["pet_object_after"]==-1 and cases[k]["error"] is None
                and len(cases[k]["stops"])==1 and cases[k]["stops"][0]["aliases"]==["snprintf"]
                and cases[k]["stops"][0]["return_site"]==4678368 for k in success)
            gates["status_return_differential"]=all(
                all(cases[a][key]==cases[b][key] for key in (*stable,"writes","pet_object_after","stops","status_formats"))
                for a,b in (("empty_explicit","empty_status1"),("middle_occupied_notice0","middle_status1")))
            gates["unrelated_state_preserved"]=all(all(c[k] for k in ("unrelated_records_unchanged","unrelated_map_unchanged","unrelated_node_bytes_unchanged","map_records_unchanged","unrelated_object_bytes_unchanged")) for c in cases.values())
            if post_talk:
                # Earlier source report is reproduced in the same job and
                # hash-pinned. Keep every prior state gate, except replace the
                # intentional third-formatter stop with the exact LogPet stop.
                old_path=baseline.parent/"pet-native-pickup-post-status.json"
                old_raw=old_path.read_bytes()
                assert sha256(old_raw).hexdigest()=="c7da18353d22296a7d65bee3bcf4f0c7f160ebe9f02316cb2418b9a3a68c1377"
                old=json.loads(old_raw)
                gates["post_status_successful_state"]=all(
                    restored(cases[k]) and cases[k]["pet_object_after"]==-1 and cases[k]["error"] is None
                    and len(cases[k]["stops"])==1 and cases[k]["stops"][0]["aliases"]==["LogPet"]
                    and cases[k]["stops"][0]["return_site"]==4678705 for k in success)
                gates["prior_status_writes_and_state_preserved"]=all(
                    all(cases[k][q]==v[q] for q in (*stable,"pet_object_after","status_formats","status_calls"))
                    and cases[k]["writes"][:len(v["writes"])]==v["writes"] for k,v in old["cases"].items())
                gates["third_format_and_talk_boundary"]=all(
                    len(cases[k]["third_formats"])==len(cases[k]["talk_calls"])==1 for k in success)
                gates["refusals_no_third_format_or_talk"]=all(not cases[k]["third_formats"] and not cases[k]["talk_calls"] for k in cases if k not in success)
                if post_log:
                    last_raw=(baseline.parent/"pet-native-pickup-post-talk.json").read_bytes()
                    assert sha256(last_raw).hexdigest()=="4e9901ac187906127aea986f026d30878917ab0d54506b8a76ebde267a2fa25d"
                    last=json.loads(last_raw)
                    gates["post_status_successful_state"]=all(
                        restored(cases[k]) and cases[k]["pet_object_after"]==-1 and cases[k]["error"] is None
                        and cases[k]["returned"] and cases[k]["eax"]==1 and not cases[k]["stops"] for k in success)
                    gates["full_roster_no_delete_before_named_notification"]=(
                        unchanged_map(cases["full_roster"]) and cases["full_roster"]["follower_after"]==PET
                        and cases["full_roster"]["returned"] and cases["full_roster"]["eax"]==0
                        and len(cases["full_roster"]["full_notices"])==1 and not cases["full_roster"]["writes"])
                    gates["prior_talk_state_preserved"]=all(
                        all(cases[k][q]==v[q] for q in (*stable,"pet_object_after","status_formats","status_calls","third_formats","talk_calls"))
                        and cases[k]["writes"][:len(v["writes"])]==v["writes"] for k,v in last["cases"].items())
                    gates["log_leading_arguments_match_observed_boundary"]=all(
                        len(cases[k]["controlled_logs"])==1 and
                        cases[k]["controlled_logs"][0]["raw_stack_words"][:5]==last["cases"][k]["stops"][0]["raw_args"]
                        for k in success)
                    gates["refusals_never_reach_log"]=all(not cases[k]["controlled_logs"] for k in cases if k not in success)
                    return {"schema":"stoneage.pet.recovered25.native_pickup_post_log.r1","archive_sha256":capture.ARCHIVE_SHA,
                            "executable_sha256":capture.EXE_SHA,"cases":cases,"gates":gates,
                            "baseline_sha256":sha256(last_raw).hexdigest(),"original_notification_executed":False,
                            "original_log_executed":False,"log_abi_partially_qualified":True,
                            "same_machine_roundtrip_executed":False,"official_closures":0,"npc_locked":True}
                return {"schema":"stoneage.pet.recovered25.native_pickup_post_talk.r1","archive_sha256":capture.ARCHIVE_SHA,
                        "executable_sha256":capture.EXE_SHA,"cases":cases,"gates":gates,
                        "baseline_sha256":sha256(old_raw).hexdigest(),"original_notification_executed":False,
                        "original_log_executed":False,"normal_return_unobserved":True,"official_closures":0,"npc_locked":True}
            return {"schema":"stoneage.pet.recovered25.native_pickup_post_status.r1","archive_sha256":capture.ARCHIVE_SHA,
                    "executable_sha256":capture.EXE_SHA,"windows":fingerprints,"cases":cases,"gates":gates,
                    "baseline_sha256":sha256(raw_baseline).hexdigest(),"original_notification_executed":False,
                    "third_format_and_log_unadmitted":True,"forward_executed_in_same_machine":False,
                    "live_world_executed":False,"official_closures":0,"npc_locked":True}
        return {"schema":"stoneage.pet.recovered25.native_pickup_roster_map_join.r1",
                "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,"windows":fingerprints,"cases":cases,"gates":gates,
                "post_roster_dependencies_observational_only":True,"forward_executed_in_same_machine":False,
                "original_notification_executed":False,"controlled_strcmp_notification_free_diagnostics":True,
                "serial_dependency_adapters_controlled":True,"failed_predecessor":{"head":"3dde506f404895a6b2288917b938ade20e1b9fde","run":48109716245,"job":147631088755,"artifact":16189484524,"reason":"stopped before actual CHAR_setPetUniCode; roster gate false"},
                "live_world_executed":False,"official_closures":0,"npc_locked":True}
    cases={"explicit":trial(),"implicit":trial(selector=-1),
           "invalid_owner":trial(actor=-1),"inactive_owner":trial(actor=0),
           "owner_upper_bound":trial(actor=ACTORS),
           "stale_explicit":trial(selector=8),"stale_implicit":trial(selector=-1,follower=8),
           "inactive_pet":trial(inactive_pet=True),"full_roster":trial(full=True),
           "identity_mismatch":trial(mismatch=True),"already_in_roster":trial(other_slot=True)}
    def reaches_delete(c): return len(c["stops"])==1 and "CHAR_ObjectDelete" in c["stops"][0]["aliases"]
    result={"schema":"stoneage.pet.recovered25.native_pickup_fixture.r1",
        "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
        "windows":fingerprints,"cases":cases,
        "gates":{"no_emulation_errors":all(c["error"] is None for c in cases.values()),
            "unrelated_records_unchanged":all(c["unrelated_records_unchanged"] for c in cases.values()),
            "explicit_and_implicit_reach_delete":all(reaches_delete(cases[k]) and cases[k]["stops"][0]["raw_args"][0]==7 for k in ("explicit","implicit")),
            "invalid_stale_full_mismatch_do_not_delete":all(not reaches_delete(cases[k]) for k in ("invalid_owner","inactive_owner","owner_upper_bound","stale_explicit","stale_implicit","inactive_pet","full_roster","identity_mismatch")),
            "invalid_owner_no_writes":all(not cases[k]["writes"] for k in ("invalid_owner","inactive_owner","owner_upper_bound"))},
        "already_in_roster_observational_only":True,"controlled_strcmp_and_diagnostics":True,
        "object_delete_executed":False,"actual_map_removal_executed":False,
        "official_closures":0,"npc_locked":True}
    return result


def map_removal(archive,executable, *, object_entry=False, char_entry=False):
    from unicorn import Uc,UcError,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
    from unicorn.x86_const import UC_X86_REG_EAX,UC_X86_REG_EIP,UC_X86_REG_ESP,UC_X86_REG_EFLAGS
    raw,take,names,starts,cs=setup(archive,executable)
    assert not char_entry or object_entry
    lo,hi,digest=REMOVE
    assert "MAP_removeObj" in names[lo] and sha256(take(lo,hi-lo)).hexdigest()==digest
    ops,end,calls=decoded_edges(cs,take(lo,hi-lo),lo,set(names))
    assert end==hi
    admitted={i.address for i in ops}
    edges={(e["target"],e["site"]+5):names[e["target"]] for e in calls if e["kind"]=="call"}
    if object_entry:
        a,b,expected=ENDOBJECT
        assert "endObjectOne" in names[a] and sha256(take(a,b-a)).hexdigest()==expected
        extra,extra_end,extra_calls=decoded_edges(cs,take(a,b-a),a,set(names))
        assert extra_end==b
        admitted.update(i.address for i in extra)
        edges.update({(e["target"],e["site"]+5):names[e["target"]] for e in extra_calls if e["kind"]=="call"})
    objects,stride=0x2C000000,296
    char_windows=[]
    type_offset=None
    if char_entry:
        allowed={"CHAR_ObjectDelete","OBJECT_getType","OBJECT_getIndex","OBJECT_getFloor","OBJECT_getX","OBJECT_getY","CHECKOBJECT","CHECKOBJECTUSE"}
        for addresses in starts.values():
            ordered=sorted(addresses)
            for a,b in zip(ordered,ordered[1:]):
                aliases=names[a]
                if not aliases&allowed:continue
                body=take(a,b-a)
                extra,extra_end,extra_calls=decoded_edges(cs,body,a,set(names))
                assert extra_end==b
                admitted.update(i.address for i in extra)
                edges.update({(e["target"],e["site"]+5):names[e["target"]] for e in extra_calls if e["kind"]=="call"})
                char_windows.append({"start":a,"end":b,"aliases":sorted(aliases),"sha256":sha256(body).hexdigest()})
        assert any(q["start"]==DELETE[0] and q["end"]==DELETE[1] and q["sha256"]==DELETE[2] for q in char_windows)
        type_entries=[q for q in char_windows if "OBJECT_getType" in q["aliases"]]
        assert len(type_entries)==1
        # Capture actual record reads. Use a pair of byte patterns, then
        # perturb only the observed field. Do not assume a 32-bit getter or
        # separate type/use fields. Preserve the observations before gating.
        from unicorn import UC_HOOK_MEM_READ
        from unicorn.x86_const import UC_X86_REG_EIP
        type_probe_rows=[]
        def probe_type(seed, patch=None):
            m=Uc(UC_ARCH_X86,UC_MODE_32);map_image(m,raw)
            m.mem_map(STACK,STACK_SIZE);m.mem_map(objects,4096)
            def put(a,*vs):m.mem_write(a,struct.pack("<"+"I"*len(vs),*vs))
            put(0x5AB250,objects);put(0x5AB260,4)
            base=objects+2*stride
            m.mem_write(base,bytes((i*37+seed)%251+1 for i in range(stride)))
            put(base,1)
            if patch is not None:
                off,width,value=patch
                m.mem_write(base+off,value.to_bytes(width,"little"))
            sp=STACK+0xD000;put(sp,STOP,2);m.reg_write(UC_X86_REG_ESP,sp);m.reg_write(UC_X86_REG_EFLAGS,2)
            reads=[]
            def guard(machine,addr,size,_):
                if addr not in admitted:raise ValueError(f"type probe external dependency {addr:#x}")
            def write(_m,_a,addr,size,_v,_d):
                if not STACK<=addr<=STACK+STACK_SIZE-size:raise ValueError("type probe changed nonstack memory")
            def read(machine,_a,addr,size,_v,_d):
                if base<=addr and addr+size<=base+stride:
                    data=bytes(machine.mem_read(addr,size))
                    reads.append({"site":machine.reg_read(UC_X86_REG_EIP),"offset":addr-base,
                                  "width":size,"value":int.from_bytes(data,"little")})
            m.hook_add(UC_HOOK_CODE,guard);m.hook_add(UC_HOOK_MEM_WRITE,write);m.hook_add(UC_HOOK_MEM_READ,read)
            m.emu_start(type_entries[0]["start"],STOP,count=2000)
            assert m.reg_read(UC_X86_REG_EIP)==STOP and m.reg_read(UC_X86_REG_ESP)==sp+4
            row={"seed":seed,"patch":patch,"eax":m.reg_read(UC_X86_REG_EAX),"record_reads":reads}
            type_probe_rows.append(row)
            return row
        left,right=probe_type(17),probe_type(83)
        def possible(row):
            return {(r["offset"],r["width"]) for r in row["record_reads"]
                    if r["width"] in (1,2,4) and (r["value"]==row["eax"] or
                        (int.from_bytes(r["value"].to_bytes(r["width"],"little"),"little",signed=True)&0xffffffff)==row["eax"])}
        candidates=sorted(possible(left)&possible(right))
        verified=[]
        for off,width in candidates:
            if probe_type(17,(off,width,1))["eax"]==1 and probe_type(83,(off,width,4))["eax"]==4:
                verified.append((off,width))
        type_report={"schema":"stoneage.pet.recovered25.native_object_type_probe.r1",
                     "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
                     "getter_window":type_entries[0],"reads":type_probe_rows,"candidates":candidates,
                     "verified":verified,"failed_predecessor":{"head":"ea4cc5c45e9469395fbaea012ff231b2cd93fdeb",
                     "run":48106892827,"job":147620968500,"reason":"seed subtraction assumed a nonzero aligned word offset"}}
        print(json.dumps(type_report,sort_keys=True),flush=True)
        assert len(verified)==1, "getter field not uniquely confirmed"
        type_offset,type_width=verified[0]
        assert type_offset+type_width<=stride and type_offset not in (280,284,288)
        # Existing cleanup writes a four-byte zero at offset 0. If type shares
        # the same field, model that alias rather than invent a second field.
        type_aliases_use=type_offset==0
    idx=122*mf.WIDTH+121
    other_idx=idx+1
    def trial(ids,args=(mf.FLOOR,121,122,2),present=True,repeat=False,object_index=2,object_active=True,object_type=1,notice_return=None):
        cpu=Uc(UC_ARCH_X86,UC_MODE_32)
        map_image(cpu,raw)
        for a,n in ((STACK,STACK_SIZE),(mf.LOOKUP,0x2000),(mf.TILES,mf.TILE_BYTES),(mf.NODES,0x1000)):
            cpu.mem_map(a,n)
        def put(addr,*values):
            cpu.mem_write(addr,struct.pack("<"+"I"*len(values),*(v&0xffffffff for v in values)))
        def get(addr,n=1): return struct.unpack("<"+"I"*n,cpu.mem_read(addr,4*n))
        put(mf.FLOOR_MAX,mf.FLOOR);put(mf.FLOOR_LOOKUP,mf.LOOKUP);put(mf.MAP_RECORDS,mf.RECORD)
        put(mf.LOOKUP,*([-1]*(mf.FLOOR+1)))
        if present: put(mf.LOOKUP+4*mf.FLOOR,0)
        put(mf.RECORD+4,mf.WIDTH,mf.HEIGHT);put(mf.RECORD+0x54,mf.TILES)
        nodes=[mf.NODES+16*i for i in range(len(ids))]
        for i,(addr,obj) in enumerate(zip(nodes,ids)): put(addr,obj,nodes[i+1] if i+1<len(nodes) else 0)
        put(mf.TILES+4*idx,nodes[0] if nodes else 0)
        sentinel=mf.NODES+0x300
        put(sentinel,99,0);put(mf.TILES+4*other_idx,sentinel)
        object_writes,map_calls,delete_entries,notices=[],[],[],[]
        if object_entry:
            cpu.mem_map(objects,4096)
            put(0x5AB250,objects);put(0x5AB260,4)
            for oid in (1,2,3):
                put(objects+oid*stride,int(oid!=2 or object_active))
                put(objects+oid*stride+280,args[1],args[2],args[0])
                if char_entry:
                    value=object_type if oid==object_index else 1
                    if type_aliases_use and oid==object_index and not object_active:value=0
                    cpu.mem_write(objects+oid*stride+type_offset,value.to_bytes(type_width,"little"))
            initial_objects=bytes(cpu.mem_read(objects,4096))
        original_tiles=bytes(cpu.mem_read(mf.TILES,mf.TILE_BYTES))
        original_records=bytes(cpu.mem_read(mf.LOOKUP,0x2000))
        original_nodes=bytes(cpu.mem_read(mf.NODES,0x1000))
        writes,freed,controlled,stops=[],[],[],[]
        def chain():
            addr=get(mf.TILES+4*idx)[0];out=[];seen=set()
            while addr:
                if addr not in nodes or addr in seen: raise ValueError("invalid resulting chain")
                seen.add(addr);obj,addr=get(addr,2);out.append(obj)
            return out
        def write(_machine,_access,a,size,v,_data):
            if STACK<=a<=STACK+STACK_SIZE-size:return
            if object_entry and objects<=a<objects+4096:
                if size!=4 or a!=objects+object_index*stride or not 0<=object_index<4:
                    raise ValueError(f"unexpected object record write {a:#x}/{size}")
                object_writes.append([object_index,get(a)[0],v&0xffffffff])
                return
            if size!=4 or a not in {mf.TILES+4*idx,*[n+4 for n in nodes]}:
                raise ValueError(f"unexpected unlink write {a:#x}/{size}")
            writes.append([a,get(a)[0],v&0xffffffff])
        def dispatch(machine,a,size,_data):
            if a in admitted:
                if char_entry and a==ENDOBJECT[0]:
                    cur=machine.reg_read(UC_X86_REG_ESP)
                    assert STACK<=cur<=STACK+STACK_SIZE-8
                    delete_entries.append(get(cur,2)[1])
                if object_entry and a==REMOVE[0]:
                    cur=machine.reg_read(UC_X86_REG_ESP)
                    assert STACK<=cur<=STACK+STACK_SIZE-20
                    words=get(cur,5)
                    map_calls.append([struct.unpack("<i",struct.pack("<I",v))[0] for v in words[1:]])
                return
            cur=machine.reg_read(UC_X86_REG_ESP)
            if not STACK<=cur<=STACK+STACK_SIZE-8:raise ValueError("unexpected unlink stack")
            ret,arg=get(cur,2);aliases=edges.get((a,ret),set())
            if "freeMemory" in aliases:
                label,value="freeMemory",0
                if arg not in nodes or arg in freed:raise ValueError("unexpected or repeated free")
                freed.append(arg)
            elif char_entry and a==4436560 and any(n.startswith("CHAR_send") for n in aliases):
                assert STACK<=cur<=STACK+STACK_SIZE-20
                info={"address":a,"aliases":sorted(aliases),"return_site":ret,"raw_args":list(get(cur+4,4)),"controlled_return":notice_return}
                notices.append(info)
                if notice_return is None:
                    stops.append(info);machine.emu_stop();return
                label,value="controlled_delete_notification",notice_return
            elif "getreent" in aliases:label,value="getreent",STACK+0x200
            elif "fprintf" in aliases:label,value="fprintf",0
            else:
                stops.append({"address":a,"return_site":ret,"aliases":sorted(aliases)})
                machine.emu_stop();return
            controlled.append({"name":label,"first_arg":arg})
            machine.reg_write(UC_X86_REG_EAX,value)
            machine.reg_write(UC_X86_REG_ESP,cur+4);machine.reg_write(UC_X86_REG_EIP,ret)
        cpu.hook_add(UC_HOOK_CODE,dispatch);cpu.hook_add(UC_HOOK_MEM_WRITE,write)
        passes=[];sp=STACK+0xD000
        for _ in range(2 if repeat else 1):
            put(sp,STOP,*((object_index,) if object_entry else args));cpu.reg_write(UC_X86_REG_ESP,sp);cpu.reg_write(UC_X86_REG_EFLAGS,2)
            error=None
            try:cpu.emu_start(DELETE[0] if char_entry else ENDOBJECT[0] if object_entry else lo,STOP,count=30000)
            except (UcError,ValueError) as e:error=str(e)
            returned=cpu.reg_read(UC_X86_REG_EIP)==STOP and cpu.reg_read(UC_X86_REG_ESP)==sp+4 and error is None
            passes.append({"returned":returned,"error":error,"return":struct.unpack("<i",struct.pack("<I",cpu.reg_read(UC_X86_REG_EAX)))[0] if returned else None,
                           "chain":chain(),"freed_count":len(freed)})
            if not returned:break
        end_tiles=bytes(cpu.mem_read(mf.TILES,mf.TILE_BYTES));end_nodes=bytes(cpu.mem_read(mf.NODES,0x1000))
        result={"args":list(args),"seed":ids,"passes":passes,"freed_node_indices":[nodes.index(n) for n in freed],
                "writes":writes,"controlled":controlled,"stops":stops,
                "other_tiles_unchanged":original_tiles[:idx*4]==end_tiles[:idx*4] and original_tiles[(idx+1)*4:]==end_tiles[(idx+1)*4:],
                "map_records_unchanged":bytes(cpu.mem_read(mf.LOOKUP,0x2000))==original_records,
                "nodes_unchanged_outside_seed_links":all(original_nodes[i:i+4]==end_nodes[i:i+4] for i in range(0,0x1000,4) if i not in {n-mf.NODES+4 for n in nodes})}
        if object_entry:
            final_objects=bytes(cpu.mem_read(objects,4096))
            target_offset=object_index*stride if 0<=object_index<4 else -4
            result.update(object_index=object_index,initial_object_flags=[struct.unpack_from("<I",initial_objects,i*stride)[0] for i in range(4)],
                          final_object_flags=[get(objects+i*stride)[0] for i in range(4)],
                          object_writes=object_writes,native_map_calls=map_calls,
                          unrelated_object_bytes_unchanged=all(initial_objects[i:i+4]==final_objects[i:i+4] for i in range(0,4096,4) if i!=target_offset))
        if char_entry:
            result.update(type_seed=object_type,notification_return=notice_return,
                          native_end_object_entries=delete_entries,notification_boundaries=notices)
        return result
    if char_entry:
        cases={"notice_boundary":trial([1,2,3]),"notice0":trial([1,2,3],notice_return=0),
               "notice1":trial([1,2,3],notice_return=1),
               "special4_notice0":trial([1,2,3],object_type=4,notice_return=0),
               "special4_notice1":trial([1,2,3],object_type=4,notice_return=1),
               "absent":trial([1,3],notice_return=0),"inactive_with_link":trial([2],object_active=False,notice_return=0),
               "missing_floor":trial([2],present=False,notice_return=0),
               "negative_index":trial([2],object_index=-1,notice_return=0),
               "index_at_extent":trial([2],object_index=4,notice_return=0)}
        # A deliberately strict scope: an unknown dependency remains a blocker.
        # Only observed tail entry + map argument + mutation count as joined.
        def joined(c):
            return (c["passes"][0]["returned"] and c["native_end_object_entries"]==[2]
                    and c["native_map_calls"]==[[mf.FLOOR,121,122,2]]
                    and c["passes"][0]["chain"]==[1,3] and c["freed_node_indices"]==[1]
                    and c["final_object_flags"]==[0,1,0,1])
        gates={"no_unrelated_state_mutation":all(c["other_tiles_unchanged"] and c["map_records_unchanged"] and c["nodes_unchanged_outside_seed_links"] and c["unrelated_object_bytes_unchanged"] for c in cases.values()),
               "notice0_and_notice1_native_join":all(joined(cases[k]) for k in ("notice0","notice1")),
               "notice_boundary_identified_before_cleanup":len(cases["notice_boundary"]["notification_boundaries"])==1 and not cases["notice_boundary"]["native_end_object_entries"] and not cases["notice_boundary"]["object_writes"]}
        return {"schema":"stoneage.pet.recovered25.native_char_object_delete_fixture.r1","archive_sha256":capture.ARCHIVE_SHA,
                "executable_sha256":capture.EXE_SHA,"admitted_char_windows":char_windows,
                "type_offset_from_two_native_getter_reads":type_offset,"type_width":type_width,"type_aliases_use":type_aliases_use,
                "cases":cases,"gates":gates,"other_cases_observational_only":True,
                "original_notification_executed":False,"notification_return_controlled":True,
                "free_and_diagnostics_controlled":True,"native_pickup_joined":False,
                "live_world_map_removal_executed":False,"official_closures":0,"npc_locked":True}
    if object_entry:
        cases={"single":trial([2]),"head":trial([2,1,3]),"middle":trial([1,2,3]),"tail":trial([1,3,2]),
               "other_object":trial([1,2,3],object_index=1),"absent":trial([1,3]),"repeat":trial([2],repeat=True),
               "inactive_with_link":trial([2],object_active=False),"negative_index":trial([2],object_index=-1),
               "index_at_extent":trial([2],object_index=4),
               "missing_floor":trial([2],present=False),"negative_x":trial([2],(mf.FLOOR,-1,122,2)),
               "duplicate_observation":trial([2,1,2])}
        expected={"single":([],0),"head":([1,3],0),"middle":([1,3],1),"tail":([1,3],2),"other_object":([2,3],0)}
        gates={
            "all_cases_return":all(all(v["returned"] and v["error"] is None for v in c["passes"]) and not c["stops"] for c in cases.values()),
            "exact_object_map_link_removals":all(cases[k]["passes"][-1]["chain"]==chain and cases[k]["freed_node_indices"]==[i] for k,(chain,i) in expected.items()),
            "target_flag_cleared":all(cases[k]["final_object_flags"][cases[k]["object_index"]]==0 for k in expected),
            "actual_original_map_arguments":all(cases[k]["native_map_calls"]==[[mf.FLOOR,121,122,cases[k]["object_index"]]] for k in expected),
            "invalid_index_no_mutation":all(not cases[k]["writes"] and not cases[k]["object_writes"] and not cases[k]["native_map_calls"] and cases[k]["passes"][-1]["chain"]==[2] for k in ("negative_index","index_at_extent")),
            "unrelated_memory_unchanged":all(c["other_tiles_unchanged"] and c["map_records_unchanged"] and c["nodes_unchanged_outside_seed_links"] and c["unrelated_object_bytes_unchanged"] for c in cases.values())}
        return {"schema":"stoneage.pet.recovered25.native_object_map_unlink.r1","archive_sha256":capture.ARCHIVE_SHA,
                "executable_sha256":capture.EXE_SHA,"object_window":list(ENDOBJECT[:2]),"object_window_sha256":ENDOBJECT[2],
                "map_window":[lo,hi],"map_window_sha256":digest,"object_record_stride":stride,
                "cases":cases,"gates":gates,"failure_order_and_repeat_observational_only":True,
                "free_and_diagnostics_controlled":True,"native_pickup_joined":False,"char_object_delete_joined":False,
                "live_world_map_removal_executed":False,"official_closures":0,"npc_locked":True}
    cases={"single":trial([2]),"head":trial([2,1,3]),"middle":trial([1,2,3]),"tail":trial([1,3,2]),
           "absent":trial([1,3]),"empty":trial([]),"repeat":trial([2],repeat=True),
           "missing_floor":trial([2],present=False),"negative_floor":trial([2],(-1,121,122,2)),
           "above_floor":trial([2],(mf.FLOOR+1,121,122,2)),
           "negative_x":trial([2],(mf.FLOOR,-1,122,2)),
           "negative_y":trial([2],(mf.FLOOR,121,-1,2)),
           "x_at_extent":trial([2],(mf.FLOOR,mf.WIDTH,122,2)),
           "y_at_extent":trial([2],(mf.FLOOR,121,mf.HEIGHT,2)),
           "duplicate_observation":trial([2,1,2])}
    expected={"single":([],0),"head":([1,3],0),"middle":([1,3],1),"tail":([1,3],2)}
    invalid=("missing_floor","negative_floor","above_floor","negative_x","negative_y","x_at_extent","y_at_extent")
    gates={"all_cases_return_without_emulation_error":all(all(v["returned"] and v["error"] is None for v in c["passes"]) for c in cases.values()),
           "exact_single_head_middle_tail":all(cases[k]["passes"][-1]["chain"]==v[0] and cases[k]["freed_node_indices"]==[v[1]] for k,v in expected.items()),
           "absent_empty_no_free":all(cases[k]["passes"][-1]["chain"]==cases[k]["seed"] and not cases[k]["freed_node_indices"] for k in ("absent","empty")),
           "repeated_remove_no_second_free":len(cases["repeat"]["passes"])==2 and cases["repeat"]["passes"][-1]["chain"]==[] and cases["repeat"]["freed_node_indices"]==[0],
           "invalid_coordinates_or_floor_unchanged":all(cases[k]["passes"][-1]["chain"]==[2] and not cases[k]["freed_node_indices"] and not cases[k]["writes"] for k in invalid),
           "unrelated_memory_unchanged":all(c["other_tiles_unchanged"] and c["map_records_unchanged"] and c["nodes_unchanged_outside_seed_links"] for c in cases.values())}
    return {"schema":"stoneage.pet.recovered25.native_map_removal_fixture.r1","archive_sha256":capture.ARCHIVE_SHA,
            "executable_sha256":capture.EXE_SHA,"window":[lo,hi],"window_sha256":digest,"cases":cases,"gates":gates,
            "duplicate_chain_observational_only":True,"free_and_diagnostics_controlled":True,
            "native_pickup_joined":False,"live_world_map_removal_executed":False,"official_closures":0,"npc_locked":True}


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive",type=Path,required=True)
    parser.add_argument("--exe",type=Path,required=True)
    parser.add_argument("--map-removal",action="store_true")
    parser.add_argument("--object-removal",action="store_true")
    parser.add_argument("--char-object-removal",action="store_true")
    parser.add_argument("--pickup-join",action="store_true")
    parser.add_argument("--pickup-post-status",action="store_true")
    parser.add_argument("--pickup-post-talk",action="store_true")
    parser.add_argument("--pickup-post-log",action="store_true")
    parser.add_argument("--baseline",type=Path)
    args=parser.parse_args()
    assert sum((args.map_removal,args.object_removal,args.char_object_removal,args.pickup_join,args.pickup_post_status,args.pickup_post_talk,args.pickup_post_log))<=1
    result=map_removal(args.archive,args.exe,object_entry=args.object_removal or args.char_object_removal,char_entry=args.char_object_removal) if args.map_removal or args.object_removal or args.char_object_removal else native_pickup(args.archive,args.exe,joined=args.pickup_join or args.pickup_post_status or args.pickup_post_talk or args.pickup_post_log,post_status=args.pickup_post_status or args.pickup_post_talk or args.pickup_post_log,baseline=args.baseline,post_talk=args.pickup_post_talk or args.pickup_post_log,post_log=args.pickup_post_log)
    print(json.dumps(result,sort_keys=True),flush=True)
    assert all(result["gates"].values()),result["gates"]
    # Strict checks established by independent readback of PR498. Keep the
    # exact prior report bytes unchanged; do not interpret an arbitrary stop
    # as an observed refusal.
    c=result["cases"]
    if not args.map_removal and not args.object_removal and not args.char_object_removal and not args.pickup_join and not args.pickup_post_status and not args.pickup_post_talk and not args.pickup_post_log:
        for key in ("invalid_owner","inactive_owner","owner_upper_bound","stale_explicit","stale_implicit","inactive_pet","identity_mismatch"):
            assert c[key]["returned"] and c[key]["eax"]==0 and not c[key]["stops"],key
        assert c["full_roster"]["stops"][0]["aliases"]==["CHAR_talkToCli"] and not c["full_roster"]["writes"]
        assert c["identity_mismatch"]["follower_after"]==-1 and c["identity_mismatch"]["roster_after"]==c["identity_mismatch"]["initial_roster"]
    if args.map_removal:
        for key in ("single","head","middle","tail","duplicate_observation"):
            assert c[key]["passes"][0]["return"]==1,key
        for key in ("absent","empty","missing_floor","negative_floor","above_floor","negative_x","negative_y","x_at_extent","y_at_extent"):
            assert c[key]["passes"][0]["return"]==0,key
        assert [q["return"] for q in c["repeat"]["passes"]]==[1,0]
        assert c["duplicate_observation"]["passes"][0]["chain"]==[1,2]
