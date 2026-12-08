"""Original mixed25 pickup gates and isolated map removal, independent fixtures.

Actor pickup stops before object deletion/notification; map removal executes
separately against synthetic tile chains, with freeMemory and diagnostics controlled.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture
from tools import pet_recovered25_native_map_link_fixture as mf
from tools.pet_recovered25_native_pickup_boundary import setup, PICKUP
from tools.pet_recovered25_wild_birth_replay import map_image
from tools.pet_recovered25_native_follow_callers import decoded_edges

POOL, STACK, STACK_SIZE, STOP = 0x2A000000, 0x2B000000, 0x10000, 0x2B000100
OWNER, PET, ACTORS, ROSTER = 1, 2, 9, 0x1CBC
REMOVE = (0x4f5150, 0x4f52f0, "0b17d9a1a9141912de04cfa52d430d9a3487871640ef0881e9c53cd278c38948")


def native_pickup(archive, executable):
    from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
    from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_EFLAGS
    raw,take,names,starts,cs = setup(archive,executable)
    admitted_names = {"CHAR_pickupFollowPet","CHAR_CHECKINDEX","CHAR_getCharPetElement",
        "CHAR_getCharPet","CHAR_getWorkInt","CHAR_getInt","CHAR_getIntStrict","CHAR_setWorkInt","CHAR_getChar"}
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
    stride,work,strings = capture.CHAR_STRIDE,capture.WORK_OFFSET,capture.STRINGS_OFFSET

    def trial(*, actor=OWNER, selector=PET, follower=PET, full=False, mismatch=False,
              inactive_pet=False, other_slot=False):
        cpu = Uc(UC_ARCH_X86,UC_MODE_32)
        map_image(cpu,raw)
        cpu.mem_map(POOL,(ACTORS*stride+4095)&~4095)
        cpu.mem_map(STACK,STACK_SIZE)
        def put(addr,*values):
            cpu.mem_write(addr,struct.pack("<"+"I"*len(values),*(v&0xffffffff for v in values)))
        def get(addr,n=1):
            return struct.unpack("<"+"i"*n,cpu.mem_read(addr,4*n))
        def rec(a): return POOL+a*stride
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
        roster = [3,4,5,6,7] if full else [3,4,-1,5,6]
        if other_slot:
            roster[0]=PET
        put(rec(OWNER)+ROSTER,*roster)
        put(rec(OWNER)+work+0x74*4,follower)
        put(rec(PET)+work+0x46*4,7)
        before = bytes(cpu.mem_read(POOL,ACTORS*stride))
        sp = STACK+0xD000
        put(sp,STOP,actor,selector)
        cpu.reg_write(UC_X86_REG_ESP,sp)
        cpu.reg_write(UC_X86_REG_EFLAGS,2)
        writes,controlled,stops,entered = [],[],[],[]
        def cstring(addr):
            for length in range(64):
                b=bytes(cpu.mem_read(addr+length,1))
                if b==b"\0": return bytes(cpu.mem_read(addr,length)) if length else b""
            raise ValueError("unterminated fixture compare")
        def write(_machine,_access,addr,size,val,_data):
            if STACK <= addr <= STACK+STACK_SIZE-size: return
            if not (POOL <= addr <= POOL+ACTORS*stride-size and size==4):
                raise ValueError(f"pickup unexpected write {addr:#x}/{size}")
            a,offset=divmod(addr-POOL,stride)
            if a not in (OWNER,PET): raise ValueError(f"pickup wrote unrelated actor {a}")
            writes.append({"actor":a,"offset":offset,"before":get(addr)[0],
                           "after":struct.unpack("<i",struct.pack("<I",val&0xffffffff))[0]})
        def dispatch(machine,addr,size,_data):
            if addr in instructions:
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
        cpu.hook_add(UC_HOOK_CODE,dispatch)
        cpu.hook_add(UC_HOOK_MEM_WRITE,write)
        error=None
        try: cpu.emu_start(PICKUP[0],STOP,count=50000)
        except (UcError,ValueError) as e: error=str(e)
        returned=cpu.reg_read(UC_X86_REG_EIP)==STOP and cpu.reg_read(UC_X86_REG_ESP)==sp+4 and error is None
        after=bytes(cpu.mem_read(POOL,ACTORS*stride))
        return {"args":[actor,selector],"initial_follower":follower,"initial_roster":roster,
            "returned":returned,"eax":struct.unpack("<i",struct.pack("<I",cpu.reg_read(UC_X86_REG_EAX)))[0] if returned else None,
            "stops":stops,"error":error,"writes":writes,"controlled":controlled,"native_entries":entered,
            "roster_after":list(get(rec(OWNER)+ROSTER,5)),"follower_after":get(rec(OWNER)+work+0x74*4)[0],
            "pet_object_after":get(rec(PET)+work+0x46*4)[0],
            "unrelated_records_unchanged":all(before[a*stride:(a+1)*stride]==after[a*stride:(a+1)*stride] for a in range(ACTORS) if a not in (OWNER,PET))}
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


def map_removal(archive,executable):
    from unicorn import Uc,UcError,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
    from unicorn.x86_const import UC_X86_REG_EAX,UC_X86_REG_EIP,UC_X86_REG_ESP,UC_X86_REG_EFLAGS
    raw,take,names,_,cs=setup(archive,executable)
    lo,hi,digest=REMOVE
    assert "MAP_removeObj" in names[lo] and sha256(take(lo,hi-lo)).hexdigest()==digest
    ops,end,calls=decoded_edges(cs,take(lo,hi-lo),lo,set(names))
    assert end==hi
    admitted={i.address for i in ops}
    edges={(e["target"],e["site"]+5):names[e["target"]] for e in calls if e["kind"]=="call"}
    idx=122*mf.WIDTH+121
    other_idx=idx+1
    def trial(ids,args=(mf.FLOOR,121,122,2),present=True,repeat=False):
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
            if size!=4 or a not in {mf.TILES+4*idx,*[n+4 for n in nodes]}:
                raise ValueError(f"unexpected unlink write {a:#x}/{size}")
            writes.append([a,get(a)[0],v&0xffffffff])
        def dispatch(machine,a,size,_data):
            if a in admitted:return
            cur=machine.reg_read(UC_X86_REG_ESP)
            if not STACK<=cur<=STACK+STACK_SIZE-8:raise ValueError("unexpected unlink stack")
            ret,arg=get(cur,2);aliases=edges.get((a,ret),set())
            if "freeMemory" in aliases:
                label,value="freeMemory",0
                if arg not in nodes or arg in freed:raise ValueError("unexpected or repeated free")
                freed.append(arg)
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
            put(sp,STOP,*args);cpu.reg_write(UC_X86_REG_ESP,sp);cpu.reg_write(UC_X86_REG_EFLAGS,2)
            error=None
            try:cpu.emu_start(lo,STOP,count=30000)
            except (UcError,ValueError) as e:error=str(e)
            returned=cpu.reg_read(UC_X86_REG_EIP)==STOP and cpu.reg_read(UC_X86_REG_ESP)==sp+4 and error is None
            passes.append({"returned":returned,"error":error,"return":struct.unpack("<i",struct.pack("<I",cpu.reg_read(UC_X86_REG_EAX)))[0] if returned else None,
                           "chain":chain(),"freed_count":len(freed)})
            if not returned:break
        end_tiles=bytes(cpu.mem_read(mf.TILES,mf.TILE_BYTES));end_nodes=bytes(cpu.mem_read(mf.NODES,0x1000))
        return {"args":list(args),"seed":ids,"passes":passes,"freed_node_indices":[nodes.index(n) for n in freed],
                "writes":writes,"controlled":controlled,"stops":stops,
                "other_tiles_unchanged":original_tiles[:idx*4]==end_tiles[:idx*4] and original_tiles[(idx+1)*4:]==end_tiles[(idx+1)*4:],
                "map_records_unchanged":bytes(cpu.mem_read(mf.LOOKUP,0x2000))==original_records,
                "nodes_unchanged_outside_seed_links":all(original_nodes[i:i+4]==end_nodes[i:i+4] for i in range(0,0x1000,4) if i not in {n-mf.NODES+4 for n in nodes})}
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
    args=parser.parse_args()
    result=(map_removal if args.map_removal else native_pickup)(args.archive,args.exe)
    print(json.dumps(result,sort_keys=True),flush=True)
    assert all(result["gates"].values()),result["gates"]
