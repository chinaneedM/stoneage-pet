"""Execute the original CHAR_walk entry on the native-placed follower.

Only actor getters, exact decoded direct edges, and explicitly listed
external read-only map queries are admitted. Retain any first unknown call
or write without accepting it as a successful step.
"""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture
from tools import pet_recovered25_native_follow_placement as placement
from tools import pet_recovered25_native_map_link_fixture as mf
from tools.pet_recovered25_native_pickup_boundary import setup
from tools.pet_recovered25_native_follow_callers import decoded_edges

WALK,END=4604320,4612048
WALK_SHA="6166f651e5ff78a0e1d5933ac9402791d1820ed2b1dc3527582b50e022444942"
HELPERS={"CHAR_CHECKINDEX","CHAR_getFlg","CHAR_getInt","CHAR_getIntStrict","CHAR_getWorkInt",
         "CHAR_getDX","CHAR_getDY","CHAR_getFunctionPointer"}
CASES=(("invalid_index",-1,0,0,None),("out_of_range",4,0,0,None),
       ("dir0_open",2,0,0,1),("dir7_open",2,7,0,1),
       ("dir0_blocked",2,0,0,0),("dir7_blocked",2,7,0,0))


def derive(archive, executable):
    from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
    from unicorn import x86_const as ux
    _,take,names,starts,cs=setup(archive,executable)
    assert "CHAR_walk" in names[WALK] and sha256(take(WALK,END-WALK)).hexdigest()==WALK_SHA
    windows={WALK:{"end":END,"names":["CHAR_walk"],"sha256":WALK_SHA}}
    for section in starts.values():
        ordered=sorted(section)
        for a,b in zip(ordered,ordered[1:]):
            if names[a]&HELPERS:
                windows[a]={"end":b,"names":sorted(names[a]),"sha256":sha256(take(a,b-a)).hexdigest()}
    edges={}
    for a,w in windows.items():
        _,end,es=decoded_edges(cs,take(a,w["end"]-a),a,set(names))
        assert end==w["end"],w
        for e in es:
            if e["kind"]=="call":
                edges[e["target"],e["site"]+5]=sorted(names[e["target"]])
    place=placement.derive(archive,executable,post_notice=True,post_getchar=True,post_log=True,return_runner=True)
    pool,stack,stride=placement.POOL,placement.STACK,capture.CHAR_STRIDE
    pet=pool+placement.PET*stride
    owner=pool+placement.OWNER*stride
    stop=stack+0x100
    outcomes=[]
    for name,index,direction,mode,walkable in CASES:
        cpu,placed=place(native_object=True,map_mode="empty",notice_return=0,shared_mode=True,initial_slot=4)
        assert placed["native_return"]==1 and placed["owner_follow_work"]==2
        def get(a,n=1):return struct.unpack("<"+"i"*n,cpu.mem_read(a,n*4))
        def put(a,*v):cpu.mem_write(a,struct.pack("<"+"i"*len(v),*v))
        # Same controlled role IDs as the accepted joined dispatcher fixture.
        put(owner+4+0x36*4,1);put(pet+4+0x36*4,3)
        put(pet+4+8*4,80);put(pet+4+10*4,100,10)
        counter=pet+capture.WORK_OFFSET+86*4
        put(counter,1000)
        before=bytes(cpu.mem_read(pool,4*stride))
        obj_before=bytes(cpu.mem_read(placement.OBJECTS,4096))
        tiles_before=bytes(cpu.mem_read(mf.TILES,mf.TILE_BYTES))
        sp=stack+0xD000
        put(sp,stop,index,direction,mode)
        cpu.reg_write(ux.UC_X86_REG_ESP,sp)
        cpu.reg_write(ux.UC_X86_REG_EFLAGS,2)
        entered=[];boundaries=[];queries=[];trace=[]
        def resume(machine,cur,ret,val):
            machine.reg_write(ux.UC_X86_REG_EAX,val&0xffffffff)
            machine.reg_write(ux.UC_X86_REG_ESP,cur+4)
            machine.reg_write(ux.UC_X86_REG_EIP,ret)
        def dispatch(machine,a,size,_):
            if a==stop:
                machine.emu_stop();return
            if len(trace)>=10000:
                boundaries.append({"kind":"instruction_budget","address":a})
                machine.emu_stop();return
            trace.append(a)
            if any(lo<=a and a+size<=w["end"] for lo,w in windows.items()):
                if a in windows:entered.append({"address":a,"names":windows[a]["names"]})
                return
            cur=machine.reg_read(ux.UC_X86_REG_ESP)
            assert stack<=cur<=stack+0x10000-24
            ret,*args=get(cur,6)
            aliases=edges.get((a,ret),[])
            if "getreent" in aliases:val=stack+0x200
            elif "fprintf" in aliases:val=0
            elif walkable is not None and "MAP_walkAble" in aliases:
                # No original map supplied: only explicitly controlled passability.
                # Preserve the raw call and do not claim source map semantics.
                val=walkable
            else:
                boundaries.append({"kind":"unadmitted_dependency","address":a,"return_site":ret,
                                   "names":aliases or sorted(names.get(a,())),"raw_args":args})
                machine.emu_stop();return
            queries.append({"address":a,"return_site":ret,"names":aliases,"raw_args":args,"return":val})
            resume(machine,cur,ret,val)
        def write(machine,access,a,size,value,_):
            if stack<=a and a+size<=stack+0x10000:return
            # Stop before admitting any actor/object mutation. The emulation
            # fixture is disposable: a write hook is not a rollback guarantee.
            boundaries.append({"kind":"unadmitted_write","address":a,"size":size,
                               "value":value&((1<<(size*8))-1)})
            machine.emu_stop()
            raise RuntimeError("write boundary")
        hooks=(cpu.hook_add(UC_HOOK_CODE,dispatch),cpu.hook_add(UC_HOOK_MEM_WRITE,write))
        error=None
        try:cpu.emu_start(WALK,stop,count=12000)
        except Exception as exc:error=type(exc).__name__+": "+str(exc)
        finally:
            for h in hooks:cpu.hook_del(h)
        returned=cpu.reg_read(ux.UC_X86_REG_EIP)==stop and cpu.reg_read(ux.UC_X86_REG_ESP)==sp+4 and not boundaries and error is None
        assert entered and entered[0]["names"]==["CHAR_walk"]
        assert returned or boundaries or error
        outcomes.append({"name":name,"index":index,"direction":direction,"mode":mode,
                         "controlled_passability":walkable,"returned":returned,
                         "eax":cpu.reg_read(ux.UC_X86_REG_EAX) if returned else None,
                         "entries":entered,"controlled":queries,"boundaries":boundaries,"error":error,
                         "trace_count":len(trace),"trace_tail":trace[-32:],
                         "actor_pool_unchanged":before==bytes(cpu.mem_read(pool,4*stride)),
                         "object_pool_unchanged":obj_before==bytes(cpu.mem_read(placement.OBJECTS,4096)),
                         "tile_map_unchanged":tiles_before==bytes(cpu.mem_read(mf.TILES,mf.TILE_BYTES)),
                         "follow_counter_after":get(counter)[0]})
    assert all(c["returned"] and c["eax"]!=0 and c["actor_pool_unchanged"] for c in outcomes[:2])
    return {"schema":"stoneage.pet.recovered25.native_follow_walk_body.r1","archive_sha256":capture.ARCHIVE_SHA,
            "executable_sha256":capture.EXE_SHA,"walk_sha256":WALK_SHA,"helper_windows":windows,
            "cases":outcomes,"scope":"Native CHAR_walk entry and admitted original getters on native-placed follower. Explicit controlled passability and diagnostics. First unadmitted dependency/write retained. No actual movement acceptance or counter mutation inferred.",
            "official_closures":0,"npc_locked":True}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe),sort_keys=True))
