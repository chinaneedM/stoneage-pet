"""Execute the original follower warp guard and recursive call ABI.

The owner warp body has not run. Seed only the caller frame and follow
reference in a native placed pet fixture; execute original getter/checker
and original branch. Stop before recursive warp body or subsequent caller
logic. No map writes, original coordinate validity or local warp unlock.
"""
import argparse
import json
from hashlib import sha256
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture
from tools import pet_recovered25_native_follow_placement as placement
from tools.pet_recovered25_native_pickup_boundary import setup
from tools.pet_recovered25_native_follow_callers import decoded_edges
from tools import pet_recovered25_native_map_link_fixture as mf

ROOT=Path(__file__).resolve().parents[1]
START,EXIT,RECURSE=4459215,4459287,4458288
GETTER,CHECKER=4382144,4381024
SEEDS=(-2,-1,0,2,3,4,2147483647)
DESTINATIONS=((20,124,125),(21,12,13))


def derive(archive,exe):
    from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
    from unicorn import x86_const as ux
    raw=(ROOT/"evidence/source-screen/recovered25-native-follow-warp-static-r1.json").read_bytes()
    assert sha256(raw).hexdigest()=="51b67f265e5991b178b05e5038a202da519a51f024c13ecb041042c9204ea05e"
    prior=json.loads(raw)
    _,take,names,starts,cs=setup(archive,exe)
    w=prior["window"];lo,hi=w["start"],w["end"]
    assert lo==RECURSE and sha256(take(lo,hi-lo)).hexdigest()==w["sha256"]
    ops,end,edges=decoded_edges(cs,take(lo,hi-lo),lo,set(names))
    assert end==hi
    caller={(e["target"],e["site"]+5) for e in edges if e["kind"]=="call"}
    assert {(GETTER,4459247),(CHECKER,4459279),(RECURSE,4459872)}<=caller
    allowed={i.address for i in ops if START<=i.address<EXIT or 4459826<=i.address<=4459872}
    native={};helper_edges={}
    for section in starts.values():
        ordered=sorted(section)
        for x,y in zip(ordered,ordered[1:]):
            if x not in (GETTER,CHECKER):continue
            body=take(x,y-x);_,last,es=decoded_edges(cs,body,x,set(names));assert last==y
            native[x]={"end":y,"symbols":sorted(names[x]),"sha256":sha256(body).hexdigest()}
            for e in es:
                if e["kind"]=="call":helper_edges[e["target"],e["site"]+5]=names[e["target"]]
    assert set(native)=={GETTER,CHECKER}
    place=placement.derive(archive,exe,post_notice=True,post_getchar=True,post_log=True,return_runner=True)
    pool,stack,stride=placement.POOL,placement.STACK,capture.CHAR_STRIDE
    owner=pool+placement.OWNER*stride
    ref=owner+capture.WORK_OFFSET+116*4
    assert ref-owner==8516
    rows=[]
    for dest in DESTINATIONS:
        for seed in SEEDS:
            cpu,placed=place(native_object=True,map_mode="empty",notice_return=0,shared_mode=True,initial_slot=4)
            assert placed["native_return"]==1
            def get(a,n=1):return struct.unpack("<"+"i"*n,bytes(cpu.mem_read(a,n*4)))
            def put(a,*v):cpu.mem_write(a,struct.pack("<"+"i"*len(v),*v))
            assert get(ref)[0]==2 and get(pool+2*stride)[0]==1
            put(pool+3*stride,0)
            assert get(pool)[0]==0 and get(pool+3*stride)[0]==0
            put(ref,seed)
            before=bytes(cpu.mem_read(pool,4*stride))
            objects=bytes(cpu.mem_read(placement.OBJECTS,4096))
            tiles=bytes(cpu.mem_read(mf.TILES,mf.TILE_BYTES))
            sp,bp=stack+0xC000,stack+0xD000
            cpu.mem_write(sp,b"\0"*64)
            put(bp+16,1,*dest)
            for reg,value in ((ux.UC_X86_REG_ESP,sp),(ux.UC_X86_REG_EBP,bp),(ux.UC_X86_REG_EDI,3645),(ux.UC_X86_REG_EFLAGS,2)):
                cpu.reg_write(reg,value)
            trace=[];calls=[];diagnostics=[];recursive=[]
            def hook(m,a,size,_):
                if a==EXIT:m.emu_stop();return
                assert len(trace)<2000
                trace.append(a)
                if a in (GETTER,CHECKER,RECURSE):
                    cur=m.reg_read(ux.UC_X86_REG_ESP)
                    ret=get(cur)[0]
                    assert (a,ret) in caller
                    if a==GETTER:
                        args=list(get(cur+4,4));assert args==[5852632,3645,1,116]
                        calls.append({"site":ret-5,"args":args})
                    elif a==CHECKER:
                        args=list(get(cur+4,3));assert args==[5852632,3646,seed]
                        calls.append({"site":ret-5,"args":args})
                    else:
                        args=list(get(cur+4,6))
                        assert args==[5852632,3648,seed,*dest],args
                        recursive.append({"site":ret-5,"return_site":ret,"args":args})
                        m.emu_stop();return
                if a in allowed or any(x<=a and a+size<=w["end"] for x,w in native.items()):return
                cur=m.reg_read(ux.UC_X86_REG_ESP);ret=get(cur)[0]
                aliases=helper_edges.get((a,ret),set())
                if "getreent" in aliases:value=stack+0x200
                elif "fprintf" in aliases:value=0
                else:raise ValueError(f"unqualified warp guard edge {a:#x} / {ret:#x}")
                diagnostics.append({"symbols":sorted(aliases),"controlled_return":value})
                m.reg_write(ux.UC_X86_REG_EAX,value&0xffffffff)
                m.reg_write(ux.UC_X86_REG_ESP,cur+4);m.reg_write(ux.UC_X86_REG_EIP,ret)
            def write(m,access,a,size,value,_):
                assert stack<=a and a+size<=stack+0x10000,(hex(a),size)
            hooks=(cpu.hook_add(UC_HOOK_CODE,hook),cpu.hook_add(UC_HOOK_MEM_WRITE,write))
            try:cpu.emu_start(START,hi,count=3000)
            finally:
                for hh in hooks:cpu.hook_del(hh)
            valid=seed==2
            endpoint=cpu.reg_read(ux.UC_X86_REG_EIP)
            assert endpoint==(RECURSE if valid else EXIT),(seed,endpoint)
            assert bool(recursive)==valid
            assert [c["site"] for c in calls]==([4459242] if seed<=-1 else [4459242,4459274])
            assert before==bytes(cpu.mem_read(pool,4*stride))
            assert objects==bytes(cpu.mem_read(placement.OBJECTS,4096))
            assert tiles==bytes(cpu.mem_read(mf.TILES,mf.TILE_BYTES))
            rows.append({"seed":seed,"destination":list(dest),"endpoint":endpoint,"calls":calls,
                         "recursive":recursive,"trace":trace,"controlled_diagnostics":diagnostics,
                         "actor_object_map_unchanged":True})
    return {"schema":"stoneage.pet.recovered25.native_follow_warp_guard.r1",
            "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
            "window_sha256":w["sha256"],"native_helpers":native,"cases":rows,
            "scope":"Original post-effect guard on native placement with controlled caller frame and follow index. No owner warp entry, coordinate validity, recursive warp body or map relocation executed. Invalid-check diagnostics controlled only on authenticated helper edges.",
            "official_closures":0,"npc_locked":True}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True);p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe),sort_keys=True))
