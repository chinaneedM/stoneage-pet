"""Replay the original MAP_objmove on a native-placed follower tile link.

Only map-link relocation, not a complete CHAR_walk, actor coordinate update,
historical map passability, or counter increment. The destination occupancy
and caller diagnostic parameters are controlled fixtures.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture
from tools import pet_recovered25_native_follow_placement as placement
from tools import pet_recovered25_native_map_link_fixture as mf
from tools.pet_recovered25_native_pickup_boundary import setup
from tools.pet_recovered25_native_follow_callers import decoded_edges

ROOT=Path(__file__).resolve().parents[1]
MOVE=5198576
DIRECTION_REPORT=ROOT/"evidence/source-screen/recovered25-native-follow-walk-coordination-r1.json"
GATE_REPORT=ROOT/"evidence/source-screen/recovered25-native-follow-walk-gate-r1.json"


def derive(archive, executable):
    from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
    from unicorn import x86_const as ux
    raw_dir=DIRECTION_REPORT.read_bytes()
    assert sha256(raw_dir).hexdigest()=="36cd2124ee75b032fe6fdeb2a875d6526f0f465d2762f1693ce6ec2156bf1e0b"
    deltas=json.loads(raw_dir)["direction_deltas"]
    raw_gate=GATE_REPORT.read_bytes()
    assert sha256(raw_gate).hexdigest()=="eb6357a6e917006889ec1ace90752b9ff8277c3dcc5440109c7a33d0b3a83f6f"
    call,=[c for c in json.loads(raw_gate)["walk_callee_static"]["direct_calls"]
           if "MAP_objmove" in c["names"]]
    assert call["site"]==4606124 and call["target"]==MOVE
    _,take,names,starts,cs=setup(archive,executable)
    assert "MAP_objmove" in names[MOVE]
    ins=list(cs.disasm(take(call["site"],5),call["site"]))
    assert len(ins)==1 and ins[0].mnemonic=="call" and ins[0].operands[0].imm==MOVE
    assert sha256(bytes(ins[0].bytes)).hexdigest()==call["instruction_sha256"]
    windows={}
    for section in starts.values():
        for a,b in zip(sorted(section),sorted(section)[1:]):
            if a==MOVE or names[a]&{"MAP_getfloorIndex"}:
                windows[a]={"end":b,"names":sorted(names[a]),"sha256":sha256(take(a,b-a)).hexdigest()}
    edges={}
    addresses=set()
    for a,w in windows.items():
        ops,end,es=decoded_edges(cs,take(a,w["end"]-a),a,set(names))
        assert end==w["end"]
        addresses.update(i.address for i in ops)
        for e in es:
            if e["kind"]=="call":edges[e["target"],e["site"]+5]=sorted(names[e["target"]])
    place=placement.derive(archive,executable,post_notice=True,post_getchar=True,
                           post_log=True,return_runner=True)
    stack,pool,stride=placement.STACK,placement.POOL,capture.CHAR_STRIDE
    stop=stack+0x100
    source=mf.TILES+4*(122*mf.WIDTH+121)
    sentinel=mf.NODES+0x300
    results=[]
    # Sixteen direction/destination pairs and four two-object source cases.
    fixtures=[(d,False,target) for d in range(8) for target in (False,True)]
    fixtures += [(d,True,target) for d in (0,7) for target in (False,True)]
    for d,occupied_source,occupied_target in fixtures:
        cpu,placed=place(native_object=True,map_mode="occupied" if occupied_source else "empty",
                         notice_return=0,shared_mode=True,initial_slot=4)
        assert placed["native_return"]==1 and placed["owner_follow_work"]==2
        def get(a,n=1):return struct.unpack("<"+"i"*n,cpu.mem_read(a,4*n))
        def put(a,*v):cpu.mem_write(a,struct.pack("<"+"i"*len(v),*v))
        def chain(tile):
            node=get(tile)[0];out=[];seen=set()
            while node:
                assert node in (mf.OLD,mf.NEW,sentinel) and node not in seen
                seen.add(node);oid,nxt=get(node,2)
                out.append({"node":node,"id":oid});node=nxt
            return out
        dx,dy=deltas[str(d)]
        x,y=121+dx,122+dy
        dest=mf.TILES+4*(y*mf.WIDTH+x)
        assert dest!=source and get(dest)[0]==0
        if occupied_target:
            put(sentinel,3,0);put(dest,sentinel)
            put(placement.OBJECTS+3*placement.OBJECT_STRIDE,3)
            put(placement.OBJECTS+3*placement.OBJECT_STRIDE+280,x,y,mf.FLOOR)
        old_chain,new_chain=chain(source),chain(dest)
        pet_node,=[n for n in old_chain if n["id"]==2]
        before_actors=bytes(cpu.mem_read(pool,4*stride))
        before_objects=bytes(cpu.mem_read(placement.OBJECTS,4096))
        before_tiles=bytes(cpu.mem_read(mf.TILES,mf.TILE_BYTES))
        before_nodes=bytes(cpu.mem_read(mf.NODES,0x1000))
        before_records=bytes(cpu.mem_read(mf.LOOKUP,0x2000))
        sp=stack+0xD000
        diagnostic=stack+0x400
        cpu.mem_write(diagnostic,b"controlled-map-move-fixture\0")
        args=[diagnostic,0,2,mf.FLOOR,121,122,mf.FLOOR,x,y]
        put(sp,stop,*args)
        cpu.reg_write(ux.UC_X86_REG_ESP,sp)
        cpu.reg_write(ux.UC_X86_REG_EFLAGS,2)
        trace=[];writes=[];controlled=[]
        allowed={source,dest,*[a for n in (mf.OLD,mf.NEW,sentinel) for a in (n,n+4)]}
        def dispatch(m,a,size,_):
            if a==stop:m.emu_stop();return
            if a in addresses and any(lo<=a and a+size<=w["end"] for lo,w in windows.items()):
                trace.append(a);return
            cur=m.reg_read(ux.UC_X86_REG_ESP)
            ret=get(cur)[0]
            aliases=edges.get((a,ret),[])
            if "getreent" in aliases:val=stack+0x200
            elif "fprintf" in aliases:val=0
            else:raise ValueError(f"unadmitted MAP_objmove dependency {a:#x}, return {ret:#x}, {aliases}")
            controlled.append({"names":aliases,"return_site":ret})
            m.reg_write(ux.UC_X86_REG_EAX,val)
            m.reg_write(ux.UC_X86_REG_ESP,cur+4)
            m.reg_write(ux.UC_X86_REG_EIP,ret)
        def write(m,access,a,size,value,_):
            if stack<=a and a+size<=stack+0x10000:return
            assert size==4 and a in allowed,(hex(a),size)
            writes.append({"address":a,"before":get(a)[0],"after":value&0xffffffff})
        hooks=(cpu.hook_add(UC_HOOK_CODE,dispatch),cpu.hook_add(UC_HOOK_MEM_WRITE,write))
        try:cpu.emu_start(MOVE,stop,count=20000)
        finally:
            for h in hooks:cpu.hook_del(h)
        assert cpu.reg_read(ux.UC_X86_REG_EIP)==stop and cpu.reg_read(ux.UC_X86_REG_ESP)==sp+4
        ret=cpu.reg_read(ux.UC_X86_REG_EAX)
        assert ret==1 and not controlled,(d,ret,controlled)
        after_source,after_dest=chain(source),chain(dest)
        assert after_source==[n for n in old_chain if n["id"]!=2]
        assert after_dest==new_chain+[pet_node]
        assert before_actors==bytes(cpu.mem_read(pool,4*stride))
        assert before_objects==bytes(cpu.mem_read(placement.OBJECTS,4096))
        assert before_records==bytes(cpu.mem_read(mf.LOOKUP,0x2000))
        after_tiles=bytes(cpu.mem_read(mf.TILES,mf.TILE_BYTES))
        changed=[mf.TILES+i for i in range(0,mf.TILE_BYTES,4) if before_tiles[i:i+4]!=after_tiles[i:i+4]]
        assert set(changed)<= {source,dest}
        after_nodes=bytes(cpu.mem_read(mf.NODES,0x1000))
        node_changes=[mf.NODES+i for i in range(0,0x1000,4) if before_nodes[i:i+4]!=after_nodes[i:i+4]]
        assert set(node_changes)<=allowed
        results.append({"direction":d,"occupied_source":occupied_source,"occupied_target":occupied_target,
                        "args":args,"return":ret,"source_before":old_chain,"source_after":after_source,
                        "destination_before":new_chain,"destination_after":after_dest,"writes":writes,
                        "changed_tiles":changed,"changed_node_words":node_changes,"trace_count":len(trace),
                        "actor_object_records_unchanged":True,"map_records_unchanged":True,
                        "pet_node_reused":True})
    return {"schema":"stoneage.pet.recovered25.native_follow_map_move.r1",
            "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
            "caller_edge":call,"windows":windows,"cases":results,
            "scope":"Actual original MAP_objmove same-floor map-link relocation on native-placed follower. Controlled synthetic destination occupancy, diagnostic caller values. Actor and object coordinate records deliberately unchanged: not full CHAR_walk, actual passability, notifications, or counter join.",
            "official_closures":0,"npc_locked":True}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe),sort_keys=True))
