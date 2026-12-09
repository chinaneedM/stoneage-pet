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


def replay_caller_tail(cpu, take, names, cs, windows, actual_return, *, adjacency=False, retain_threshold=None):
    """Resume authenticated original caller instructions on the same actor state.

    Actual CHAR_walk return is captured by the existing native fixture. The
    caller frame/registers and seed are controlled; this is not a direct
    execution of the original caller's entire entry or its CALL instruction.
    The pickup body is an explicit stop, not a simulated success.
    """
    from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE
    from unicorn import x86_const as ux
    pool,stack,stride=placement.POOL,placement.STACK,capture.CHAR_STRIDE
    pet=pool+placement.PET*stride
    counter=pet+capture.WORK_OFFSET+86*4
    def get(a,n=1):return struct.unpack("<"+"i"*n,bytes(cpu.mem_read(a,n*4)))
    def put(a,*v):cpu.mem_write(a,struct.pack("<"+"i"*len(v),*v))
    raw=(Path(__file__).resolve().parents[1]/"evidence/source-screen/recovered25-native-follow-watch-r2.json").read_bytes()
    assert sha256(raw).hexdigest()=="3adddce5e0dfaa0cba50c27a48d465581cd8df75a0b5e442ff9e27c206c9a60f"
    watch=json.loads(raw)["walk_static"]
    lo,hi=watch["start"],watch["end"]
    body=take(lo,hi-lo)
    assert sha256(body).hexdigest()==watch["sha256"]
    ops,end,edge_list=decoded_edges(cs,body,lo,set(names))
    assert end==hi
    by={x.address:x for x in ops}
    edges={(e["target"],e["site"]+5) for e in edge_list if e["kind"]=="call"}
    native={a:w for a,w in windows.items() if set(w["names"]) & {
        "CHAR_getWorkInt","CHAR_setWorkInt","CHAR_CHECKINDEX"}}
    assert {4382144,4382256}<=set(native)
    assert "CHAR_pickupFollowPet" in names[4677264]
    old=get(counter)[0]
    results=[]
    for start,walk_return_site,exit_site,pickup_ret in (
        (4612821,4612848,4612257,4613026),(4613606,4613629,4613637,4614000)):
        if retain_threshold is not None and start!=retain_threshold:continue
        assert by[start].mnemonic=="cmp" and by[walk_return_site].mnemonic=="test"
        assert (4677264,pickup_ret) in edges
        allowed={i.address for i in ops if
            (start<=i.address<=4613026 if start==4612821 else
             start<=i.address<=4613631 or 4613830<=i.address<=4614000)}
        for seed in ((1000,) if retain_threshold is not None else (999,1000)):
            put(counter,seed)
            before=bytes(cpu.mem_read(pool,4*stride))
            obj=bytes(cpu.mem_read(placement.OBJECTS,4096))
            tiles=bytes(cpu.mem_read(mf.TILES,mf.TILE_BYTES))
            sp=stack+0xC000
            cpu.mem_write(sp,b"\0"*32)
            for reg,val in ((ux.UC_X86_REG_ESP,sp),(ux.UC_X86_REG_EBP,stack+0xD000),
                (ux.UC_X86_REG_EBX,placement.PET),(ux.UC_X86_REG_EDI,placement.OWNER),
                (ux.UC_X86_REG_ESI,placement.OWNER),(ux.UC_X86_REG_EAX,actual_return&0xffffffff),
                (ux.UC_X86_REG_EFLAGS,2)):
                cpu.reg_write(reg,val)
            trace=[];requests=[];writes=[];pickup=[]
            def guard(m,a,size,_):
                if a==exit_site:m.emu_stop();return
                assert len(trace)<1000
                trace.append(a)
                if a==4677264:
                    cur=m.reg_read(ux.UC_X86_REG_ESP)
                    ret,owner,actor=get(cur,3)
                    assert (ret,owner,actor)==(pickup_ret,placement.OWNER,placement.PET)
                    assert (a,ret) in edges and not pickup
                    pickup.append({"return_site":ret,"owner":owner,"actor":actor,"counter":get(counter)[0]})
                    m.emu_stop();return
                if a in (4382144,4382256):
                    cur=m.reg_read(ux.UC_X86_REG_ESP)
                    ret,src,line,actor,field=get(cur,5)
                    assert (a,ret) in edges and src==5864008 and actor==placement.PET and field==86
                    req={"address":a,"return_site":ret,"line":line,"actor":actor,"field":field}
                    if a==4382256:req["value"]=get(cur+20)[0]
                    requests.append(req)
                assert a in allowed or any(lo<=a and a+size<=w["end"] for lo,w in native.items()),(hex(a),start)
            def write(m,access,a,size,value,_):
                if stack<=a and a+size<=stack+0x10000:return
                assert a==counter and size==4 and requests and requests[-1]["address"]==4382256
                assert value&0xffffffff==requests[-1]["value"]
                writes.append({"before":get(counter)[0],"after":value})
            hooks=(cpu.hook_add(UC_HOOK_CODE,guard),cpu.hook_add(UC_HOOK_MEM_WRITE,write))
            try:cpu.emu_start(start if adjacency else walk_return_site,0,count=2000)
            finally:
                for hook in hooks:cpu.hook_del(hook)
            endpoint=cpu.reg_read(ux.UC_X86_REG_EIP)
            success=not adjacency and actual_return==0
            expected=seed+1 if success else seed
            if success and expected>1000:
                assert endpoint==4677264 and get(counter)[0]==0 and len(pickup)==1
                assert [x["after"] for x in writes]==[1001,0]
            else:
                assert endpoint==exit_site and not pickup and get(counter)[0]==expected
                assert [x["after"] for x in writes]==([expected] if success else [])
            if success:assert len(requests)==(4 if expected>1000 else 3)
            else:assert not requests
            assert bytes(cpu.mem_read(placement.OBJECTS,4096))==obj
            assert bytes(cpu.mem_read(mf.TILES,mf.TILE_BYTES))==tiles
            final=get(counter)[0]
            if retain_threshold is None:
                put(counter,seed)
                assert bytes(cpu.mem_read(pool,4*stride))==before
            else:
                assert not adjacency and success and final==0 and pickup
                after=bytes(cpu.mem_read(pool,4*stride));offset=counter-pool
                assert before[:offset]==after[:offset] and before[offset+4:]==after[offset+4:]
            results.append({"caller":start,"entry":"direction_minus_one" if adjacency else "post_actual_walk_return",
                "actual_walk_return":None if adjacency else actual_return,"seed":seed,"counter_after":final,
                "endpoint":endpoint,"requests":requests,"writes":writes,"pickup_boundary":pickup,"trace":trace})
    if retain_threshold is None:put(counter,old)
    else:assert len(results)==1 and get(counter)[0]==0
    return results


def derive(archive, executable, *, coordination=False, collision=False, joined_move=False, complete_walk=False, real_return=False, caller_tail=False, recall_join=False, diagonal_probe=False):
    assert not diagonal_probe or (collision and coordination and not joined_move)
    assert not recall_join or real_return and not caller_tail
    assert not caller_tail or real_return
    assert not real_return or complete_walk
    assert not complete_walk or joined_move
    assert not collision or coordination
    assert not joined_move or collision
    from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ
    from unicorn import x86_const as ux
    _,take,names,starts,cs=setup(archive,executable)
    assert "CHAR_walk" in names[WALK] and sha256(take(WALK,END-WALK)).hexdigest()==WALK_SHA
    windows={WALK:{"end":END,"names":["CHAR_walk"],"sha256":WALK_SHA}}
    for section in starts.values():
        ordered=sorted(section)
        for a,b in zip(ordered,ordered[1:]):
            admitted=HELPERS | ({"CHAR_getCoordinationDir"} if coordination else set())
            if collision:
                admitted |= {"CHAR_getSameCoordinateObjects","MAP_getTopObj","OBJECT_getType",
                             "OBJECT_getIndex","CHECKOBJECT","CHECKOBJECTUSE","CHAR_setInt"}
            if joined_move:
                admitted |= {"OBJECT_setFloor","OBJECT_setX","OBJECT_setY","MAP_objmove","MAP_getfloorIndex"}
            if complete_walk:
                admitted |= {"CHAR_setWorkInt","CHAR_setWorkChar"}
            if real_return:
                admitted |= {"CHAR_getWorkChar","strcpysafe"}
            if names[a]&admitted:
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
    tail_outcomes=[]
    recall_outcomes=[]
    if recall_join:
        from tools import pet_recovered25_native_pickup_fixture as pickup
        baseline=Path(__file__).resolve().parents[1]/"evidence/source-screen/recovered25-native-pickup-roster-map-join.json"
        assert sha256(baseline.read_bytes()).hexdigest()=="0c69ce90c9daec4ad58a66fa98cfaad67b8c4dcf4efa60ab9ff3d0b283db47d7"
        collect=pickup.native_pickup(archive,executable,joined=True,post_status=True,post_talk=True,post_log=True,baseline=baseline,return_runner=True)
    cases=CASES if not coordination else CASES[:2]+tuple(
        (f"dir{d}_{'open' if p else 'blocked'}",2,d,0,p)
        for d in range(8) for p in (1,0))
    if collision:
        cases=tuple((f'{kind}_dir{d}',2,d,0,int(kind!='terrain'))
                    for d in (0,1,2,7) for kind in ('empty','inactive','gold','character','terrain'))
    if joined_move:
        # Exact original relocation window and independently accepted report.
        raw_move=(Path(__file__).resolve().parents[1]/"evidence/source-screen/recovered25-native-follow-map-move-r1.json").read_bytes()
        assert sha256(raw_move).hexdigest()=="ae3f98240e8f66ccb6051dd661fb7c994a7bc8e1eebcf765ef5d3b82cd5c7e24"
        move_report=json.loads(raw_move)
        assert move_report["windows"]["5198576"]==windows[5198576]
        cases=tuple((f'{kind}_dir{d}',2,d,0,int(kind!='terrain'))
                    for d in range(8) for kind in ('empty','gold'))+tuple(
                    (f'{kind}_dir{d}',2,d,0,int(kind!='terrain'))
                    for d in (0,7) for kind in ('occupiedorigin','character','terrain'))
    if complete_walk:
        # Reuse the successful movement matrix, vary ordinary count seed.
        cases=tuple((f'{kind}_dir{d}_seed{seed}',2,d,0,int(kind!='terrain'))
                    for d in (0,1,2,7) for kind in ('empty','gold','character','terrain')
                    for seed in (0,17))
    if real_return:
        cases=tuple((f'{kind}_dir{d}_seed17',2,d,0,int(kind!='terrain'))
                    for d in (0,1,2,7) for kind in ('empty','gold','character','terrain'))
    if diagonal_probe:
        cases=tuple((f'empty_dir{d}_mask{mask}',2,d,0,mask)
                    for d in (1,3,5,7) for mask in range(8))
    for name,index,direction,mode,walkable in cases:
        cpu,placed=place(native_object=True,map_mode="occupied" if name.startswith("occupiedorigin") else "empty",notice_return=0,shared_mode=True,initial_slot=4)
        assert placed["native_return"]==1 and placed["owner_follow_work"]==2
        def get(a,n=1):return struct.unpack("<"+"i"*n,cpu.mem_read(a,n*4))
        def put(a,*v):cpu.mem_write(a,struct.pack("<"+"i"*len(v),*v))
        # Same controlled role IDs as the accepted joined dispatcher fixture.
        put(owner+4+0x36*4,1);put(pet+4+0x36*4,3)
        put(pet+4+8*4,80);put(pet+4+10*4,100,10)
        counter=pet+capture.WORK_OFFSET+86*4
        put(counter,1000)
        kind=name.split("_")[0] if collision else None
        walk_seed=int(name.rsplit("seed",1)[1]) if complete_walk else 0
        ordinary=pet+4+41*4
        if complete_walk:put(ordinary,walk_seed)
        expected_objects=[]
        index_observation=None
        if collision and kind in ("inactive","gold","character"):
            # Recover the current original object's actor index field from
            # the native-placed object, not a descendant structure layout.
            getter,= [a for a,v in windows.items() if "OBJECT_getIndex" in v["names"]]
            def read_index(oid):
                record=placement.OBJECTS+oid*placement.OBJECT_STRIDE
                read_fields=[]
                isp=stack+0xC000
                put(isp,stop,oid)
                cpu.reg_write(ux.UC_X86_REG_ESP,isp)
                cpu.reg_write(ux.UC_X86_REG_EFLAGS,2)
                def read(m,access,addr,size,value,_):
                    if record<=addr and addr+size<=record+placement.OBJECT_STRIDE:
                        read_fields.append({"offset":addr-record,"size":size,
                            "value":int.from_bytes(m.mem_read(addr,size),"little")})
                def guard(m,addr,size,_):
                    assert any(lo<=addr and addr+size<=v["end"] for lo,v in windows.items()),hex(addr)
                def writes(m,access,addr,size,value,_):
                    assert stack<=addr and addr+size<=stack+0x10000
                hooks=(cpu.hook_add(UC_HOOK_MEM_READ,read),cpu.hook_add(UC_HOOK_CODE,guard),
                       cpu.hook_add(UC_HOOK_MEM_WRITE,writes))
                try:cpu.emu_start(getter,stop,count=2000)
                finally:
                    for hook in hooks:cpu.hook_del(hook)
                assert cpu.reg_read(ux.UC_X86_REG_EIP)==stop
                return cpu.reg_read(ux.UC_X86_REG_EAX),read_fields
            original_index,reads=read_index(2)
            assert original_index==2,reads
            matches={(row["offset"],row["size"]) for row in reads
                     if row["value"]==original_index and row["size"]==4}
            offset,width=tuple(matches)[0] if len(matches)==1 else (None,None)
            assert offset is not None and offset not in (0,280,284,288),reads
            index_observation={"original_object":2,"index":original_index,"reads":reads,
                               "qualified_offset":offset,"width":width}
            dx,dy=((0,-1),(1,-1),(1,0),(1,1),(0,1),(-1,1),(-1,0),(-1,-1))[direction]
            target=mf.TILES+4*((122+dy)*mf.WIDTH+121+dx)
            assert get(target)[0]==0
            obj=placement.OBJECTS+placement.OBJECT_STRIDE
            put(obj,{"inactive":0,"gold":3,"character":1}[kind])
            put(obj+280,121+dx,122+dy,mf.FLOOR)
            put(obj+offset,3)
            if kind=="character":
                actor_index,seed_reads=read_index(1)
                assert actor_index==3,seed_reads
                index_observation.update(target_index=actor_index,target_reads=seed_reads)
            put(mf.OLD,1,0);put(target,mf.OLD)
            if kind!="inactive":expected_objects=[1]
            if kind=="character":
                put(pool+3*stride,1)
        dx,dy=((0,-1),(1,-1),(1,0),(1,1),(0,1),(-1,1),(-1,0),(-1,-1))[direction if 0<=direction<8 else 0]
        source=mf.TILES+4*(122*mf.WIDTH+121)
        target=mf.TILES+4*((122+dy)*mf.WIDTH+121+dx)
        pet_object=placement.OBJECTS+2*placement.OBJECT_STRIDE
        def tile_chain(address):
            node=get(address)[0];seen=set();out=[]
            while node:
                assert node in (mf.OLD,mf.NEW) and node not in seen
                seen.add(node);oid,node=get(node,2);out.append(oid)
            return out
        if joined_move:
            source_before,target_before=tile_chain(source),tile_chain(target)
            assert source_before==([1,2] if kind=="occupiedorigin" else [2])
            assert target_before==([1] if kind in ("gold","character") else [])
            assert get(pet_object+280,3)==(121,122,20)
            before_nodes=bytes(cpu.mem_read(mf.NODES,0x1000))
        # Obtain the field0 string pointer from the actual native getter,
        # then seed a nonempty instruction in the disposable actor fixture.
        workchar_ptr=None
        workchar_seed=b"ab\0"
        if real_return:
            getter,=[a for a,v in windows.items() if "CHAR_getWorkChar" in v["names"]]
            isp=stack+0xC000
            put(isp,stop,5864008,405,2,0)
            cpu.reg_write(ux.UC_X86_REG_ESP,isp)
            cpu.reg_write(ux.UC_X86_REG_EFLAGS,2)
            def getter_guard(m,a,size,_):
                assert any(lo<=a and a+size<=v["end"] for lo,v in windows.items()),hex(a)
            def getter_write(m,access,a,size,value,_):
                assert stack<=a and a+size<=stack+0x10000
            hs=(cpu.hook_add(UC_HOOK_CODE,getter_guard),cpu.hook_add(UC_HOOK_MEM_WRITE,getter_write))
            try:cpu.emu_start(getter,stop,count=2000)
            finally:
                for hook in hs:cpu.hook_del(hook)
            assert cpu.reg_read(ux.UC_X86_REG_EIP)==stop and cpu.reg_read(ux.UC_X86_REG_ESP)==isp+4
            workchar_ptr=cpu.reg_read(ux.UC_X86_REG_EAX)
            assert pet<=workchar_ptr<=pet+stride-len(workchar_seed)
            cpu.mem_write(workchar_ptr,workchar_seed)
        before=bytes(cpu.mem_read(pool,4*stride))
        obj_before=bytes(cpu.mem_read(placement.OBJECTS,4096))
        tiles_before=bytes(cpu.mem_read(mf.TILES,mf.TILE_BYTES))
        sp=stack+0xD000
        put(sp,stop,index,direction,mode)
        cpu.reg_write(ux.UC_X86_REG_ESP,sp)
        cpu.reg_write(ux.UC_X86_REG_EFLAGS,2)
        entered=[];boundaries=[];queries=[];trace=[]
        coordinate_requests=[];coordinate_results=[]
        object_requests=[];object_results=[];direction_writes=[];flag_requests=[]
        setters=[];map_requests=[];map_returns=[];joined_writes=[]
        ordinary_writes=[];work_writes=[];work_requests=[];notice_requests=[];other_enumeration=[]
        workchar_request=[];workchar_writes=[];fd_requests=[]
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
            if coordination and a==4605238 and coordinate_requests:
                req=coordinate_requests[-1]
                assert not coordinate_results
                xout,yout=req["out_pointers"]
                x,y=get(xout)[0],get(yout)[0]
                assert -1<=x-121<=1 and -1<=y-122<=1 and (x,y)!=(121,122)
                coordinate_results.append({"x":x,"y":y,"delta":[x-121,y-122]})
            if coordination and a==4432368:
                cur=machine.reg_read(ux.UC_X86_REG_ESP)
                ret,d,x,y,scale,xout,yout=get(cur,7)
                assert ret==4605238 and (d,x,y,scale)==(direction,121,122,1)
                assert xout!=yout and all(stack<=p<=stack+0x10000-4 for p in (xout,yout))
                assert not coordinate_requests
                coordinate_requests.append({"site":ret-5,"args":[d,x,y,scale],"out_pointers":[xout,yout]})
            if collision and a==4605436 and object_requests:
                req=object_requests[-1]
                n=machine.reg_read(ux.UC_X86_REG_EAX)
                assert n<=128
                actual=list(get(req["buffer"],n)) if n else []
                assert actual==expected_objects,(actual,expected_objects)
                object_results.append(actual)
            if complete_walk and a==4606357 and other_enumeration:
                req=other_enumeration[-1]
                count=machine.reg_read(ux.UC_X86_REG_EAX)
                assert count==0,(count,req)
                req["objects"]=[]
            if complete_walk and a==4382256:
                cur=machine.reg_read(ux.UC_X86_REG_ESP)
                ret,src,line,actor,field,value=get(cur,6)
                # This macro also passes original file/line first.
                assert (a,ret) in edges and ret==4607087 and actor==2 and value==-1,(ret,src,line,actor,field,value)
                assert field==79
                work_requests.append({"return_site":ret,"field":field,"value":value,"raw_args":[src,line,actor,field,value]})
            if complete_walk and a==4382944:
                cur=machine.reg_read(ux.UC_X86_REG_ESP)
                ret,src,line,actor,field,ptr=get(cur,6)
                assert (a,ret) in edges and ret==4606856 and actor==2
                assert bytes(machine.mem_read(ptr,1))==b"\0"
                workchar_request.append({"return_site":ret,"raw_args":[src,line,actor,field,ptr],"empty_string":True})
                if not real_return:
                    boundaries.append({"kind":"workchar_setter_boundary","address":a,
                                       "return_site":ret,"raw_args":[src,line,actor,field,ptr]})
                    machine.emu_stop();return
                assert field==0 and bytes(machine.mem_read(workchar_ptr,3))==workchar_seed
            if real_return and a==4606856 and workchar_request:
                assert bytes(machine.mem_read(workchar_ptr,1))==b"\0"
                workchar_request[-1]["native_return"]=machine.reg_read(ux.UC_X86_REG_EAX)
                assert workchar_request[-1]["native_return"]==1
            if joined_move and a==4606129 and map_requests:
                assert not map_returns
                val=machine.reg_read(ux.UC_X86_REG_EAX)
                assert val==1
                map_returns.append(val)
                assert get(pet+20,3)==(20,121+dx,122+dy)
                assert get(pet_object+280,3)==(121+dx,122+dy,20)
                assert tile_chain(source)==[i for i in source_before if i!=2]
                assert tile_chain(target)==target_before+[2]
            if joined_move and a==5198576:
                cur=machine.reg_read(ux.UC_X86_REG_ESP)
                ret,*args=get(cur,10)
                assert ret==4606129 and args[2:]==[2,20,121,122,20,121+dx,122+dy],args
                assert not map_requests
                map_requests.append({"return_site":ret,"args":args})
            if joined_move and a in (4288048,4288128,4288208):
                cur=machine.reg_read(ux.UC_X86_REG_ESP)
                ret,oid,value=get(cur,3)
                expected={4288048:(4605994,20),4288128:(4606028,121+dx),4288208:(4606062,122+dy)}
                assert oid==2 and (ret,value)==expected[a],(a,ret,oid,value)
            if collision and a==4415760:
                cur=machine.reg_read(ux.UC_X86_REG_ESP)
                ret,buf,cap,floor,x,y=get(cur,6)
                if complete_walk and ret==4606357:
                    assert cap==128 and (floor,x,y)==(20,121,122)
                    assert stack<=buf<=stack+0x10000-512
                    other_enumeration.append({"return_site":ret,"position":[floor,x,y],"buffer":buf})
                else:
                    assert ret==4605436 and cap==128 and coordinate_results
                    xy=coordinate_results[-1]
                    assert (floor,x,y)==(20,xy["x"],xy["y"])
                    assert stack<=buf<=stack+0x10000-512
                    object_requests.append({"site":ret-5,"buffer":buf,"capacity":cap,"position":[floor,x,y]})
                # The original helper itself continues below.
                xy=None
                if not complete_walk or ret==4605436:
                    xy=coordinate_results[-1]
            if collision and flag_requests and a==flag_requests[-1]["return_site"] and "eax" not in flag_requests[-1]:
                flag_requests[-1]["eax"]=machine.reg_read(ux.UC_X86_REG_EAX)
            if collision and a==4383120:
                cur=machine.reg_read(ux.UC_X86_REG_ESP)
                ret,src,line,actor,flag=get(cur,5)
                assert actor in (2,3) and 0<=flag<32,(ret,src,line,actor,flag)
                if actor==3:
                    flag_requests.append({"site":ret-5,"return_site":ret,"actor":actor,
                                          "flag":flag,"raw_args":[src,line,actor,flag]})
            if collision and a==4381936:
                cur=machine.reg_read(ux.UC_X86_REG_ESP)
                ret,src,line,actor,field,value=get(cur,6)
                permitted=(actor,field,value)==(2,7,direction)
                if joined_move and kind not in ("terrain","character"):
                    expected={4605782:(2,5,121+dx),4605829:(2,6,122+dy),4605881:(2,4,20),4605933:(2,7,direction)}
                    if ret in expected:
                        assert (actor,field,value)==expected[ret]
                        setters.append({"return_site":ret,"field":field,"value":value})
                        permitted=True
                if complete_walk and ret==4606201:
                    assert map_returns==[1] and (actor,field,value)==(2,41,walk_seed+1)
                    permitted=True
                    setters.append({"return_site":ret,"field":field,"value":value})
                if not permitted:
                    boundaries.append({"kind":"coordinate_or_other_setter_boundary","address":a,
                                       "return_site":ret,"raw_args":[src,line,actor,field,value]})
                    machine.emu_stop();return
            if any(lo<=a and a+size<=w["end"] for lo,w in windows.items()):
                if a in windows:entered.append({"address":a,"names":windows[a]["names"]})
                return
            cur=machine.reg_read(ux.UC_X86_REG_ESP)
            assert stack<=cur<=stack+0x10000-24
            ret,*args=get(cur,6)
            aliases=edges.get((a,ret),[])
            if "getreent" in aliases:val=stack+0x200
            elif "fprintf" in aliases:val=0
            elif real_return and "strlen" in aliases:
                assert a==5615600 and ret==4219592 and workchar_request
                assert args[0]==workchar_request[-1]["raw_args"][-1]
                assert bytes(machine.mem_read(args[0],1))==b"\0"
                val=0
            elif real_return and (set(aliases)&{"strcpy","strncpy","memcpy"} or
                                  (a==5615216 and ret==4383101)):
                # strcpysafe uses a tail jump to libc strcpy for the short
                # source. The return address therefore belongs to its caller,
                # not to strcpysafe. Authenticate that exact original jump
                # and original call, plus destination and empty source.
                helper=windows[4219552]
                assert workchar_request
                if a==5615216 and ret==4383101:
                    ops=list(cs.disasm(take(4219552,helper["end"]-4219552),4219552))
                    assert any(i.mnemonic=="jmp" and len(i.operands)==1 and
                               i.op_str==hex(a) for i in ops)
                    assert (4219552,ret) in edges
                    assert trace[-2] in {i.address for i in ops if i.mnemonic=="jmp" and i.op_str==hex(a)}
                    aliases=["strcpy"]
                else:
                    assert 4219552<ret<=helper["end"]
                assert args[:2]==[workchar_ptr,workchar_request[-1]["raw_args"][-1]],args
                assert bytes(machine.mem_read(args[1],1))==b"\0"
                assert bytes(machine.mem_read(workchar_ptr,3))==workchar_seed
                if "memcpy" in aliases:assert args[2] in (0,1),args
                if "strncpy" in aliases:assert args[2]==1,args
                if "memcpy" not in aliases or args[2]==1:
                    assert not workchar_writes
                    workchar_writes.append({"address":workchar_ptr,"before":97,"after":0,
                                            "controlled_libc_copy":True,"return_site":ret})
                    machine.mem_write(workchar_ptr,b"\0")
                val=workchar_ptr
            elif real_return and "CDsend" in aliases:
                assert a==4236720 and ret==4611047 and args[0]==-1 and fd_requests and map_returns==[1]
                # Original caller asks for CDsend even with disconnected fd.
                # Never execute transport; retain exactly the observed request.
                val=0
                notice_requests.append({"name":"CDsend","return_site":ret,
                                        "raw_stack_words":args,"controlled_return":val})
            elif real_return and "getfdFromCharaIndex" in aliases:
                assert a==4237840 and ret==4609450 and args[0]==2 and map_returns==[1]
                val=-1
                fd_requests.append({"return_site":ret,"actor":2,"controlled_return":val})
            elif complete_walk and "CHAR_sendWatchEvent" in aliases:
                assert args[0]==2 and args[1]==1 and args[3:]==[2,1]
                assert get(args[2],2)==(121,122)
                val=0
                notice_requests.append({"name":"CHAR_sendWatchEvent","return_site":ret,"args":args,
                                        "origin":[121,122],"controlled_return":val})
            elif complete_walk and "CHAR_sendCharaAtWalk" in aliases:
                assert a==4599280 and ret in (4608996,4609201) and map_returns==[1]
                # Exact caller edge only. The original notification ABI is
                # not inferred from a descendant prototype. Retain six stack
                # words and the decoded setup instructions for review; the
                # notification body itself remains an explicit controlled seam.
                raw_args=list(get(cur+4,6))
                from tools.pet_recovered25_native_pickup_boundary import summarize
                walk_ops=list(cs.disasm(take(WALK,END-WALK),WALK))
                at=next(i for i,op in enumerate(walk_ops) if op.address==ret-5)
                val=0
                notice_requests.append({"name":"CHAR_sendCharaAtWalk","return_site":ret,
                                        "args":raw_args,"caller_setup":[summarize(op) for op in walk_ops[max(0,at-20):at+1]],
                                        "controlled_return":val,"abi_semantics":"raw original caller words only"})
            elif walkable is not None and "MAP_walkAble" in aliases:
                # No original map supplied: only explicitly controlled passability.
                # Preserve the raw call and do not claim source map semantics.
                if coordination:
                    # Five original direct MAP_walkAble sites exist. Diagonal
                    # motion can query adjacent cardinal cells in addition to
                    # the destination; preserve the exact executed order.
                    assert ret in (4605367,4607315,4607771,4607836,4607895)
                    assert coordinate_results
                    xy=coordinate_results[-1]
                    permitted={(xy["x"],xy["y"]),(xy["x"],122),(121,xy["y"])}
                    permitted.discard((121,122))
                    assert args[:2]==[index,20] and tuple(args[2:4]) in permitted,args
                if diagonal_probe:
                    # Bits 0/1/2 independently control destination, x-side, y-side.
                    q=(args[2],args[3])
                    xy=coordinate_results[-1]
                    cells=((xy['x'],xy['y']),(xy['x'],122),(121,xy['y']))
                    val=(walkable >> cells.index(q)) & 1
                else:
                    val=walkable
            else:
                boundaries.append({"kind":"unadmitted_dependency","address":a,"return_site":ret,
                                   "names":aliases or sorted(names.get(a,())),"raw_args":args})
                machine.emu_stop();return
            queries.append({"address":a,"return_site":ret,"names":aliases,"raw_args":args,"return":val})
            resume(machine,cur,ret,val)
        def write(machine,access,a,size,value,_):
            if stack<=a and a+size<=stack+0x10000:return
            if real_return and workchar_request and a==workchar_ptr and size==1:
                assert value==0 and not workchar_writes
                workchar_writes.append({"address":a,"before":int.from_bytes(machine.mem_read(a,1),"little"),"after":0})
                return
            if complete_walk and a==ordinary and size==4:
                assert map_returns==[1] and get(a)[0]==walk_seed and value==walk_seed+1
                ordinary_writes.append({"before":walk_seed,"after":value})
                return
            if complete_walk and size==4 and work_requests:
                req=work_requests[-1]
                if a==pet+capture.WORK_OFFSET+4*req["field"]:
                    assert value&0xffffffff==0xffffffff
                    work_writes.append({"field":req["field"],"before":get(a)[0],"after":-1})
                    return
            if joined_move and size==4:
                if a in (pet+20,pet+24,pet+28) and kind not in ("terrain","character"):
                    assert value=={pet+20:20,pet+24:121+dx,pet+28:122+dy}[a]
                    joined_writes.append({"address":a,"before":get(a)[0],"after":value})
                    return
                if a in (pet_object+280,pet_object+284,pet_object+288):
                    assert value=={pet_object+280:121+dx,pet_object+284:122+dy,pet_object+288:20}[a]
                    joined_writes.append({"address":a,"before":get(a)[0],"after":value})
                    return
                if a in (source,target,mf.OLD+4,mf.NEW+4):
                    assert map_requests and value in (0,mf.OLD,mf.NEW)
                    joined_writes.append({"address":a,"before":get(a)[0],"after":value})
                    return
            if collision and a==pet+4+7*4 and size==4:
                assert value==direction
                direction_writes.append({"before":get(a)[0],"after":value})
                return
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
        if coordination:
            outcomes[-1].update(coordinate_requests=coordinate_requests,coordinate_results=coordinate_results)
        if real_return:
            outcomes[-1].update(workchar_seed=workchar_seed.hex(),workchar_ptr=workchar_ptr,
                workchar_after=bytes(cpu.mem_read(workchar_ptr,3)).hex(),
                workchar_writes=workchar_writes,fd_requests=fd_requests)
        if complete_walk:
            outcomes[-1].update(ordinary_seed=walk_seed,ordinary_after=get(ordinary)[0],
                ordinary_writes=ordinary_writes,work_requests=work_requests,work_writes=work_writes,
                notice_requests=notice_requests,other_enumeration=other_enumeration,
                workchar_request=workchar_request)
        if joined_move:
            outcomes[-1].update(setters=setters,map_requests=map_requests,map_returns=map_returns,
                joined_writes=joined_writes,source_before=source_before,target_before=target_before,
                source_after=tile_chain(source),target_after=tile_chain(target),
                object_position=list(get(pet_object+280,3)))
        if collision:
            outcomes[-1].update(object_requests=object_requests,object_results=object_results,
                direction_writes=direction_writes,flag_requests=flag_requests,index_observation=index_observation,
                final_position=list(get(pet+20,3)),final_direction=get(pet+32)[0],
                unrelated_actor_unchanged=before[:2*stride]==bytes(cpu.mem_read(pool,2*stride))
                    and before[3*stride:]==bytes(cpu.mem_read(pool+3*stride,stride)))
        if recall_join and returned and outcomes[-1]["eax"]==0:
            branch=4612821 if kind=="empty" else 4613606
            identity=bytes(cpu.mem_read(pet+capture.STRINGS_OFFSET+384,64))
            recall_tail=replay_caller_tail(cpu,take,names,cs,windows,0,retain_threshold=branch)[0]
            assert get(counter)[0]==0 and recall_tail["pickup_boundary"]
            req=recall_tail["pickup_boundary"][0]
            assert req["actor"]==2 and req["owner"]==1
            # The pickup adapter uses the already relocated actor/object and tile;
            # no reseeding of roster, position, counter or map is permitted.
            inverse=collect(shared=cpu,actor=req["owner"],selector=req["actor"],moved_shared=True)
            assert inverse["returned"] and inverse["eax"]==1 and not inverse["error"],inverse
            assert inverse["roster_after"]==[2,-1,-1,-1,-1] and inverse["follower_after"]==inverse["pet_object_after"]==-1
            assert inverse["map_calls"]==[[20,121+dx,122+dy,2]] and inverse["object_type_after"]==0
            assert inverse["tile_chain"]==([1] if kind=="gold" else []) and tile_chain(source)==[]
            assert get(counter)[0]==0 and bytes(cpu.mem_read(pet+capture.STRINGS_OFFSET+384,64))==identity
            assert all(inverse[k] for k in ("unrelated_records_unchanged","unrelated_map_unchanged","unrelated_node_bytes_unchanged","map_records_unchanged","unrelated_object_bytes_unchanged"))
            recall_outcomes.append({"walk_case":name,"walk_return":0,"moved_position":[20,121+dx,122+dy],"tail":recall_tail,"pickup":inverse,"counter_after":get(counter)[0],"origin_chain_after":tile_chain(source),"same_machine":True})
        if caller_tail:
            assert returned and not boundaries and error is None
            tail_outcomes.append({"walk_case":name,"tails":replay_caller_tail(cpu,take,names,cs,windows,outcomes[-1]["eax"])})
            if len(outcomes)==1:
                tail_outcomes.append({"walk_case":None,"tails":replay_caller_tail(cpu,take,names,cs,windows,-1,adjacency=True)})
    if diagonal_probe:
        assert len(outcomes)==32
        result=[]
        for c in outcomes:
            assert not c['error'] and c['object_pool_unchanged'] and c['tile_map_unchanged'],c
            assert c['unrelated_actor_unchanged'] and c['final_position']==[20,121,122],c
            assert c['follow_counter_after']==1000 and len(c['boundaries'])==1,c
            b=c['boundaries'][0]
            allowed=b['kind']=='coordinate_or_other_setter_boundary'
            if not allowed:
                assert b['names']==['CHAR_sendWatchEvent'] and c['direction_writes'],c
            checks=[{'position':q['raw_args'][2:4],'return':q['return'],'return_site':q['return_site']}
                    for q in c['controlled'] if 'MAP_walkAble' in q['names']]
            assert checks,c
            mask=c['controlled_passability']
            result.append({'direction':c['direction'],'mask':mask,'queries':checks,
                           'native_coordinate_setter_reached':allowed,'descendant_expected':mask==7,
                           'matches_descendant':allowed==(mask==7),'boundary':b})
        return {'schema':'stoneage.pet.recovered25.native_follow_diagonal_probe.r1',
                'archive_sha256':capture.ARCHIVE_SHA,'executable_sha256':capture.EXE_SHA,
                'walk_sha256':WALK_SHA,'cases':result,
                'scope':'Native CHAR_walk decision before coordinate setter or blocked notification. Independent controlled passability for destination and two side cells; no actual terrain or movement execution.',
                'official_closures':0,'npc_locked':True}
    if real_return:
        assert len(outcomes)==16
        for c in outcomes:
            assert not c["error"] and c["returned"] and not c["boundaries"],c
            assert c["unrelated_actor_unchanged"] and c["follow_counter_after"]==1000,c
            blocked=c["name"].split("_")[0] in ("character","terrain")
            if blocked:
                assert c["eax"]!=0 and c["ordinary_after"]==17 and not c["map_requests"],c
                assert c["final_position"]==[20,121,122] and c["object_pool_unchanged"] and c["tile_map_unchanged"],c
                assert len(c["workchar_writes"])==1 and c["workchar_after"].startswith("00"),c
                assert c["workchar_request"][0]["native_return"]==1 and not c["fd_requests"],c
            else:
                assert c["eax"]==0 and c["ordinary_after"]==18 and c["map_returns"]==[1],c
                assert c["workchar_after"]==c["workchar_seed"] and not c["workchar_writes"],c
                assert len(c["fd_requests"])==1 and c["target_after"]==c["target_before"]+[2],c
                assert c["source_after"]==[],c
        if recall_join:
            assert len(recall_outcomes)==8
            return {"schema":"stoneage.pet.recovered25.native_follow_threshold_pickup.r1","archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,"cases":recall_outcomes,"scope":"Same machine native relocation, original counter tail and original pickup entry/return at actual moved coordinates; controlled frame and seed, passability, notification, formatting, allocator/logging boundaries. Original complete owner caller and direct pickup CALL stack continuation not executed.","official_closures":0,"npc_locked":True}
        if caller_tail:
            assert len(tail_outcomes)==17 and sum(len(x["tails"]) for x in tail_outcomes)==68
            return {"schema":"stoneage.pet.recovered25.native_follow_caller_tail.r1",
                    "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
                    "cases":tail_outcomes,"scope":"Actual native CHAR_walk results fed to authenticated original caller return branches on the same disposable actor/map state; controlled caller registers/frame and counter seeds; separate direction -1 path; original pickup entry only. Not full original caller entry or direct caller CALL integration.",
                    "official_closures":0,"npc_locked":True}
        return {"schema":"stoneage.pet.recovered25.native_follow_walk_real_return.r1",
                "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
                "walk_sha256":WALK_SHA,"helper_windows":windows,"cases":outcomes,
                "scope":"Original full CHAR_walk return in controlled disconnected pet fixture. Native coordinate/map/counter writes and original blocked workchar0 setter through bounded libc strlen/empty strcpy seam; controlled passability, client notification and fd lookup. No actual owner caller/field86 join.",
                "official_closures":0,"npc_locked":True}
    if complete_walk:
        assert len(outcomes)==32
        for c in outcomes:
            assert not c["error"],c
            assert c["unrelated_actor_unchanged"] and c["follow_counter_after"]==1000,c
            blocked=c["name"].split("_")[0] in ("terrain","character")
            if blocked:
                assert c["ordinary_after"]==c["ordinary_seed"] and not c["ordinary_writes"],c
                assert c["final_position"]==[20,121,122] and not c["map_requests"],c
                assert c["notice_requests"] and c["workchar_request"],c
            else:
                assert c["map_returns"]==[1] and c["ordinary_after"]==c["ordinary_seed"]+1,c
                assert len(c["ordinary_writes"])==1 and c["other_enumeration"] and c["other_enumeration"][0]["objects"]==[],c
                assert c["source_after"]==[] and c["target_after"]==c["target_before"]+[2],c
                assert c["returned"] or c["boundaries"],c
        return {"schema":"stoneage.pet.recovered25.native_follow_walk_return_boundary.r1",
                "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
                "walk_sha256":WALK_SHA,"helper_windows":windows,"cases":outcomes,
                "scope":"Original native ordinary walk count increment, post-move origin enumeration and bounded notification requests. Controlled map passability, stop at unqualified dependency including blocked path work-character setter. Full walk return only if observed, no field86 mutation.",
                "official_closures":0,"npc_locked":True}
    if joined_move:
        assert len(outcomes)==22
        for c in outcomes:
            assert not c["error"],c
            assert c["unrelated_actor_unchanged"] and c["follow_counter_after"]==1000,c
            kind=c["name"].split("_")[0]
            if kind in ("terrain","character"):
                assert not c["map_requests"] and not c["setters"] and c["final_position"]==[20,121,122],c
                assert c["object_pool_unchanged"] and c["tile_map_unchanged"] and c["direction_writes"],c
            else:
                xy=c["coordinate_results"][0]
                assert c["map_returns"]==[1] and [q["field"] for q in c["setters"]]==[5,6,4,7],c
                assert c["final_position"]==[20,xy["x"],xy["y"]],c
                assert c["object_position"]==[xy["x"],xy["y"],20],c
                assert c["source_after"]==[i for i in c["source_before"] if i!=2],c
                assert c["target_after"]==c["target_before"]+[2],c
                assert c["boundaries"][0]["kind"]=="coordinate_or_other_setter_boundary",c
        return {"schema":"stoneage.pet.recovered25.native_follow_walk_joined_move.r1",
                "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
                "walk_sha256":WALK_SHA,"helper_windows":windows,"cases":outcomes,
                "scope":"Actual original CHAR_walk coordinate and map object setters plus original MAP_objmove on same machine. Controlled passability, stops before next unqualified setter or notice. No full walk return or counter mutation.",
                "official_closures":0,"npc_locked":True}
    if collision:
        assert len(outcomes)==20
        for c in outcomes:
            assert not c["error"] and c["object_pool_unchanged"] and c["tile_map_unchanged"],c
            assert c["unrelated_actor_unchanged"] and c["final_position"]==[20,121,122]
            assert c["follow_counter_after"]==1000
            kind=c["name"].split("_")[0]
            if kind=="terrain":
                assert not c["object_results"] and c["direction_writes"],c
            else:
                assert c["object_results"]==([[1]] if kind in ("gold","character") else [[]]),c
            if kind in ("empty","inactive","gold"):
                assert c["boundaries"][0]["kind"]=="coordinate_or_other_setter_boundary",c
            if kind=="character":
                assert len(c["flag_requests"])==1 and c["flag_requests"][0]["eax"]==0,c
                assert c["direction_writes"] and c["boundaries"][0]["names"]==["CHAR_sendWatchEvent"],c
        return {"schema":"stoneage.pet.recovered25.native_follow_walk_collision.r1",
                "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
                "walk_sha256":WALK_SHA,"helper_windows":windows,"cases":outcomes,
                "scope":"Native target-object enumeration, type/flag reads and direction setter with controlled map passability and synthetic map nodes. Stops before coordinates or unqualified dependencies. No actual movement.",
                "official_closures":0,"npc_locked":True}
    assert all(c["returned"] and c["eax"]!=0 and c["actor_pool_unchanged"] for c in outcomes[:2])
    if coordination:
        directions={}
        for c in outcomes[2:]:
            assert len(c["coordinate_requests"])==len(c["coordinate_results"])==1,c
            xy=c["coordinate_results"][0]["delta"]
            d=c["direction"]
            assert d not in directions or directions[d]==xy
            directions[d]=xy
            map_queries=[q for q in c["controlled"] if "MAP_walkAble" in q["names"]]
            assert map_queries,c
            assert all(q["return"]==c["controlled_passability"] for q in map_queries)
            if c["controlled_passability"]:
                dest=c["coordinate_results"][0]
                assert [dest["x"],dest["y"]] in [q["raw_args"][2:4] for q in map_queries],c
        assert len({tuple(v) for v in directions.values()})==8
        return {"schema":"stoneage.pet.recovered25.native_follow_walk_coordination.r1",
                "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
                "walk_sha256":WALK_SHA,"helper_windows":windows,"direction_deltas":directions,
                "cases":outcomes,"scope":"Actual original coordinate helper and direction getters, controlled MAP_walkAble at exact caller, stop at first unqualified dependency/write. No actual world movement inferred.",
                "official_closures":0,"npc_locked":True}
    return {"schema":"stoneage.pet.recovered25.native_follow_walk_body.r1","archive_sha256":capture.ARCHIVE_SHA,
            "executable_sha256":capture.EXE_SHA,"walk_sha256":WALK_SHA,"helper_windows":windows,
            "cases":outcomes,"scope":"Native CHAR_walk entry and admitted original getters on native-placed follower. Explicit controlled passability and diagnostics. First unadmitted dependency/write retained. No actual movement acceptance or counter mutation inferred.",
            "official_closures":0,"npc_locked":True}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    p.add_argument("--coordination",action="store_true")
    p.add_argument("--collision",action="store_true")
    p.add_argument("--joined-move",action="store_true")
    p.add_argument("--complete-walk",action="store_true")
    p.add_argument("--real-return",action="store_true")
    p.add_argument("--caller-tail",action="store_true")
    p.add_argument("--recall-join",action="store_true")
    a=p.parse_args()
    if a.caller_tail or a.recall_join:a.real_return=True
    print(json.dumps(derive(a.archive,a.exe,coordination=a.coordination or a.collision or a.joined_move or a.complete_walk or a.real_return,collision=a.collision or a.joined_move or a.complete_walk or a.real_return,joined_move=a.joined_move or a.complete_walk or a.real_return,complete_walk=a.complete_walk or a.real_return,real_return=a.real_return,caller_tail=a.caller_tail,recall_join=a.recall_join),sort_keys=True))
