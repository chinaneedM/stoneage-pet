"""Original recursive warp entry through actual coordinate and MAP_objmove return.

The accepted recursive-entry arguments are replayed on a fresh native
placement fixture. Both map records and external visibility notification are
controlled. The actual coordinate validator discovers the second map-record
stride through read addresses; do not import a descendant layout. Stop at
MAP_objmove return, not at full recursive warp return.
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
ENTRY,AFTER_MOVE,VALIDATE,MOVE=4458288,4458680,5197520,5198576
TILES2=0x2E030000
ADMITTED={"CHAR_getWorkInt","CHAR_setInt","CHAR_CHECKINDEX","CHAR_getInt","CHAR_getIntStrict",
          "OBJECT_getFloor","OBJECT_getX","OBJECT_getY","OBJECT_setFloor","OBJECT_setX","OBJECT_setY",
          "CHECKOBJECT","CHECKOBJECTUSE","MAP_IsValidCoordinate","MAP_getfloorIndex","MAP_objmove",
          "MAP_getWidth","MAP_getHeight"}


def derive(archive,exe,*,complete=False):
    from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ
    from unicorn import x86_const as ux
    raw=(ROOT/"evidence/source-screen/recovered25-native-follow-warp-guard-r1.json").read_bytes()
    assert sha256(raw).hexdigest()=="3144f42c14dc09690fdcd1dd5d20059eaf496324875201c97e713cab4300a61e"
    prior=json.loads(raw);args_rows=[c["recursive"][0]["args"] for c in prior["cases"] if c["recursive"]]
    assert args_rows==[[5852632,3648,2,20,124,125],[5852632,3648,2,21,12,13]]
    _,take,names,starts,cs=setup(archive,exe)
    hi=4460064;body=take(ENTRY,hi-ENTRY)
    assert sha256(body).hexdigest()==prior["window_sha256"]
    ops,end,es=decoded_edges(cs,body,ENTRY,set(names));assert end==hi
    windows={ENTRY:{"end":hi,"names":sorted(names[ENTRY]),"sha256":sha256(body).hexdigest()}}
    for section in starts.values():
        ordered=sorted(section)
        for x,y in zip(ordered,ordered[1:]):
            if names[x]&ADMITTED:
                windows[x]={"end":y,"names":sorted(names[x]),"sha256":sha256(take(x,y-x)).hexdigest()}
    assert {ENTRY,VALIDATE,MOVE}<=windows.keys()
    if complete:
        for section in starts.values():
            ordered=sorted(section)
            for x,y in zip(ordered,ordered[1:]):
                if names[x]&{"CHAR_setWorkInt","OBJECT_getType"}:
                    windows[x]={"end":y,"names":sorted(names[x]),"sha256":sha256(take(x,y-x)).hexdigest()}
    edges={}; addresses=set()
    for lo,w in windows.items():
        ins,last,ee=decoded_edges(cs,take(lo,w["end"]-lo),lo,set(names));assert last==w["end"]
        addresses.update(i.address for i in ins)
        for e in ee:
            if e["kind"]=="call":edges[e["target"],e["site"]+5]=sorted(names[e["target"]])
    assert "MAP_objmove" in edges[MOVE,AFTER_MOVE]
    place=placement.derive(archive,exe,post_notice=True,post_getchar=True,post_log=True,return_runner=True)
    stack,pool,stride=placement.STACK,placement.POOL,capture.CHAR_STRIDE
    pet=pool+2*stride;obj=placement.OBJECTS+2*placement.OBJECT_STRIDE
    counter=pet+capture.WORK_OFFSET+86*4
    stop=stack+0x100;sp=stack+0xD000
    source=mf.TILES+4*(122*mf.WIDTH+121);sentinel=mf.NODES+0x300
    rows=[]
    accepted=None
    if complete:
        baseline=(ROOT/"evidence/source-screen/recovered25-native-follow-warp-relocation-r1.json").read_bytes()
        assert sha256(baseline).hexdigest()=="8105e48b66c5c938f664c550e65ab491dd71d46a68440a38bc8e09de91034994"
        accepted=json.loads(baseline)["cases"]
        assert len(accepted)==8
    for args in args_rows:
      for occupied_source in (False,True):
       for occupied_target in (False,True):
        cpu,placed=place(native_object=True,map_mode="occupied" if occupied_source else "empty",
                        notice_return=0,shared_mode=True,initial_slot=4)
        assert placed["native_return"]==1 and placed["owner_follow_work"]==2
        def get(a,n=1):return struct.unpack("<"+"i"*n,bytes(cpu.mem_read(a,n*4)))
        def put(a,*v):cpu.mem_write(a,struct.pack("<"+"i"*len(v),*v))
        def run_at(entry,argv,until,guard,writer,reader=None):
            put(sp,stop,*argv)
            cpu.reg_write(ux.UC_X86_REG_ESP,sp);cpu.reg_write(ux.UC_X86_REG_EFLAGS,2)
            hooks=[cpu.hook_add(UC_HOOK_CODE,guard),cpu.hook_add(UC_HOOK_MEM_WRITE,writer)]
            if reader:hooks.append(cpu.hook_add(UC_HOOK_MEM_READ,reader))
            try:cpu.emu_start(entry,until,count=30000)
            finally:
                for hh in hooks:cpu.hook_del(hh)
            return cpu.reg_read(ux.UC_X86_REG_EIP),cpu.reg_read(ux.UC_X86_REG_EAX)
        def native_only(m,a,size,_):
            assert a in addresses and a!=ENTRY,(hex(a),size)
        def stack_only(m,access,a,size,value,_):
            assert stack<=a and a+size<=stack+0x10000,(hex(a),size)
        def coordinate_probe(floor,x,y):
            reads=[]
            def reader(m,access,a,size,value,_):
                if mf.RECORD<=a and a+size<=mf.LOOKUP+0x2000:
                    reads.append({"address":a,"size":size,"value":int.from_bytes(m.mem_read(a,size),"little")})
            endpoint,result=run_at(VALIDATE,[floor,x,y],stop,native_only,stack_only,reader)
            assert endpoint==stop,(floor,endpoint)
            return result,reads
        floor,x,y=args[3:]
        first,first_reads=coordinate_probe(20,124,125)
        assert first==1 and first_reads,first_reads
        record_probe=None
        if floor==21:
            cpu.mem_map(TILES2,mf.TILE_BYTES)
            put(mf.FLOOR_MAX,21);put(mf.LOOKUP+21*4,1)
            # Unknown second record remains zero. Original coordinate
            # validator reads its width first; compare exact read addresses.
            result,second_reads=coordinate_probe(21,x,y)
            assert result==0 and second_reads,(result,second_reads)
            record_stride=second_reads[0]["address"]-first_reads[0]["address"]
            assert 0x58<=record_stride<=0x800 and record_stride%4==0,(first_reads,second_reads)
            record2=mf.RECORD+record_stride
            assert get(record2+4,2)==(0,0)
            put(record2+4,mf.WIDTH,mf.HEIGHT);put(record2+0x54,TILES2)
            qualified,qualified_reads=coordinate_probe(21,x,y)
            assert qualified==1,(record_stride,qualified_reads)
            record_probe={"stride":record_stride,"first_floor_reads":first_reads,
                          "unseeded_second_floor_reads":second_reads,"qualified_second_floor_reads":qualified_reads}
        tilebase=TILES2 if floor==21 else mf.TILES
        dest=tilebase+4*(y*mf.WIDTH+x)
        assert dest!=source and get(dest)[0]==0
        if occupied_target:
            put(sentinel,3,0);put(dest,sentinel)
            put(placement.OBJECTS+3*placement.OBJECT_STRIDE,3)
            put(placement.OBJECTS+3*placement.OBJECT_STRIDE+280,x,y,floor)
        def chain(tile):
            n=get(tile)[0];out=[];seen=set()
            while n:
                assert n in (mf.OLD,mf.NEW,sentinel) and n not in seen
                seen.add(n);oid,nxt=get(n,2);out.append((n,oid));n=nxt
            return out
        initial_source,initial_target=chain(source),chain(dest)
        original_node,=[n for n in initial_source if n[1]==2]
        assert get(pet+20,3)==(20,121,122) and get(obj+280,3)==(121,122,20)
        put(counter,999)
        encounter_values=(7,13) if occupied_target else (-1,-1)
        if complete:
            # Role field proven by the accepted native walk and dispatch fixtures.
            put(pet+4+0x36*4,3)
        before_actors=bytes(cpu.mem_read(pool,4*stride))
        before_objects=bytes(cpu.mem_read(placement.OBJECTS,4096))
        before_maps={base:bytes(cpu.mem_read(base,mf.TILE_BYTES)) for base in ({mf.TILES,TILES2} if floor==21 else {mf.TILES})}
        before_nodes=bytes(cpu.mem_read(mf.NODES,0x1000))
        before_records=bytes(cpu.mem_read(mf.LOOKUP,0x2000))
        allowed={pet+20,pet+24,pet+28,obj+280,obj+284,obj+288,source,dest,
                 *[z for n in (mf.OLD,mf.NEW,sentinel) for z in (n,n+4)]}
        trace=[];writes=[];calls=[];notifications=[]
        tail_calls=[];encounter_fields={};move_boundary=[]
        def dispatch(m,a,size,_):
            if a==AFTER_MOVE:
                if not complete:m.emu_stop();return
                move_boundary.append({"result":m.reg_read(ux.UC_X86_REG_EAX),"actor":list(get(pet+20,3)),"object":list(get(obj+280,3)),"counter":get(counter)[0],"source":chain(source),"destination":chain(dest)})
            if a==stop and complete:m.emu_stop();return
            assert len(trace)<20000
            trace.append(a)
            if a in (VALIDATE,MOVE):
                ret=get(m.reg_read(ux.UC_X86_REG_ESP))[0]
                assert (a,ret) in edges
                argv=list(get(m.reg_read(ux.UC_X86_REG_ESP)+4,3 if a==VALIDATE else 9))
                assert argv==([floor,x,y] if a==VALIDATE else [5852632,3588,2,20,121,122,floor,x,y]),argv
                calls.append({"target":a,"return_site":ret,"args":argv})
            if a in addresses:
                if ENTRY<=a<hi:
                    assert complete or a<AFTER_MOVE,(hex(a),floor)
                    if complete:assert len([v for v in trace if v==ENTRY])==1,"unexpected recursive owner branch"
                if complete and a==4382256:
                    cur=m.reg_read(ux.UC_X86_REG_ESP);ret,src,line,actor,field,value=get(cur,6)
                    assert (a,ret) in edges and ret in (4458766,4458844) and actor==2
                    expected=encounter_values[0 if ret==4458766 else 1]
                    assert value==expected and expected!=-1 and 0<=field<116 and field not in (70,86), (field,value,ret)
                    address=pet+capture.WORK_OFFSET+field*4
                    assert address not in allowed
                    allowed.add(address);encounter_fields[field]=value
                    tail_calls.append({"name":"CHAR_setWorkInt","return_site":ret,"args":[src,line,actor,field,value]})
                if complete and a==4381584:
                    cur=m.reg_read(ux.UC_X86_REG_ESP);ret,actor,field=get(cur,3)
                    assert (a,ret) in edges and actor==2,(hex(ret),actor,field)
                    tail_calls.append({"name":"CHAR_getInt","return_site":ret,"field":field,"value_before":get(pet+4+field*4)[0]})
                return
            cur=m.reg_read(ux.UC_X86_REG_ESP);ret=get(cur)[0]
            aliases=edges.get((a,ret),[])
            if aliases==["CHAR_sendCDArroundChar_Main"] and ret==4458446:
                argv=list(get(cur+4,5));assert argv==[20,121,122,2,1],argv
                notifications.append({"args":argv,"return_site":ret,"controlled_return":0});value=0
            elif complete and aliases in (["ENCOUNT_getEncountPercentMin"],["ENCOUNT_getEncountPercentMax"]):
                argv=list(get(cur+4,4));assert argv==[2,floor,x,y],argv
                value=encounter_values[0 if aliases[0].endswith("Min") else 1]
                tail_calls.append({"name":aliases[0],"return_site":ret,"args":argv,"controlled_return":value})
            elif complete and aliases==["CHAR_sendCToArroundCharacter"]:
                argv=list(get(cur+4,1));assert argv==[2],argv
                tail_calls.append({"name":aliases[0],"return_site":ret,"args":argv,"controlled_return":0});value=0
            elif complete and aliases==["MAP_sendArroundChar"]:
                argv=list(get(cur+4,1));assert argv==[2],argv
                tail_calls.append({"name":aliases[0],"return_site":ret,"args":argv,"controlled_return":0});value=0
            else:raise ValueError(f"Unqualified warp dependency {a:#x}/{ret:#x}/{aliases}")
            m.reg_write(ux.UC_X86_REG_EAX,value&0xffffffff)
            m.reg_write(ux.UC_X86_REG_ESP,cur+4);m.reg_write(ux.UC_X86_REG_EIP,ret)
        def writer(m,access,a,size,value,_):
            if stack<=a and a+size<=stack+0x10000:return
            assert size==4 and a in allowed,(hex(a),size)
            writes.append({"address":a,"before":get(a)[0],"after":value&0xffffffff})
        endpoint,result=run_at(ENTRY,args,stop if complete else AFTER_MOVE,dispatch,writer)
        assert endpoint==(stop if complete else AFTER_MOVE) and result==1,(endpoint,result)
        if complete:
            assert cpu.reg_read(ux.UC_X86_REG_ESP)==sp+4
            boundary,=move_boundary
            assert boundary["result"]==1 and boundary["counter"]==999
            prior_row=next(c for c in accepted if c["entry_args"]==args and c["occupied_source"]==occupied_source and c["occupied_target"]==occupied_target)
            assert boundary["actor"]==prior_row["actor_position"] and boundary["object"]==prior_row["object_position"]
            assert boundary["source"]==[tuple(x) for x in prior_row["source_after"]] and boundary["destination"]==[tuple(x) for x in prior_row["destination_after"]]
            assert len(encounter_fields)==(2 if occupied_target else 0)
            assert all(get(pet+capture.WORK_OFFSET+field*4)[0]==value for field,value in encounter_fields.items())
            assert len([c for c in tail_calls if c["name"].startswith("ENCOUNT_")])==2
            assert any(c["name"]=="CHAR_sendCToArroundCharacter" for c in tail_calls)
        assert len(calls)==2 and len(notifications)==1
        assert chain(source)==[n for n in initial_source if n[1]!=2]
        assert chain(dest)==initial_target+[original_node]
        assert get(pet+20,3)==(floor,x,y) and get(obj+280,3)==(x,y,floor)
        assert get(counter)[0]==999
        after_actors=bytes(cpu.mem_read(pool,4*stride));after_objects=bytes(cpu.mem_read(placement.OBJECTS,4096))
        def changed(before,after,base):
            return [base+i for i in range(0,len(before),4) if before[i:i+4]!=after[i:i+4]]
        actor_changes=changed(before_actors,after_actors,pool);object_changes=changed(before_objects,after_objects,placement.OBJECTS)
        assert set(actor_changes)<={pet+20,pet+24,pet+28,*[pet+capture.WORK_OFFSET+f*4 for f in encounter_fields]}
        assert set(object_changes)<={obj+280,obj+284,obj+288}
        for base,old in before_maps.items():
            assert set(changed(old,bytes(cpu.mem_read(base,mf.TILE_BYTES)),base))<={source,dest}
        assert set(changed(before_nodes,bytes(cpu.mem_read(mf.NODES,0x1000)),mf.NODES))<=allowed
        assert before_records==bytes(cpu.mem_read(mf.LOOKUP,0x2000))
        rows.append({"entry_args":args,"occupied_source":occupied_source,"occupied_target":occupied_target,
            "record_probe":record_probe,"native_calls":calls,"controlled_notifications":notifications,
            "source_before":initial_source,"source_after":chain(source),"destination_before":initial_target,"destination_after":chain(dest),
            "actor_position":list(get(pet+20,3)),"object_position":list(get(obj+280,3)),"counter_after":get(counter)[0],
            "map_move_return":result,"endpoint":endpoint,"writes":writes,"trace_count":len(trace),
            "unrelated_state_unchanged":True,"pet_node_reused":True})
        if complete:
            rows[-1].update(full_native_return=result,entry_role=3,move_boundary=move_boundary[0],
                encounter_inputs=list(encounter_values),native_encounter_work_fields=encounter_fields,post_move_calls=tail_calls)
    return {"schema":"stoneage.pet.recovered25.native_follow_warp_complete.r1" if complete else "stoneage.pet.recovered25.native_follow_warp_relocation.r1",
            "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
            "window_sha256":prior["window_sha256"],"cases":rows,
            "scope":"Original recursive pet warp entry through final return, role3 seeded, actual native coordinate/map relocation and role/encounter work setters. Encounter min/max and visibility calls controlled. No uninterrupted original owner call or native encounter algorithm." if complete else "Original recursive warp entry through actual native coordinate validation, character/object setters and MAP_objmove return. Fresh native placed actor and exact prior recursive ABI; controlled two-floor table, occupancy and external notification. Not uninterrupted owner call, post-move notifications or full warp return.",
            "official_closures":0,"npc_locked":True}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True);p.add_argument("--exe",type=Path,required=True)
    p.add_argument('--complete',action='store_true')
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe,complete=a.complete),sort_keys=True))
