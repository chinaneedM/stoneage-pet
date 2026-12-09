"""Original follow-step request and return gate, with controlled walk dependency.

This does not execute CHAR_walk's body or infer a map step. It connects the
actual caller guard to the previously accepted counter-tail entry and screens
the exact CHAR_walk callee for a later source-qualified movement fixture.
"""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture
from tools import pet_recovered25_native_follow_placement as placement
from tools.pet_recovered25_native_pickup_boundary import setup, summarize
from tools.pet_recovered25_native_follow_callers import decoded_edges

ROOT=Path(__file__).resolve().parents[1]
WATCH=ROOT/"evidence/source-screen/recovered25-native-follow-watch-r2.json"
COUNTER=ROOT/"evidence/source-screen/recovered25-native-movement-counter-r1.json"
WALK=4604320
PATHS=((4612821,4612843,4612848,4612856,4612257),
       (4613606,4613624,4613629,4613830,4613637))
CASES=((-1,0),(0,0),(0,1),(7,0),(7,-1))


def derive(archive, executable):
    from capstone.x86_const import X86_OP_IMM
    from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
    from unicorn import x86_const as ux
    raw=WATCH.read_bytes()
    assert sha256(raw).hexdigest()=="3adddce5e0dfaa0cba50c27a48d465581cd8df75a0b5e442ff9e27c206c9a60f"
    watch=json.loads(raw)["walk_static"]
    counter=json.loads(COUNTER.read_bytes())
    assert counter["schema"]=="stoneage.pet.recovered25.native_movement_counter.r1"
    assert counter["walk_window_sha256"]==watch["sha256"]
    assert {c["start"] for c in counter["cases"]}=={p[3] for p in PATHS}
    _,take,names,starts,cs=setup(archive,executable)
    lo,hi=watch["start"],watch["end"]
    body=take(lo,hi-lo)
    assert sha256(body).hexdigest()==watch["sha256"] and "CHAR_walkcall" in names[lo]
    ops,end,_=decoded_edges(cs,body,lo,set(names))
    assert end==hi
    by={i.address:i for i in ops}
    assert "CHAR_walk" in names[WALK]
    ends=[min(a for a in section if a>WALK) for section in starts.values() if WALK in section and any(a>WALK for a in section)]
    assert len(ends)==1
    walk_end=ends[0]
    walk_body=take(WALK,walk_end-WALK)
    walk_ops,walk_end_decoded,walk_edges=decoded_edges(cs,walk_body,WALK,set(names))
    assert walk_end_decoded==walk_end
    direct=[dict(e,names=sorted(names[e["target"]])) for e in walk_edges if e["kind"]=="call"]
    unknown=[summarize(i) for i in walk_ops if i.mnemonic=="call" and
             (len(i.operands)!=1 or i.operands[0].type!=X86_OP_IMM or i.operands[0].imm not in names)]
    returns=[{"site":i.address,"preceding":[summarize(j) for j in walk_ops[max(0,n-5):n]]}
             for n,i in enumerate(walk_ops) if i.mnemonic.startswith("ret")]
    place=placement.derive(archive,executable,post_notice=True,post_getchar=True,
                           post_log=True,return_runner=True)
    stack=placement.STACK
    pool=placement.POOL
    stride=capture.CHAR_STRIDE
    pet=pool+placement.PET*stride
    counter_addr=pet+capture.WORK_OFFSET+86*4
    outcomes=[]
    for entry,site,resume,tail,skip in PATHS:
        assert by[entry].mnemonic=="cmp" and by[entry].operands[1].imm in (-1,0xffffffff)
        assert by[site].mnemonic=="call" and by[site].operands[0].imm==WALK
        assert site+by[site].size==resume and by[resume].mnemonic=="test"
        for direction,walk_return in CASES:
            cpu,placed=place(native_object=True,map_mode="empty",notice_return=0,
                             shared_mode=True,initial_slot=4)
            assert placed["native_return"]==1 and placed["owner_follow_work"]==placement.PET
            sp=stack+0xD000
            cpu.reg_write(ux.UC_X86_REG_ESP,sp)
            cpu.reg_write(ux.UC_X86_REG_EBP,stack+0xE000)
            cpu.reg_write(ux.UC_X86_REG_EAX,direction&0xffffffff)
            cpu.reg_write(ux.UC_X86_REG_EBX,placement.PET)
            cpu.reg_write(ux.UC_X86_REG_EFLAGS,2)
            cpu.mem_write(counter_addr,struct.pack("<i",1000))
            before=bytes(cpu.mem_read(pool,4*stride))
            requests=[];trace=[];boundary=[]
            def dispatch(machine,a,size,_):
                if a in (tail,skip):
                    boundary.append(a);machine.emu_stop();return
                if a==WALK:
                    cur=machine.reg_read(ux.UC_X86_REG_ESP)
                    ret,*args=struct.unpack("<4i",machine.mem_read(cur,16))
                    assert ret==resume and args==[placement.PET,direction,0]
                    requests.append({"site":site,"return_site":ret,"args":args,
                                     "controlled_return":walk_return})
                    machine.reg_write(ux.UC_X86_REG_EAX,walk_return&0xffffffff)
                    machine.reg_write(ux.UC_X86_REG_ESP,cur+4)
                    machine.reg_write(ux.UC_X86_REG_EIP,ret)
                    return
                assert a in by and entry<=a<tail and len(trace)<32,(hex(a),hex(entry))
                trace.append(a)
            def write(machine,access,a,size,value,_):
                assert stack<=a and a+size<=stack+0x10000,(hex(a),size)
            hooks=(cpu.hook_add(UC_HOOK_CODE,dispatch),cpu.hook_add(UC_HOOK_MEM_WRITE,write))
            try:cpu.emu_start(entry,hi,count=200)
            finally:
                for hook in hooks:cpu.hook_del(hook)
            assert len(requests)==int(direction!=-1)
            assert boundary==[tail if direction!=-1 and walk_return==0 else skip]
            assert bytes(cpu.mem_read(pool,4*stride))==before
            assert struct.unpack("<i",cpu.mem_read(counter_addr,4))[0]==1000
            outcomes.append({"entry":entry,"direction_seed":direction,"walk_return_seed":walk_return,
                "walk_requests":requests,"trace":trace,"boundary":boundary[0],
                "enters_counter_tail":boundary[0]==tail,"actor_pool_unchanged":True})
    return {"schema":"stoneage.pet.recovered25.native_follow_walk_gate.r1",
            "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
            "walkcall_sha256":watch["sha256"],"cases":outcomes,
            "counter_tail_report_sha256":sha256(COUNTER.read_bytes()).hexdigest(),
            "walk_callee_static":{"start":WALK,"end":walk_end,"sha256":sha256(walk_body).hexdigest(),
                "instruction_count":len(walk_ops),"direct_calls":direct,
                "direct_call_counts":dict(Counter(name for row in direct for name in row["names"])),
                "unknown_calls":unknown,"return_contexts":returns},
            "scope":"Original caller guard and cdecl walk request, with controlled direction and CHAR_walk return. Stops before accepted counter tail or failure path. CHAR_walk inventory static only; actual pet movement/map occupancy, caller direction selection and full walkcall not executed.",
            "official_closures":0,"npc_locked":True}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe),sort_keys=True))
