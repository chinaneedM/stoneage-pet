"""Original direction selection helper used by both follower caller paths.

The points are controlled inputs, not an execution of the caller's target
adjustment or a whole owner move. Screen original pre-call instructions to
prepare the subsequent caller replay. NPC subsystem remains locked.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture
from tools import pet_recovered25_native_follow_placement as placement
from tools.pet_recovered25_native_pickup_boundary import setup, summarize
from tools.pet_recovered25_native_follow_callers import decoded_edges

ROOT=Path(__file__).resolve().parents[1]
HELPER=4773424
SITES=(4612816,4613601)
DELTAS=(-7,-1,0,1,7)
TABLE=((7,0,1),(6,-1,2),(5,4,3))


def derive(archive, executable):
    from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
    from unicorn import x86_const as ux
    raw=(ROOT/"evidence/source-screen/recovered25-native-follow-watch-r2.json").read_bytes()
    assert sha256(raw).hexdigest()=="3adddce5e0dfaa0cba50c27a48d465581cd8df75a0b5e442ff9e27c206c9a60f"
    watch=json.loads(raw)["walk_static"]
    _,take,names,starts,cs=setup(archive,executable)
    assert "NPC_Util_getDirFromTwoPoint" in names[HELPER]
    lo,hi=watch["start"],watch["end"]
    body=take(lo,hi-lo)
    assert sha256(body).hexdigest()==watch["sha256"]
    ops,end,_=decoded_edges(cs,body,lo,set(names))
    assert end==hi
    contexts=[]
    for site in SITES:
        i=next(n for n,x in enumerate(ops) if x.address==site)
        ins=ops[i]
        assert ins.mnemonic=="call" and ins.operands[0].imm==HELPER
        contexts.append({"site":site,"target":HELPER,"preceding":[summarize(x) for x in ops[max(0,i-40):i]],
                         "following":[summarize(x) for x in ops[i+1:i+8]]})
    ends=[min(a for a in section if a>HELPER) for section in starts.values()
          if HELPER in section and any(a>HELPER for a in section)]
    assert len(ends)==1
    hi=ends[0]
    block=take(HELPER,hi-HELPER)
    helper_ops,end,edges=decoded_edges(cs,block,HELPER,set(names))
    assert end==hi
    assert not any(x.mnemonic=="call" for x in helper_ops)
    allowed={x.address for x in helper_ops}
    place=placement.derive(archive,executable,post_notice=True,post_getchar=True,
                           post_log=True,return_runner=True)
    cpu,placed=place(native_object=True,map_mode="empty",notice_return=0,
                     shared_mode=True,initial_slot=4)
    assert placed["native_return"]==1
    stack,pool,stride=placement.STACK,placement.POOL,capture.CHAR_STRIDE
    stop=stack+0x100
    sp=stack+0xC000
    pstart,pend=stack+0xB000,stack+0xB020
    before=bytes(cpu.mem_read(pool,4*stride))
    obj=bytes(cpu.mem_read(placement.OBJECTS,4096))
    cases=[]
    for dx in DELTAS:
        for dy in DELTAS:
            start=(121,122);dest=(start[0]+dx,start[1]+dy)
            cpu.mem_write(pstart,struct.pack("<2i",*start))
            cpu.mem_write(pend,struct.pack("<2i",*dest))
            cpu.mem_write(sp,struct.pack("<3I",stop,pstart,pend))
            cpu.reg_write(ux.UC_X86_REG_ESP,sp)
            cpu.reg_write(ux.UC_X86_REG_EFLAGS,2)
            trace=[]
            def guard(m,a,size,_):
                if a==stop:m.emu_stop();return
                assert a in allowed and len(trace)<200,(hex(a),len(trace))
                trace.append(a)
            def write(m,access,a,size,value,_):
                assert stack<=a and a+size<=stack+0x10000
                assert not (a<pstart+8 and pstart<a+size)
                assert not (a<pend+8 and pend<a+size)
            hooks=(cpu.hook_add(UC_HOOK_CODE,guard),cpu.hook_add(UC_HOOK_MEM_WRITE,write))
            try:cpu.emu_start(HELPER,stop,count=500)
            finally:
                for hook in hooks:cpu.hook_del(hook)
            assert cpu.reg_read(ux.UC_X86_REG_EIP)==stop and cpu.reg_read(ux.UC_X86_REG_ESP)==sp+4
            actual=struct.unpack("<i",struct.pack("<I",cpu.reg_read(ux.UC_X86_REG_EAX)))[0]
            expected=TABLE[(dy>0)-(dy<0)+1][(dx>0)-(dx<0)+1]
            assert actual==expected,(dx,dy,actual,expected)
            assert struct.unpack("<2i",cpu.mem_read(pstart,8))==start
            assert struct.unpack("<2i",cpu.mem_read(pend,8))==dest
            assert bytes(cpu.mem_read(pool,4*stride))==before
            assert bytes(cpu.mem_read(placement.OBJECTS,4096))==obj
            cases.append({"start":start,"target":dest,"delta":[dx,dy],"return":actual,"trace":trace})
    return {"schema":"stoneage.pet.recovered25.native_follow_direction.r1",
            "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
            "helper":{"start":HELPER,"end":hi,"names":sorted(names[HELPER]),"sha256":sha256(block).hexdigest()},
            "caller_contexts":contexts,"cases":cases,"scope":"Actual original two-point direction helper, both original caller edges authenticated, controlled points. Caller target adjustment, owner walking, and actual follow movement are not executed here.",
            "official_closures":0,"npc_locked":True}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe),sort_keys=True))
