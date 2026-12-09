"""Original logout save preparation with qualified actor helpers; no save body."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture
from tools import pet_recovered25_native_follow_placement as placement
from tools import pet_recovered25_native_pickup_fixture as pickup
from tools.pet_recovered25_native_pickup_boundary import setup
from tools.pet_recovered25_native_follow_callers import decoded_edges
from tools.pet_recovered25_native_logout_pickup import WINDOW, BASELINE
from tools.pet_recovered25_native_logout_save_guard import AFTER_LEAVE, NOTIFY, SAVE_CONNECT, SAVE

ROOT = Path(__file__).resolve().parents[1]
GUARD = ROOT / "evidence/source-screen/recovered25-native-logout-save-guard-r1.json"
HELPERS = {"CHAR_CHECKINDEX", "CHAR_getCharPointer"}
CASES = ((0,1,0), (0,-1,0), (1,1,0), (1,1,1), (-1,1,0), (1,-1,0), (1,4,0), (1,3,0))


def derive(archive, executable):
    from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE
    from unicorn import x86_const as ux
    from capstone.x86_const import X86_OP_IMM
    data=GUARD.read_bytes()
    assert sha256(data).hexdigest()=="73cfd0a60a8c49e9b5238f5eda7d36da5ed8118d1de5ab123fec2d33bcf40d12"
    prior=json.loads(data)
    _,take,names,starts,cs=setup(archive,executable)
    lo,hi,digest=WINDOW
    body=take(lo,hi-lo)
    assert sha256(body).hexdigest()==digest==prior["window_sha256"]
    ops,end,edges=decoded_edges(cs,body,lo,set(names))
    assert end==hi
    by={i.address:i for i in ops}
    windows, helper_edges={}, {}
    for addresses in starts.values():
        ordered=sorted(addresses)
        for a,b in zip(ordered,ordered[1:]):
            if not names[a]&HELPERS:
                continue
            raw=take(a,b-a)
            _,last,es=decoded_edges(cs,raw,a,set(names))
            assert last==b
            windows[a]={"end":b,"names":sorted(names[a]),"sha256":sha256(raw).hexdigest()}
            for e in es:
                if e["kind"]=="call":
                    helper_edges[e["target"],e["site"]+5]=names[e["target"]]
    caller_edges={(e["target"],e["site"]+5): (e["site"],names[e["target"]])
                  for e in edges if e["kind"]=="call"}
    place=placement.derive(archive,executable,post_notice=True,post_getchar=True,
                           post_log=True,return_runner=True)
    collect=pickup.native_pickup(archive,executable,joined=True,post_status=True,
                                post_talk=True,post_log=True,baseline=BASELINE,return_runner=True)
    stack,pool,stride=placement.STACK,placement.POOL,capture.CHAR_STRIDE
    owner=pool+placement.OWNER*stride
    outcomes=[]
    for flag,index,save_return in CASES:
        cpu,placed=place(native_object=True,map_mode="empty",notice_return=0,
                         shared_mode=True,initial_slot=4)
        assert placed["native_return"]==1
        restored=collect(shared=cpu,selector=-1,notice_return=0,status_return=0)
        assert restored["returned"] and restored["eax"]==1
        assert restored["follower_after"]==-1 and restored["roster_after"]==[2,-1,-1,-1,-1]
        def get(a,n=1):
            return struct.unpack("<"+"i"*n,cpu.mem_read(a,n*4))
        def put(a,*v):
            cpu.mem_write(a,struct.pack("<"+"i"*len(v),*v))
        # Placement deliberately seeds actor 3 as an active sentinel. Only
        # the inactive-index case changes that controlled fixture input.
        assert get(pool+3*stride)[0]==1
        if index==3:
            put(pool+3*stride,0)
        assert get(pool+3*stride)[0]==int(index!=3)
        before=bytes(cpu.mem_read(pool,4*stride))
        sp,bp=stack+0xD000,stack+0xE000
        put(bp-104,1);put(bp+16,7);put(bp+20,flag)
        cpu.reg_write(ux.UC_X86_REG_ESP,sp)
        cpu.reg_write(ux.UC_X86_REG_EBP,bp)
        cpu.reg_write(ux.UC_X86_REG_EFLAGS,2)
        trace,controlled,checks,requests,notification=[],[],[],[],[]
        def return_control(machine,cur,ret,value):
            machine.reg_write(ux.UC_X86_REG_EAX,value&0xffffffff)
            machine.reg_write(ux.UC_X86_REG_ESP,cur+4)
            machine.reg_write(ux.UC_X86_REG_EIP,ret)
        def dispatch(machine,a,size,_):
            if a==NOTIFY:
                notification.append(list(get(machine.reg_read(ux.UC_X86_REG_ESP),2)))
                machine.emu_stop()
                return
            if a in by and (AFTER_LEAVE<=a<NOTIFY or 4467985<=a<=4468071):
                trace.append(a)
                return
            cur=machine.reg_read(ux.UC_X86_REG_ESP)
            assert stack<=cur<=stack+0x10000-16
            ret=get(cur)[0]
            caller=caller_edges.get((a,ret))
            if caller and caller[0]==SAVE_CONNECT:
                assert get(cur+4)[0]==7
                controlled.append({"site":caller[0],"return":index})
                return_control(machine,cur,ret,index)
                return
            if caller and caller[0]==SAVE:
                args=list(get(cur+4,3))
                requests.append(args)
                assert args==[7,owner,1]
                controlled.append({"site":SAVE,"return":save_return})
                return_control(machine,cur,ret,save_return)
                return
            if any(k<=a and a+size<=v["end"] for k,v in windows.items()):
                if a in windows and caller:
                    checks.append({"site":caller[0],"names":windows[a]["names"]})
                return
            aliases=helper_edges.get((a,ret),set())
            if "getreent" in aliases:
                value=stack+0x200
            elif "fprintf" in aliases:
                value=0
            else:
                raise ValueError(f"Unqualified save caller dependency {a:#x}, return {ret:#x}")
            controlled.append({"helper":sorted(aliases),"return":value})
            return_control(machine,cur,ret,value)
        def write(machine,access,a,size,value,_):
            if not (stack<=a and a+size<=stack+0x10000):
                raise ValueError(f"Unexpected save-preparation write {a:#x}/{size}")
        hooks=(cpu.hook_add(UC_HOOK_CODE,dispatch),cpu.hook_add(UC_HOOK_MEM_WRITE,write))
        try:
            cpu.emu_start(AFTER_LEAVE,hi,count=30000)
        finally:
            for h in hooks:cpu.hook_del(h)
        assert cpu.reg_read(ux.UC_X86_REG_EIP)==NOTIFY
        assert notification==[[1,0]]
        valid=flag!=0 and index==1
        assert bool(requests)==valid
        assert [c["site"] for c in checks]==([] if flag==0 else [4468018,4468034] if valid else [4468018])
        assert before==bytes(cpu.mem_read(pool,4*stride))
        outcomes.append({"save_flag":flag,"connection_index":index,"controlled_save_return":save_return,
            "native_checks":checks,"controlled":controlled,"save_requests":requests,
            "notification_args":notification[0],"caller_trace":trace,"roster":restored["roster_after"],
            "actor_pool_unchanged":True})
    return {"schema":"stoneage.pet.recovered25.native_logout_save_request.r1",
        "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
        "window_sha256":digest,"helper_windows":windows,"cases":outcomes,
        "scope":"Native placement and pickup followed by controlled re-entry at original post-leave-time block. Fourth stack argument is read by original caller. Connection lookup and save return controlled; native actor validation/pointer helpers and notification rejoin executed. Intervening logout code, actual save body, notification and cleanup not executed.",
        "official_closures":0,"npc_locked":True}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe),sort_keys=True))
