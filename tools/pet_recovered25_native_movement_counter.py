"""Original post-walk counter tail on a native-placed follower.

The caller entry is the post-successful-walk tail, not full CHAR_walkcall.
Get/set helpers and the pickup body are original; map/notification adapters
are inherited from the accepted placement and pickup fixtures.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture
from tools import pet_recovered25_native_follow_placement as placement
from tools import pet_recovered25_native_pickup_fixture as pickup

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "evidence/source-screen/recovered25-native-follow-watch-r2.json"
BASE_SHA = "3adddce5e0dfaa0cba50c27a48d465581cd8df75a0b5e442ff9e27c206c9a60f"
PATHS = (
    (4612856, 4612257, 4613021, 4613026, "edi"),
    (4613830, 4613637, 4613995, 4614000, "esi"),
)
SEEDS = (-1, 0, 998, 999, 1000, 1001, 2147483647)
HELPERS = {"CHAR_getWorkInt", "CHAR_setWorkInt", "CHAR_CHECKINDEX", "CHAR_getCharPointer"}


def observe(archive, executable):
    from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE
    from unicorn.x86_const import (UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_EDI,
        UC_X86_REG_ESI, UC_X86_REG_ESP, UC_X86_REG_EIP, UC_X86_REG_EFLAGS)
    from tools.pet_recovered25_native_pickup_boundary import setup, PICKUP
    from tools.pet_recovered25_native_follow_callers import decoded_edges

    data = BASE.read_bytes()
    if sha256(data).hexdigest() != BASE_SHA:
        raise ValueError("Accepted walk window report changed")
    prior = json.loads(data)["walk_static"]
    _, take, names, starts, cs = setup(archive, executable)
    lo, hi = prior["start"], prior["end"]
    body = take(lo, hi-lo)
    assert sha256(body).hexdigest() == prior["sha256"]
    ops, end, _ = decoded_edges(cs, body, lo, set(names))
    assert end == hi
    by_address = {i.address:i for i in ops}
    windows = {}
    edges = {}
    for addresses in starts.values():
        ordered = sorted(addresses)
        for a,b in zip(ordered,ordered[1:]):
            if not names[a] & HELPERS:
                continue
            block = take(a,b-a)
            ins, end, calls = decoded_edges(cs,block,a,set(names))
            assert end == b
            windows[a] = {"end":b,"names":sorted(names[a]),"sha256":sha256(block).hexdigest()}
            for call in calls:
                if call["kind"]=="call":
                    edges[call["target"],call["site"]+5]=names[call["target"]]
    assert 4382144 in windows and 4382256 in windows
    place = placement.derive(archive, executable, post_notice=True, post_getchar=True,
                             post_log=True, return_runner=True)
    collect = pickup.native_pickup(archive, executable, joined=True, post_status=True,
        post_talk=True, post_log=True, baseline=ROOT/"evidence/source-screen/recovered25-native-pickup-roster-map-join.json",
        return_runner=True)
    stride, work = capture.CHAR_STRIDE,capture.WORK_OFFSET
    pet = placement.POOL+placement.PET*stride
    owner = placement.POOL+placement.OWNER*stride
    counter = pet+work+86*4
    stack = placement.STACK
    outcomes=[]
    for start,skip,callsite,resume,owner_register in PATHS:
        assert by_address[callsite].mnemonic=="call"
        assert by_address[resume].mnemonic=="jmp"
        assert int(by_address[resume].op_str,16)==skip
        for seed in SEEDS:
            cpu,placed=place(native_object=True,map_mode="empty",notice_return=0,
                              shared_mode=True,initial_slot=4)
            assert placed["native_return"]==1 and placed["owner_follow_work"]==placement.PET
            def get(a,n=1):
                return struct.unpack("<"+"i"*n,cpu.mem_read(a,n*4))
            def put(a,*v):
                cpu.mem_write(a,struct.pack("<"+"i"*len(v),*v))
            def state():
                return {"counter":get(counter)[0],"follow":get(owner+work+116*4)[0],
                        "roster":list(get(owner+placement.ROSTER,5)),
                        "pet_object":get(pet+work+70*4)[0]}
            put(counter,seed)
            sp=stack+0xD000
            cpu.reg_write(UC_X86_REG_ESP,sp)
            cpu.reg_write(UC_X86_REG_EBX,placement.PET)
            cpu.reg_write(UC_X86_REG_EDI,placement.OWNER if owner_register=="edi" else 0)
            cpu.reg_write(UC_X86_REG_ESI,placement.OWNER if owner_register=="esi" else 0)
            cpu.reg_write(UC_X86_REG_EFLAGS,2)
            before=state()
            calls=[];writes=[];requests=[];stops=[];controlled=[]
            def dispatch(machine,a,size,_):
                if a==skip:
                    machine.emu_stop();return
                if a==PICKUP[0]:
                    cur=machine.reg_read(UC_X86_REG_ESP)
                    ret,actor,target=get(cur,3)
                    assert (ret,actor,target)==(resume,placement.OWNER,placement.PET)
                    requests.append({"return_site":ret,"args":[actor,target]})
                    machine.emu_stop();return
                if start<=a<resume+5 and a in by_address:
                    return
                if any(k<=a and a+size<=v["end"] for k,v in windows.items()):
                    if a in windows:
                        cur=machine.reg_read(UC_X86_REG_ESP)
                        calls.append({"address":a,"names":windows[a]["names"],"return_site":get(cur)[0]})
                    return
                cur=machine.reg_read(UC_X86_REG_ESP)
                ret=get(cur)[0]
                aliases=edges.get((a,ret),set())
                if "getreent" in aliases: value=stack+0x200
                elif "fprintf" in aliases: value=0
                else:
                    stops.append({"address":a,"return_site":ret,"names":sorted(aliases or names.get(a,()))})
                    machine.emu_stop();return
                controlled.append({"address":a,"names":sorted(aliases),"return_site":ret})
                machine.reg_write(UC_X86_REG_EAX,value)
                machine.reg_write(UC_X86_REG_ESP,cur+4)
                machine.reg_write(UC_X86_REG_EIP,ret)
            def write(machine,access,a,size,value,_):
                if stack<=a and a+size<=stack+0x10000:return
                if a!=counter or size!=4:
                    raise ValueError(f"Unexpected counter-tail write {a:#x}/{size}")
                after=struct.unpack("<i",struct.pack("<I",value&0xffffffff))[0]
                writes.append({"before":get(a)[0],"after":after})
            def execute(entry):
                hooks=(cpu.hook_add(UC_HOOK_CODE,dispatch),cpu.hook_add(UC_HOOK_MEM_WRITE,write))
                try: cpu.emu_start(entry,skip,count=30000)
                finally:
                    for h in hooks: cpu.hook_del(h)
            execute(start)
            increment=((seed+1+2**31)%2**32)-2**31
            exceeds=increment>1000
            assert not stops
            assert writes==[{"before":seed,"after":increment}]+([{"before":increment,"after":0}] if exceeds else [])
            assert bool(requests)==exceeds
            at_boundary=state()
            inverse=None
            if exceeds:
                assert cpu.reg_read(UC_X86_REG_EIP)==PICKUP[0] and at_boundary["counter"]==0
                context=cpu.context_save()
                stack_snapshot=bytes(cpu.mem_read(stack,0x10000))
                cur=cpu.reg_read(UC_X86_REG_ESP)
                inverse=collect(shared=cpu,selector=placement.PET,notice_return=0,status_return=0)
                assert inverse["returned"] and inverse["eax"]==1 and not (inverse["stops"] or inverse["error"])
                cpu.context_restore(context)
                cpu.mem_write(stack,stack_snapshot)
                cpu.reg_write(UC_X86_REG_EAX,inverse["eax"]&0xffffffff)
                cpu.reg_write(UC_X86_REG_ESP,cur+4)
                cpu.reg_write(UC_X86_REG_EIP,resume)
                execute(resume)
            assert cpu.reg_read(UC_X86_REG_EIP)==skip and not stops
            after=state()
            if exceeds:
                assert after["follow"]==-1 and placement.PET in after["roster"]
                assert inverse["tile_chain"]==[] and inverse["object_type_after"]==0
                assert inverse["unrelated_records_unchanged"] and inverse["unrelated_map_unchanged"]
            else:
                assert after==dict(before,counter=increment)
            outcomes.append({"start":start,"exit":skip,"seed":seed,"before":before,
                "writes":writes,"calls":calls,"controlled":controlled,"requests":requests,
                "at_boundary":at_boundary,"native_pickup":inverse,"after":after})
    return {"schema":"stoneage.pet.recovered25.native_movement_counter.r1",
        "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
        "walk_window_sha256":prior["sha256"],"helper_windows":windows,"cases":outcomes,
        "scope":"Original post-successful-walk tail with controlled entry/registers/counter seed on native-placed pet; original getter/setter and native pickup executed. Full movement success/failure, stale owner trigger, logout and actual persistence not executed.",
        "official_closures":0,"npc_locked":True}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(observe(a.archive,a.exe),sort_keys=True))
