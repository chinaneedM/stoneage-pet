"""Execute original forward and inverse functions repeatedly in ONE Unicorn machine.
The only external effects are already bounded fixture adapters. No state copying
or reseeding between operations; synthetic initial records only.
"""
import argparse
import json
from pathlib import Path
from hashlib import sha256
import struct
import traceback

from tools import stoneage_capture_roster_source as capture
from tools import pet_recovered25_native_follow_placement as forward
from tools import pet_recovered25_native_pickup_fixture as pickup
from tools import pet_recovered25_native_map_link_fixture as mf

def derive(archive, executable, derived):
    for name,digest in (("pet-native-follow-post-log.json","e836725529d8d87d418e8e67ee0e447f986ff28af3a2aacafc06ec8e487d81cb"),
                        ("pet-native-pickup-post-log.json","f8ead26230aca3c1ada24049225fe0c64b814d12c326690dc8d1fd51db274e47")):
        assert sha256((derived/name).read_bytes()).hexdigest()==digest
    place=forward.derive(archive,executable,post_notice=True,post_getchar=True,post_log=True,return_runner=True)
    collect=pickup.native_pickup(archive,executable,joined=True,post_status=True,post_talk=True,post_log=True,
                                 baseline=derived/"pet-native-pickup-roster-map-join.json",return_runner=True)
    stride,work,strings=capture.CHAR_STRIDE,capture.WORK_OFFSET,capture.STRINGS_OFFSET
    tile=mf.TILES+4*(122*mf.WIDTH+121)
    def snapshot(cpu):
        def get(addr,n=1):return list(struct.unpack("<"+"i"*n,cpu.mem_read(addr,4*n)))
        owner=forward.POOL+stride;pet=forward.POOL+2*stride
        node=get(tile)[0];chain=[];seen=set()
        while node:
            assert node in (mf.OLD,mf.NEW) and node not in seen
            seen.add(node);obj,node=get(node,2);chain.append(obj)
        return {"roster":get(owner+forward.ROSTER,5),"follow":get(owner+work+0x74*4)[0],
                "pet_object":get(pet+work+0x46*4)[0],"flags":[get(forward.OBJECTS+i*forward.OBJECT_STRIDE)[0] for i in range(4)],
                "cursor":get(forward.OBJECT_CURSOR)[0],"tile":chain,
                "serial":bytes(cpu.mem_read(pet+strings+384,64)).split(b"\0",1)[0].hex(),
                "counter":get(0x5ab4e0)[0],
                "identity":[bytes(cpu.mem_read(a+strings+64*f,64)).split(b"\0",1)[0].hex() for a,f in ((owner,0),(owner,2),(pet,3),(pet,4))],
                "unrelated_actor_sha":sha256(bytes(cpu.mem_read(forward.POOL+3*stride,stride))).hexdigest(),
                "other_tiles_sha":sha256(bytes(cpu.mem_read(mf.TILES,tile-mf.TILES))+bytes(cpu.mem_read(tile+4,mf.TILE_BYTES-(tile-mf.TILES)-4))).hexdigest()}
    cases={}
    for mode in ("empty","occupied"):
        for status in (0,1):
            cpu=None;cycles=[];key=f"{mode}_{status}"
            for i in range(2):
                before=snapshot(cpu) if cpu is not None else None
                old=cpu;out=None;placed=None;phase="placement";initial=[]
                def observe(machine):
                    v=snapshot(machine);initial.append(v);return v
                try:
                    cpu,out=place(native_object=True,map_mode=mode,notice_return=status,shared=cpu,shared_mode=True,initial_slot=4,observer=observe)
                    assert old is None or old is cpu
                    placed=snapshot(cpu)
                    phase="placement_return"
                    assert out["native_return"]==1, (out["stopped_before"],out["next_dependencies"])
                    phase="pickup"
                    inverse=collect(shared=cpu,selector=2 if i==0 else -1,notice_return=status,status_return=status)
                    restored=snapshot(cpu)
                    cycles.append({"before":initial[0],"placement":out,"placed":placed,"pickup":inverse,"restored":restored,
                                   "actual_shared_machine":True})
                except Exception as e:
                    cycles.append({"error":type(e).__name__+": "+str(e),"phase":phase,
                                   "traceback":traceback.format_exc(),"before":initial[0] if initial else before,
                                   "placement":out,"placed":placed,"state":snapshot(cpu) if cpu is not None else None})
                    break
            cases[key]=cycles
    def valid(c,mode,i):
        if "error" in c:return False
        p,q=c["placed"],c["restored"];obj=p["pet_object"]
        expected=[1] if mode=="occupied" else []
        return (c["placement"]["native_return"]==1 and c["pickup"]["returned"] and c["pickup"]["eax"]==1
                and p["roster"]==[-1]*5 and p["follow"]==2 and p["tile"]==expected+[obj]
                and obj!=1 and p["flags"][obj]!=0 and q["flags"][obj]==0
                and q["roster"]==[2,-1,-1,-1,-1] and q["follow"]==q["pet_object"]==-1 and q["tile"]==expected
                and p["serial"]==q["serial"]==b"123456789i240".hex() and p["counter"]==q["counter"]==41
                and p["identity"]==q["identity"] and p["unrelated_actor_sha"]==q["unrelated_actor_sha"]
                and p["other_tiles_sha"]==q["other_tiles_sha"]
                and all(c["pickup"][k] for k in ("unrelated_records_unchanged","unrelated_map_unchanged","unrelated_node_bytes_unchanged","map_records_unchanged","unrelated_object_bytes_unchanged"))
                and c["placement"]["active_roster_slot"]==(4 if i==0 else 0)
                and c["actual_shared_machine"] and c["before"]["serial"]==q["serial"] and c["before"]["identity"]==q["identity"]
                and c["before"]["unrelated_actor_sha"]==q["unrelated_actor_sha"] and c["before"]["other_tiles_sha"]==q["other_tiles_sha"])
    gates={"eight_actual_shared_state_cycles":all(len(v)==2 and all(valid(c,k.split("_")[0],i) for i,c in enumerate(v)) for k,v in cases.items()),
           "no_machine_reset_between_operations":all(len(v)==2 and all(c.get("actual_shared_machine") is True for c in v) and v[1]["before"]==v[0]["restored"] for v in cases.values())}
    return {"schema":"stoneage.pet.recovered25.native_follow_pickup_roundtrip.r1","archive_sha256":capture.ARCHIVE_SHA,
            "executable_sha256":capture.EXE_SHA,"cases":cases,"gates":gates,"notifications_logging_allocator_controlled":True,
            "live_world_executed":False,"official_closures":0,"npc_locked":True}
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--archive",type=Path,required=True);p.add_argument("--exe",type=Path,required=True);p.add_argument("--derived",type=Path,required=True)
    a=p.parse_args();r=derive(a.archive,a.exe,a.derived);print(json.dumps(r,sort_keys=True),flush=True);assert all(r["gates"].values()),r["gates"]
