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
    # Failure/retry uses a fresh machine per case, but the failed operation,
    # retry and pickup must execute in the same machine without reseeding.
    retry_cases={}
    for mode in ("empty","occupied"):
        cpu=None;initial=[];retry_before=[];row={}
        try:
            cpu,fail=place(native_object=True,map_mode=mode+"_failure",notice_return=0,
                           shared_mode=True,initial_slot=4,observer=lambda m:initial.append(snapshot(m)) or initial[-1])
            after_failure=snapshot(cpu)
            row.update(before=initial[0],failure=fail,after_failure=after_failure)
            machine=cpu
            cpu,success=place(native_object=True,map_mode=mode,notice_return=0,shared=cpu,
                              shared_mode=True,observer=lambda m:retry_before.append(snapshot(m)) or retry_before[-1])
            placed=snapshot(cpu)
            row.update(retry_before=retry_before[0],placement=success,placed=placed,actual_shared_machine=(machine is cpu))
            assert success["native_return"]==1,(success["stopped_before"],success["next_dependencies"])
            inverse=collect(shared=cpu,selector=-1,notice_return=0,status_return=0)
            row.update(pickup=inverse,restored=snapshot(cpu))
        except Exception as exc:
            row.update(error=type(exc).__name__+": "+str(exc),traceback=traceback.format_exc(),
                       state=snapshot(cpu) if cpu is not None else None)
        retry_cases[mode]=row
    def failure_preserved(c):
        if not all(k in c for k in ("before","failure","after_failure")):return False
        b,f,a=c["before"],c["failure"],c["after_failure"]
        return (f["native_return"]==0 and f["native_map_returns"]==[-1]
                and f["controlled_dependencies"].get("allocateMemory")==1
                and not f["character_pool_changed"] and not f["writes"]
                and not f["allocated_objects"] and not f["controlled_first_notification"]
                and not f["controlled_logs"] and not f["controlled_tail_fd_calls"]
                and not f["controlled_tail_ks_calls"]
                and b["cursor"]==1 and a["cursor"]==3
                and {k:v for k,v in b.items() if k!="cursor"}=={k:v for k,v in a.items() if k!="cursor"}
                and b["roster"]==[-1,-1,-1,-1,2] and b["follow"]==b["pet_object"]==-1)
    def retry_restored(c,mode):
        if "error" in c:return False
        return (failure_preserved(c) and c["after_failure"]==c["retry_before"]
                and c["placed"]["pet_object"]==3 and c["placed"]["cursor"]==0
                and valid({**c,"before":c["retry_before"]},mode,0))
    gates={"allocation_failure_preserves_owned_pet":all(failure_preserved(c) for c in retry_cases.values()),
           "allocation_failure_same_machine_retry_and_pickup":all(retry_restored(c,m) for m,c in retry_cases.items()),
           "slot_zero_notification_pair":all(len(v)==2 and all("error" not in c for c in v)
               and not v[0]["placement"]["controlled_tail_fd_calls"] and not v[0]["placement"]["controlled_tail_ks_calls"]
               and len(v[1]["placement"]["controlled_tail_fd_calls"])==len(v[1]["placement"]["controlled_tail_ks_calls"])==1
               for v in cases.values()),
           "eight_actual_shared_state_cycles":all(len(v)==2 and all(valid(c,k.split("_")[0],i) for i,c in enumerate(v)) for k,v in cases.items()),
           "no_machine_reset_between_operations":all(len(v)==2 and all(c.get("actual_shared_machine") is True for c in v) and v[1]["before"]==v[0]["restored"] for v in cases.values())}
    return {"schema":"stoneage.pet.recovered25.native_follow_pickup_roundtrip.r1","archive_sha256":capture.ARCHIVE_SHA,
            "executable_sha256":capture.EXE_SHA,"cases":cases,"allocation_retry_cases":retry_cases,"gates":gates,"notifications_logging_allocator_controlled":True,
            "live_world_executed":False,"official_closures":0,"npc_locked":True}
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--archive",type=Path,required=True);p.add_argument("--exe",type=Path,required=True);p.add_argument("--derived",type=Path,required=True)
    a=p.parse_args();r=derive(a.archive,a.exe,a.derived);print(json.dumps(r,sort_keys=True),flush=True);assert all(r["gates"].values()),r["gates"]
