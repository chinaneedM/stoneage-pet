"""Resolve native field86 initialization on placement and manual pickup.

Original same-image write traces previously recorded zero-to-zero at actor
offset 8396. Exercise nonzero signed seeds to distinguish a reset from an
unchanged initial value. No new original resource is stored.
"""
import argparse
import json
from hashlib import sha256
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture
from tools import pet_recovered25_native_follow_placement as placement
from tools import pet_recovered25_native_pickup_fixture as pickup

SEEDS=(-1,0,17,999,1000,2147483647)


def derive(archive, executable):
    root=Path(__file__).resolve().parents[1]/"evidence/source-screen"
    baseline=root/"recovered25-native-pickup-roster-map-join.json"
    assert sha256(baseline.read_bytes()).hexdigest()=="0c69ce90c9daec4ad58a66fa98cfaad67b8c4dcf4efa60ab9ff3d0b283db47d7"
    raw=(root/"recovered25-native-follow-pickup-roundtrip.json").read_bytes()
    assert sha256(raw).hexdigest()=="e6cf59954b1cfe73bcdc8aedc5d5a63183b3930b581180e0f72cbde68a3c4546"
    prior=json.loads(raw)
    offset=capture.WORK_OFFSET+86*4
    assert offset==8396
    for cycles in prior["cases"].values():
        for cycle in cycles:
            assert [w for w in cycle["placement"]["writes"] if w[:2]==[2,offset]]==[[2,offset,0,0]]
            assert [w for w in cycle["pickup"]["writes"] if w["actor"]==2 and w["offset"]==offset]==[{"actor":2,"offset":offset,"before":0,"after":0}]
    place=placement.derive(archive,executable,post_notice=True,post_getchar=True,post_log=True,return_runner=True)
    collect=pickup.native_pickup(archive,executable,joined=True,post_status=True,post_talk=True,post_log=True,baseline=baseline,return_runner=True)
    addr=placement.POOL+placement.PET*capture.CHAR_STRIDE+offset
    rows=[]
    for mode in ("empty","occupied","empty_failure","occupied_failure"):
        for seed in SEEDS:
            cpu,observed=place(native_object=True,map_mode=mode,notice_return=0,shared_mode=True,initial_slot=4,pet_counter_seed=seed)
            read=lambda:struct.unpack("<i",bytes(cpu.mem_read(addr,4)))[0]
            after=read()
            writes=[w for w in observed["writes"] if w[:2]==[2,offset]]
            success=not mode.endswith("_failure")
            assert observed["native_return"]==int(success),observed
            inverse=None
            if success:
                assert after==0 and writes==[[2,offset,seed,0]],(mode,seed,writes,after)
                assert observed["owner_roster"]==[-1]*5 and observed["owner_follow_work"]==2
                # Deliberate post-placement fixture seed represents accrued
                # count; no claim that these values accrued via actual walks.
                cpu.mem_write(addr,struct.pack("<i",seed))
                inv=collect(shared=cpu,selector=2,notice_return=0,status_return=0)
                assert inv["returned"] and inv["eax"]==1 and not inv["error"],inv
                inv_writes=[w for w in inv["writes"] if w["actor"]==2 and w["offset"]==offset]
                assert read()==0 and inv_writes==[{"actor":2,"offset":offset,"before":seed,"after":0}],inv_writes
                assert inv["roster_after"]==[2,-1,-1,-1,-1] and inv["follower_after"]==inv["pet_object_after"]==-1
                inverse={"controlled_seed":seed,"return":inv["eax"],"counter_after":read(),"writes":inv_writes,
                         "roster_after":inv["roster_after"],"tile_chain":inv["tile_chain"]}
            else:
                assert after==seed and not writes and not observed["character_pool_changed"],observed
                assert observed["owner_roster"]==[-1,-1,-1,-1,2] and observed["owner_follow_work"]==-1
            rows.append({"mode":mode,"seed":seed,"native_placement_return":observed["native_return"],
                         "placement_count_after":after,"placement_count_writes":writes,
                         "roster_after_placement":observed["owner_roster"],"manual_pickup":inverse})
    return {"schema":"stoneage.pet.recovered25.native_follow_count_lifecycle.r1",
            "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
            "work_field":86,"actor_offset":offset,"cases":rows,
            "scope":"Original successful placement and manual pickup field86 reset, failed allocation preserves seed; isolated controlled seeds and existing map/notification seams. Manual pickup count explicitly seeded after placement, not accumulated via native owner walk. No original complete session or official deployment.",
            "official_closures":0,"npc_locked":True}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe),sort_keys=True))
