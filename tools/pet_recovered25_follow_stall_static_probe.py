"""Focused raw map/mapset differential for the archived 103-step follower stall.

No encounter planning, battle replay, full runtime boot, new movement policy,
or original executable collision proof. Archive bytes verified by workflow.
"""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

from tools.pet_recovered25_follow_session import follow_step_target
from tools.stoneage_singleplayer_domain import MapPosition
from tools.stoneage_server_static_map import parse_ls2map, parse_mapset_collision_profile
from tools.stoneage_map_collision_model import ordinary_step_allowed, static_point_walkable

ROOT=Path(__file__).resolve().parents[1]
REPORT=ROOT/"evidence/source-screen/recovered25-source-map-continuous-follow-r1.json"

def derive(root):
    raw=REPORT.read_bytes()
    assert sha256(raw).hexdigest()=="11347b5264f0bfb0792bc877886707bdfbe52e29af0bb72539ff78e18af6a56e"
    rows=json.loads(raw)["steps"]
    blocked=[r for r in rows if r["status"]=="follower_blocked"]
    assert len(blocked)==103 and all(r["pet"]==[1000,97,46] for r in blocked)
    source=[]
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        with p.open("rb") as f:
            header=f.read(8)
        if header!=b"LS2MAP"+(1000).to_bytes(2,"big"):
            continue
        source.append(parse_ls2map(p.read_bytes()))
    assert source and len({p.payload_sha256 for p in source})==1
    m=source[0]
    mapset=parse_mapset_collision_profile((root/"mapset.txt").read_bytes())
    cmap,profile=m.collision_map(),mapset.collision_profile_for(m)
    origin=MapPosition(1000,97,46)
    def xyz(p): return [p.floor_id,p.x,p.y]
    def cell(p):
        v=cmap.cell_at(p)
        t,o=profile.meta(v.tile_image_id),profile.meta(v.object_image_id)
        result=static_point_walkable(tile=t,object_part=o)
        return {"position":xyz(p),"tile":t.image_id,"object":o.image_id,
                "tile_walkable":t.walkable,"object_walkable":o.walkable,
                "tile_height":t.have_height,"object_height":o.have_height,
                "point_allowed":result.allowed,"point_reason":result.reason}
    neighbours=[]
    for dy in (-1,0,1):
        for dx in (-1,0,1):
            p=MapPosition(1000,origin.x+dx,origin.y+dy)
            record=cell(p)
            if dx or dy:
                decision=ordinary_step_allowed(cmap,profile,origin=origin,destination=p)
                record.update(step_allowed=decision.allowed,step_reason=decision.reason)
            neighbours.append(record)
    counts=Counter()
    targets=Counter()
    unexplained=[]
    for r in blocked:
        target=follow_step_target(origin,MapPosition(*r["owner"]))
        assert target is not None
        decision=ordinary_step_allowed(cmap,profile,origin=origin,destination=target)
        counts[decision.reason or "allowed"]+=1
        targets[str(xyz(target))]+=1
        if decision.allowed: unexplained.append(r["index"])
    assert sum(counts.values())==103
    return {"schema":"stoneage.pet.recovered25.follow_stall_static_probe.r1",
            "route_report_sha256":sha256(raw).hexdigest(),"floor":1000,
            "map_sha256":m.payload_sha256,"mapset_sha256":mapset.payload_sha256,
            "identical_map_copies":len(source),"dimensions":[m.width,m.height],
            "origin":xyz(origin),"cells":neighbours,"target_counts":dict(targets),
            "static_reason_counts":dict(counts),"unexplained_indices":unexplained,
            "all_blocked_explained_by_static_model":not unexplained,
            "dynamic_occupancy_executed":False,"native_collision_executed":False,
            "official_closures":0,"npc_locked":True}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--server-map-root",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.server_map_root),sort_keys=True))
