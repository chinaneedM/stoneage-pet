"""Locate original warp follower path in the authenticated recovered25 image.

A pinned descendant has player-only recursive warp with the same destination.
This screen tests for the actual original call edge and identifies the
field116 getter context, actor checks, incoming ABI and map relocation edges.
It does not execute or claim the original warp. No NPC restoration.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path

from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_native_pickup_boundary import setup,summarize
from tools.pet_recovered25_native_follow_callers import decoded_edges

DESCENDANT={"repo":"gavinlinasd/StoneAge","commit":"1f90cb6cb57c1df70f39cde77a5a8ccd98b66c56",
            "path":"gmsv/src/char/char.c","blob":"fcc14db98511e5e0f62e05dec74ce55c6838acfb",
            "function_lines":[4594,4695],"follower_lines":[4676,4681],
            "hypothesis":"player reads follow index, requires >-1 and valid actor, recursively warps follower to identical floor/x/y"}

def derive(archive,exe):
    from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_REG_EBP
    _,take,names,starts,cs=setup(archive,exe)
    targets=[a for a,ns in names.items() if "CHAR_warpToSpecificPoint" in ns]
    assert len(targets)==1,targets
    lo=targets[0]
    ends=[min(a for a in section if a>lo) for section in starts.values()
          if lo in section and any(a>lo for a in section)]
    assert len(ends)==1 and 0<ends[0]-lo<=0x10000,ends
    hi=ends[0];raw=take(lo,hi-lo)
    ops,end,edges=decoded_edges(cs,raw,lo,set(names))
    assert end==hi
    by_site={o.address:n for n,o in enumerate(ops)}
    def context(site,before=24,after=8):
        n=by_site[site]
        return [summarize(o) for o in ops[max(0,n-before):n+after+1]]
    for e in edges:e["symbols"]=sorted(names[e["target"]])
    direct=[e for e in edges if e["kind"]=="call"]
    recursive=[e for e in direct if e["target"]==lo]
    work116=[]
    for e in direct:
        if "CHAR_getWorkInt" not in e["symbols"]:continue
        n=by_site[e["site"]]
        if any(o.type==X86_OP_IMM and o.imm==116
               for i in ops[max(0,n-16):n] for o in i.operands):
            work116.append({"edge":e,"context":context(e["site"])})
    selected={"CHAR_CHECKINDEX","MAP_objmove","MAP_IsValidCoordinate","CHAR_getInt",
              "CHAR_setInt","CHAR_setWorkInt","CHAR_getWorkInt","CHAR_pickupFollowPet",
              "OBJECT_setFloor","OBJECT_setX","OBJECT_setY"}
    key_edges=[e for e in direct if selected.intersection(e["symbols"])]
    recursive_context=[]
    for e in recursive:
        # Capture a bounded but complete candidate sequence from nearest
        # preceding field116 getter when present. No CFG dominance inferred.
        earlier=[x["edge"]["site"] for x in work116 if x["edge"]["site"]<e["site"]]
        n=by_site[e["site"]]
        start=by_site[max(earlier)]-16 if earlier else n-48
        recursive_context.append({"edge":e,"nearest_preceding_field116_candidate":max(earlier) if earlier else None,
              "instructions":[summarize(o) for o in ops[max(0,start):n+9]]})
    frame=[{"site":o.address,"displacement":p.mem.disp,"width":p.size} for o in ops
           for p in o.operands if p.type==X86_OP_MEM and p.mem.base==X86_REG_EBP and not p.mem.index and p.mem.disp>=8]
    return {"schema":"stoneage.pet.recovered25.native_follow_warp_static.r1",
            "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
            "descendant":DESCENDANT,"window":{"start":lo,"end":hi,"sha256":sha256(raw).hexdigest(),
                 "instruction_count":len(ops),"symbol_aliases":sorted(names[lo])},
            "recursive_calls":recursive_context,"field116_getter_candidates":work116,
            "key_edges":key_edges,"direct_calls":direct,"frame_references":frame,
            "map_move_contexts":[context(e["site"],35,10) for e in direct if "MAP_objmove" in e["symbols"]],
            "scope":"Authenticated original COFF-bounded static decode; field116 is a candidate from preceding immediate, not yet proven runtime argument. Recursive edge presence or absence recorded; no original warp execution, no coordinate or actor control-flow proof.",
            "official_closures":0,"npc_locked":True}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True);p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe),sort_keys=True))
