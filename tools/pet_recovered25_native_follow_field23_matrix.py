"""Discriminate source owner integer 23 from the selected target slot.

A fresh independent fixture per case; original function body and admitted
helpers execute. Initial field and roster slot independently varied. The
field name is deliberately not inferred from the numeric index.
"""
import argparse
import json
from pathlib import Path
from hashlib import sha256
import traceback

from tools import stoneage_capture_roster_source as capture
from tools import pet_recovered25_native_follow_placement as forward


def derive(archive, executable, derived):
    assert sha256((derived/"pet-native-follow-post-log.json").read_bytes()).hexdigest()=="e836725529d8d87d418e8e67ee0e447f986ff28af3a2aacafc06ec8e487d81cb"
    assert sha256((derived/"pet-native-follow-pickup-roundtrip.json").read_bytes()).hexdigest()=="e6cf59954b1cfe73bcdc8aedc5d5a63183b3930b581180e0f72cbde68a3c4546"
    place=forward.derive(archive,executable,post_notice=True,post_getchar=True,
                         post_log=True,return_runner=True)
    cases={}
    for mode in ("empty","empty_failure"):
        for slot in range(5):
            for seed in range(-1,5):
                key=f"{mode}:slot{slot}:field{seed}"
                try:
                    _,r=place(native_object=True,map_mode=mode,notice_return=0,
                              shared_mode=True,initial_slot=slot,owner_field23_seed=seed)
                    cases[key]={"slot":slot,"seed":seed,"mode":mode,**r}
                except Exception as e:
                    cases[key]={"slot":slot,"seed":seed,"mode":mode,
                        "error":type(e).__name__+": "+str(e),"traceback":traceback.format_exc()}
    def valid(c):
        if "error" in c:return False
        slot,seed,mode=c["slot"],c["seed"],c["mode"]
        success=mode=="empty"
        matching=success and slot==seed
        writes=[w for w in c["writes"] if w[:2]==[1,96]]
        return (c["native_return"]==int(success)
            and c["active_roster_slot"]==slot
            and c["owner_field23_after"]==(-1 if matching else seed)
            and writes==([[1,96,seed,-1]] if matching else [])
            and len(c["controlled_tail_fd_calls"])==len(c["controlled_tail_ks_calls"])==int(matching)
            and c["owner_roster"]==([-1]*5 if success else [2 if i==slot else -1 for i in range(5)])
            and c["owner_follow_work"]==(2 if success else -1)
            and c["pet_object_work"]==(2 if success else -1)
            and c["tile_object_ids"]==([2] if success else [])
            and (success or not c["character_pool_changed"]))
    gates={"complete_matrix":len(cases)==60,
           "all_success_and_failure_transitions_match_hypothesis":all(valid(c) for c in cases.values())}
    return {"schema":"stoneage.pet.recovered25.native_follow_owner_field23_matrix.r1",
            "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
            "source_integer_index":23,"source_byte_offset":96,"source_field_name_verified":False,
            "cases":cases,"gates":gates,"official_closures":0,"npc_locked":True}


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    p.add_argument("--derived",type=Path,required=True)
    a=p.parse_args()
    r=derive(a.archive,a.exe,a.derived)
    print(json.dumps(r,sort_keys=True))
    assert all(r["gates"].values()),r["gates"]
