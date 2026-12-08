"""Native joined caller+creation replay for source-backed birth identity113.

The source witness is a real rank5 level-one allocation. Set only the native
caller level to 130 explicitly; helper stats and eligibility are controlled.
No claim of naturally attaining level130, actual NPC entry or full process.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path

from tools.pet_recovered25_rebirth_npc_caller_replay import replay, pack, HELPER_COMPONENTS

ROOT = Path(__file__).resolve().parents[1]


def derive(exe):
    evidence = ROOT / "evidence/source-screen"
    raw = (evidence/"recovered25-loaded-master-creation-return.json").read_bytes()
    receipt = json.loads((evidence/"recovered25-loaded-master-creation-return-receipt.json").read_bytes())
    assert sha256(raw).hexdigest() == receipt["raw_sha256"]
    data = json.loads(raw)
    base = data["saved_source_inputs"]["template"]["values"]
    native = data["birth_preallocation"]["native"]
    packed = native["allocpoint"]
    components = tuple((packed >> shift) & 255 for shift in (24,16,8,0))
    assert (base["TEMPNO"],base["INITNUM"],native["petrank"],components) == (113,15,5,(12,20,18,27))
    result = replay(exe.read_bytes(),native_creation=True,target_id=113,
        target_components=components,target_rank=5,target_initnum=15)
    assert result["cases"] == 15
    assert sum(r["result"] for r in result["reports"]) == 5
    return {"schema":"stoneage.pet.recovered25.source113_rebirth_replay.r1",
        "target_template":113,"source_birth_rank":5,"source_birth_allocpoint":packed,
        "source_initnum":15,"controlled_target_level":130,
        "helper_components":list(HELPER_COMPONENTS),"natural_eligibility":False,
        "native":result,"original_assets_published":False,"npc_locked":True}


if __name__ == "__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--exe",type=Path,required=True)
    print(json.dumps(derive(parser.parse_args().exe),sort_keys=True))
