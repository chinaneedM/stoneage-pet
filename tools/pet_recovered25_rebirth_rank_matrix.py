"""Batch native caller/creation replay, independent of pet names.

This matrix samples rank-consistent allocations at both ends of the
finite rank bands (rank0 upper sample and rank5 lower sample are not
global bounds), asymmetric components and helper-sum cap 150 +/-1.
Target level130 and prior0/1 are the accepted caller domain; no outer
dialogue, natural attainment, actual species or full process claims.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path

from tools.pet_recovered25_rebirth_npc_caller_replay import replay, pack
from tools.pet_recovered25_rebirth_offline_transition import THRESHOLDS

TARGETS = {
    0: ((32,32,33,33),(40,42,45,49)),
    1: ((23,24,25,28),(20,32,35,42)),
    2: ((20,21,24,30),(12,21,29,37)),
    3: ((18,19,22,26),(10,19,27,38)),
    4: ((16,18,22,24),(9,18,26,31)),
    5: ((5,8,12,15),(12,20,18,29)),
}
HELPERS = ((43,7,19,3),(35,36,39,40),(12,39,45,55))
INITS = (10,15,20)
ROOT = Path(__file__).resolve().parents[1]


def derive(exe):
    cells = []
    counts = dict(cases=0, successes=0, rejections=0)
    for rank, allocations in TARGETS.items():
        for i, components in enumerate(allocations):
            assert next(j for j,t in enumerate(THRESHOLDS) if sum(components)>=t) == rank
            for j, helper in enumerate(HELPERS):
                initnum = INITS[(rank+i+j)%len(INITS)]
                # IDs are controlled lookup inputs. The same arithmetic and
                # caller are exercised for every parameter set.
                d = replay(exe,native_creation=True,target_id=100+rank,
                    target_components=components,target_rank=rank,
                    target_initnum=initnum,helper_components=helper)
                reports = d["reports"]
                successes = sum(x["result"] for x in reports)
                assert len(reports)==15 and successes==5
                assert all(x["native_creation_random_calls"]==14
                    for x in reports if x["result"])
                counts["cases"] += len(reports)
                counts["successes"] += successes
                counts["rejections"] += len(reports)-successes
                cells.append(dict(rank=rank,target_components=components,
                    target_allocpoint=pack(components),target_sum=sum(components),
                    helper_components=helper,helper_sum=sum(helper),
                    helper_capped_sum=min(sum(helper),150),initnum=initnum,
                    cases=len(reports),successes=successes,
                    reports_sha256=sha256(json.dumps(reports,sort_keys=True,
                        separators=(",",":")).encode()).hexdigest(),
                    first=reports[0]["target_field_writes"],
                    second=reports[2]["target_field_writes"]))
    assert len(cells)==36 and counts==dict(cases=540,successes=180,rejections=360)
    return dict(schema="stoneage.pet.recovered25.rebirth_rank_matrix.r1",
        exe_sha256=sha256(exe).hexdigest(),target_level=130,
        prior_counts=[0,1],rank_band_samples=6,parameter_cells=len(cells),
        counts=counts,cells=cells,helper_sums=[sum(h) for h in HELPERS],
        native_creation_executed=True,external_callbacks_controlled=True,
        outer_dialogue_eligibility_verified=False,natural_acquisition_verified=False,
        full_original_process_started=False,official_closures=0,
        original_assets_published=False,npc_locked=True)


if __name__ == "__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--exe",type=Path,required=True)
    args=p.parse_args()
    print(json.dumps(derive(args.exe.read_bytes()),sort_keys=True))
