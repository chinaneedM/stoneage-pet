import hashlib
import json
import pathlib
import sys

root = pathlib.Path(__file__).resolve().parents[1]
g = root / "governance"
sys.path.insert(0, str(g))
from tools.stoneage_pet_growth_model import pet_rank_from_template_base, pet_level_increments, project_pet_birth

def git_blob(p):
    b = p.read_bytes()
    return hashlib.sha1(b"blob " + str(len(b)).encode() + b"\0" + b).hexdigest()

d = json.loads((root / "evidence/source-screen/CN20020517-wild-earned-growth-witness.json").read_text())
o, a = d["observations"], d["arithmetic"]
assert d["official_closures"] == 0 and not d["original_assets_published"]
assert o["later_raw_labels"] == ["血", "血", "防", "敏"]
assert o["later_raw_values"] == o["conditional_panel"]
assert o["capture_level"] == 9 and o["later_level"] == 124
n = o["later_level"] - o["capture_level"]
delta = [x-y for x,y in zip(o["conditional_panel"], o["capture_panel"])]
assert n == a["earned_levels"] == 115 and delta == a["conditional_panel_delta"]
total = sum(delta[1:])
assumed = sum(o["conditional_panel"][1:]) - sum(o["reported_assumed_lv1_panel"][1:])
assert [total,n] == a["earned_three_stat_rate_fraction"]
assert [assumed,123] == a["assumed_lv1_three_stat_rate_fraction"]
assert total*100//n == 509 and assumed*100//123 == 496
assert git_blob(g / "tools/stoneage_pet_growth_model.py") == d["governance"]["model_blob"]
# Both profiles are independently bound to an immutable governance checkout.
profile = g / d["governance"]["profile_path"]
assert git_blob(profile) == d["governance"]["profile_blob"]
section = profile.read_text().split("## PET-000097",1)[1].split("### PET-000098",1)[0]
for c in d["conditional_candidates"]:
    base, rank = c["base"], c["rank"]
    assert f'| {c["id"]}/' in section
    assert f'{c["init"]}/4.5 | {"/".join(map(str,base))} | {rank} |' in section
    assert pet_rank_from_template_base(*base) == rank
    # Monotone dexterity; all ten allocation draws assigned to vitality.
    b = project_pet_birth(template_base=base, init_num=c["init"], lvup_point=4,
        level=9, offsets=(-2,-2,-2,-2), birth_rolls=(0,)*10)
    assert b.internal_stats[3]//100 == c["direct_lv9_quick_min_integer4"] > o["capture_panel"][3]
    literal = (c["init"]+8*4.5)*(base[3]-2)
    assert int(literal//100) == c["direct_lv9_quick_min_literal45"] > o["capture_panel"][3]
    inc = pet_level_increments(tuple(x-2 for x in base),rank,(0,)*10,c["roll_min"])[3]
    assert inc == c["earned_quick_increment_internal_min"]
    assert n*inc//100 == c["earned_115_quick_delta_min"]
assert d["conditional_candidates"][0]["earned_115_quick_delta_min"] <= delta[3]
assert d["conditional_candidates"][1]["earned_115_quick_delta_min"] > delta[3]
print("Verified capture scale exclusions, earned agility lower bound and conditional report arithmetic; no official closure")
