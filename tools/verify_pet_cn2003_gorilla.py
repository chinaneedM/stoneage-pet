"""Independent source-pinned replay of two 2003 reported panels."""
import hashlib
import itertools
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GOV = ROOT / "governance"
o = json.loads((ROOT / "evidence/asset-comparison/CN2003-gorilla-period-panel-crosscheck.json").read_bytes())
for path, sha in o["pins"].items():
    raw = (GOV / path).read_bytes()
    assert hashlib.sha1(b"blob " + str(len(raw)).encode() + bytes(1) + raw).hexdigest() == sha, path
sys.path.insert(0, str(GOV))
from tools.stoneage_pet_growth_model import project_pet_birth
from tools.stoneage_pet_detail30_base_panel import project_pet_source_base_panel
m = {r["template_id"]: r for r in json.loads((GOV / "research/pets/PET-HIGH-FIRST-15-TW75-MASTER-FIELD-CATALOG-R1.json").read_bytes())["pet_flag_1_field_projections"]}
b = {r["template_id"]: r for r in json.loads((GOV / "research/pets/PET-HIGH-FIRST-16-TW75-CONDITIONAL-BIRTH-GROWTH-R1.json").read_bytes())["rows"]}
q = {r["template_id"]: r for r in json.loads((GOV / "research/pets/PET-HIGH-FIRST-17-COMPARISON-SKILL-ENCOUNTER-R1.json").read_bytes())["rows"]}
alloc = [(i,j,k,10-i-j-k) for i in range(11) for j in range(11-i) for k in range(11-i-j)]
assert len(alloc) == 286
assert [r["id"] for r in o["rows"]] == [768,766]
for r in o["rows"]:
    t = m[r["id"]]
    assert (r["template_name"],r["source_row_sha256"],r["base"],r["init"]) == (t["name"],t["row_sha256"],t["base"],t["initnum"])
    assert r["conditional_marginals"] == b[r["id"]]["level1_unmodified_work_panel_marginal_ranges"]
    assert r["saved_first_level1_route"] == q[r["id"]]["first_lv1_route"]
    assert r["comparison_status"] == q[r["id"]]["comparison_status"] == "EXACT_NONNAME_50_FIELD_TAIL"
    hits = 0
    vectors = set()
    for offsets in itertools.product(range(-2,3), repeat=4):
        for counts in alloc:
            rolls = tuple(i for i,n in enumerate(counts) for _ in range(n))
            core = project_pet_birth(template_base=t["base"],init_num=t["initnum"],lvup_point=4,level=1,offsets=offsets,birth_rolls=rolls)
            panel = project_pet_source_base_panel(core.internal_stats)
            if [panel.max_hp,panel.attack,panel.defense,panel.quick] == r["panel"]:
                hits += 1
                vectors.add(core.internal_stats)
    assert (hits,len(vectors)) == (r["matching_compositions"],r["distinct_internal_vectors"])
    assert r["early_range_violated_fields"] == [i for i,(v,(lo,hi)) in enumerate(zip(r["panel"],r["early_range"])) if not lo<=v<=hi]
    assert not r["official_capture_verified"] and not r["official_birth_growth_verified"]
assert o["rows"][0]["saved_first_level1_route"]["rect"] == [38,27,45,37]
assert o["rows"][1]["saved_first_level1_route"]["rect"] == [4,34,9,43]
assert o["rows"][1]["early_range_violated_fields"] == [0] and o["rows"][1]["level1_context_inferred"]
assert o["summary"] == dict(reported_panels=2,conditional_joint_matches=2,enumerated_compositions=357500,official_closures=0)
print("CN2003_GORILLA_PASS 2 conditional joint matches; no official closure")
