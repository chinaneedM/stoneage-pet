"""Independent source-pinned replay of all HF96 conditional joint supports."""
import hashlib
import json
import sys
from collections import Counter
from itertools import product
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GOV = ROOT / "governance"
REPORT = ROOT / "evidence/asset-comparison/HF96-joint-birth-collision-support-r1.json"

def main():
    obj = json.loads(REPORT.read_bytes())
    for path, sha in obj["pins"].items():
        raw = (GOV / path).read_bytes()
        assert hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == sha, path
    sys.path.insert(0, str(GOV))
    from tools.stoneage_pet_detail30_base_panel import project_pet_source_base_panel
    def read(i):
        return json.loads((GOV / list(obj["pins"])[i]).read_bytes())
    master = read(0)["pet_flag_1_field_projections"]
    ranges = read(1)["rows"]
    pairs = read(2)["rows"]
    offsets = tuple(product(range(-2, 3), repeat=4))
    allocations = [(a,b,c,10-a-b-c) for a in range(11) for b in range(11-a) for c in range(11-a-b)]
    assert len(offsets)*len(allocations) == obj["compositions_per_model"] == 178750
    vectors = {tuple(x+y for x,y in zip(o,a)) for o in offsets for a in allocations}
    assert len(vectors) == obj["effective_vectors"] == 14270
    cache = {}
    used = set()
    def support(side):
        i = side["position"]
        used.add(i)
        r, q = master[i], ranges[i]
        assert (r["template_id"], r["row_sha256"]) == (side["template_id"], side["row_sha256"]) == (q["template_id"], q["source_row_sha256"])
        base, init = tuple(r["base"]), r["initnum"]
        assert all(2 <= x <= 253 for x in base)
        key = (base, init)
        if key not in cache:
            s = set()
            for v in vectors:
                p = project_pet_source_base_panel(tuple(init*(x+y) for x,y in zip(base,v)))
                s.add((p.max_hp,p.attack,p.defense,p.quick))
            marg = [[min(p[k] for p in s),max(p[k] for p in s)] for k in range(4)]
            cache[key] = s,marg
        s,marg = cache[key]
        assert marg == q["level1_unmodified_work_panel_marginal_ranges"]
        return s,marg
    rows = []
    for r in pairs:
        a,am = support(r["left"])
        b,bm = support(r["right"])
        n = len(a & b)
        disjoint = [k for k,(x,y) in enumerate(zip(am,bm)) if max(x[0],y[0]) > min(x[1],y[1])]
        grade = ("MARGINAL_DISJOINT" if disjoint else "JOINT_ONLY_DISJOINT") if not n else ("IDENTICAL_PANEL_SUPPORT" if a == b else "PROPER_SUBSET" if n == min(len(a),len(b)) else "PARTIAL_OVERLAP")
        rows.append(dict(left=r["left"]["template_id"],right=r["right"]["template_id"],relation=r["relation"],left_distinct=len(a),right_distinct=len(b),intersection=n,left_only=len(a)-n,right_only=len(b)-n,disjoint_fields=disjoint,grade=grade))
    assert rows == obj["rows"] and len(rows) == 55
    assert len(used) == obj["source_positions"] == 89 and len(cache) == obj["unique_models"] == 65
    assert dict(Counter(r["grade"] for r in rows)) == obj["summary"]
    assert obj["official_closures"] == obj["new_observations"] == 0 and obj["original_assets_published"] is False
    print("PET_HF96_JOINT_BIRTH_PASS", obj["summary"])

if __name__ == "__main__":
    main()
