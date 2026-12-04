"""Verify white tiger and Yanggesi conditional birth-vector comparison."""
import hashlib
import json
import sys
from collections import Counter
from itertools import product
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GOV = ROOT / "governance"

def load(path, blob):
    raw = path.read_bytes()
    assert hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == blob, path
    return raw

def main():
    report = json.loads((ROOT / "evidence/asset-comparison/TW-white-tiger-yanggesi-dual-birth-model.json").read_bytes())
    for path, blob in report["governance_pins"].items():
        load(GOV / path, blob)
    delta, prior, dragon = [json.loads(load(ROOT / path, blob)) for path, blob in report["sources"].items()]
    gap = json.loads((GOV / "research/pets/PET-HIGH-FIRST-46-ACQUISITION-GAP-MATRIX-R1.json").read_bytes())
    sys.path.insert(0, str(GOV))
    from tools.stoneage_pet_growth_model import project_pet_birth
    from tools.stoneage_pet_detail30_base_panel import project_pet_source_base_panel
    draws = [tuple([0]*a + [1]*b + [2]*c + [3]*(10-a-b-c))
             for a in range(11) for b in range(11-a) for c in range(11-a-b)]
    assert len(draws) == 286
    def panels(base, init):
        result = Counter()
        for offsets in product(range(-2,3), repeat=4):
            for rolls in draws:
                core = project_pet_birth(template_base=base, init_num=init, lvup_point=0, level=1, offsets=offsets, birth_rolls=rolls)
                panel = project_pet_source_base_panel(core.internal_stats)
                result[(panel.max_hp,panel.attack,panel.defense,panel.quick)] += 1
        assert sum(result.values()) == 178750
        return result

    tiger = prior["rows"][0]
    tiger_samples = []
    for s in delta["sequence"]:
        v = tiger["samples"][s["prior_sample_index"]] if "prior_sample_index" in s else delta["new_samples"][s["delta_index"]]
        assert v["line"] == s["line"]
        tiger_samples.append(v)
    yang = dragon["rows"][6]
    yang_samples = []
    for group in yang["sample_groups"]:
        for line in range(group["lines"][0],group["lines"][1]+1):
            v = group["values"]
            yang_samples.append(dict(line=line,rebirth=v[0],level=v[1],panel=v[2:6]))
    total = Counter()
    for expected, source, samples, candidate in zip(report["rows"],[tiger,yang],[tiger_samples,yang_samples],[tiger["candidate_comparisons"][0],yang["master_exact_label_candidates"][0]]):
        tid = expected["template_id"]
        assert tid == candidate["template_id"] and source["name"] == expected["name"]
        assert candidate["initnum"] == expected["initnum"]
        assert len(samples) == expected["positions"] and len({s["line"] for s in samples}) == len(samples)
        g = next(x for x in gap["rows"] if x["template_id"] == tid)
        assert candidate["row_sha256"] == g["row_sha256"]
        dif = g["selected_table"]["projected_differences"]
        assert set(dif) == {"base"}
        assert candidate["base"] == dif["base"]["claimed_tw75"] == expected["claimed_base"]
        assert dif["base"]["saved_mixed25"] == expected["saved_base"]
        a = panels(expected["claimed_base"],expected["initnum"])
        b = panels(expected["saved_base"],expected["initnum"])
        assert len(a) == expected["claimed_distinct_panels"]
        assert len(b) == expected["saved_distinct_panels"]
        counts = Counter(dict.fromkeys(("both","claimed_only","saved_only","neither"),0))
        for s in samples:
            if s["rebirth"] != 0 or s["level"] != 1:
                continue
            x = tuple(s["panel"])
            if "conditional_matches" in s:
                assert a[x] == s["conditional_matches"]
            counts["both" if a[x] and b[x] else "claimed_only" if a[x] else "saved_only" if b[x] else "neither"] += 1
        assert sum(counts.values()) == expected["eligible"]
        assert dict(counts) == expected["counts"]
        if tid == 755:
            old = dragon["replay"]["rows"][6]
            assert old["template_id"] == tid and old["conditional_matches"] == counts["both"] + counts["claimed_only"]
            assert old["conditional_exclusions"] == counts["saved_only"] + counts["neither"]
        total.update(counts)
    s = report["summary"]
    assert s["positions"] == len(tiger_samples)+len(yang_samples) == 299
    assert s["eligible"] == sum(total.values()) == 129
    assert s["compositions"] == 4*178750
    assert all(total[k] == s[k] for k in total)
    assert all(s[k] == 0 for k in ("new_independent_sources","new_observations","official_closures"))
    assert report["original_assets_published"] is False
    print("PET_WHITE_TIGER_YANGGESI_DUAL_BIRTH_PASS",dict(total))

if __name__ == "__main__":
    main()
