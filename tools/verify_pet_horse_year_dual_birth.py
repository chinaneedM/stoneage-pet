"""Replay two pinned horse-year base vectors under the later-PC birth model."""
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
    report = json.loads((ROOT / "evidence/asset-comparison/TW-horse-year-dual-birth-model.json").read_bytes())
    for path, blob in report["governance_pins"].items():
        load(GOV / path, blob)
    prior = report["prior_growth_receipt"]
    load(ROOT / prior["path"], prior["blob"])
    sources = [json.loads(load(ROOT / path, blob)) for path, blob in report["sources"].items()]
    gap = json.loads((GOV / "research/pets/PET-HIGH-FIRST-46-ACQUISITION-GAP-MATRIX-R1.json").read_bytes())
    sys.path.insert(0, str(GOV))
    from tools.stoneage_pet_growth_model import project_pet_birth
    from tools.stoneage_pet_detail30_base_panel import project_pet_source_base_panel

    draws = [tuple([0]*a + [1]*b + [2]*c + [3]*(10-a-b-c))
             for a in range(11) for b in range(11-a) for c in range(11-a-b)]
    assert len(draws) == 286
    def panels(base, init):
        counter = Counter()
        for offsets in product(range(-2, 3), repeat=4):
            for rolls in draws:
                core = project_pet_birth(template_base=base, init_num=init, lvup_point=0,
                                         level=1, offsets=offsets, birth_rolls=rolls)
                panel = project_pet_source_base_panel(core.internal_stats)
                counter[(panel.max_hp,panel.attack,panel.defense,panel.quick)] += 1
        assert sum(counter.values()) == 178750
        return counter

    rows = [r for source in sources for r in source["rows"]]
    assert len(rows) == len(report["rows"]) == 4
    assert sum(len(r["samples"]) for r in rows) == report["summary"]["catalogue_positions"] == 240
    total = Counter()
    for row, expected in zip(rows, report["rows"]):
        c = row["candidate_comparisons"][0]
        tid = c["template_id"]
        assert tid == expected["template_id"] and row["name"] == expected["name"]
        g = next(g for g in gap["rows"] if g["template_id"] == tid)
        assert c["row_sha256"] == g["row_sha256"]
        dif = g["selected_table"]["projected_differences"]
        assert set(dif) == {"base"}
        assert c["base"] == dif["base"]["claimed_tw75"] == expected["claimed_base"]
        assert dif["base"]["saved_mixed25"] == expected["saved_base"]
        assert c["initnum"] == expected["initnum"] == 39
        a = panels(expected["claimed_base"],39)
        b = panels(expected["saved_base"],39)
        assert len(a) == c["distinct_panels"] == expected["claimed_distinct_panels"]
        assert len(b) == expected["saved_distinct_panels"]
        counts = Counter(dict.fromkeys(("both","claimed_only","saved_only","neither"),0))
        for sample in row["samples"]:
            if sample["rebirth"] != 0 or sample["level"] != 1:
                continue
            x = tuple(sample["panel"])
            assert a[x] == sample["conditional_matches"]
            counts["both" if a[x] and b[x] else "claimed_only" if a[x] else "saved_only" if b[x] else "neither"] += 1
        assert dict(counts) == expected["counts"], (tid,counts)
        total.update(counts)
    s = report["summary"]
    assert sum(total.values()) == s["eligible_positions"] == 150
    assert 4 * 2 * 178750 == s["parameter_compositions"]
    assert all(total[k] == s[k] for k in total)
    assert all(s[k] == 0 for k in ("prior_claimed_multiplicity_discrepancies","new_independent_sources","new_observations","official_closures"))
    assert report["original_assets_published"] is False
    print("PET_HORSE_YEAR_DUAL_BIRTH_PASS", dict(total))

if __name__ == "__main__":
    main()
