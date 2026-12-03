"""Compare dated CN85 observations with pinned, qualified TW75 model candidates."""
import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
MASTER = "research/pets/PET-HIGH-FIRST-15-TW75-MASTER-FIELD-CATALOG-R1.json"
MARGINALS = "research/pets/PET-HIGH-FIRST-16-TW75-CONDITIONAL-BIRTH-GROWTH-R1.json"
VIP = "evidence/source-screen/CN85-2011-vip-points-shop-panels.json"
GOVERNANCE_PINS = {
    MASTER: "fec03646d7c7e4e287f9347c306119cc626d6abf",
    MARGINALS: "8cb864a78f1ff2b3c89ae1739ac485968d104c10",
    "tools/stoneage_pet_growth_model.py": "29910ff8b5e59fcd1a7ee306dd624ac467769853",
    "tools/stoneage_pet_detail30_base_panel.py": "364005a85983a93a286873bcd2f94b71a14da06b",
    "tools/stoneage_player_growth_model.py": "7cc480687c5f096155eacc44fb2b73b9fda412bc",
    "tools/stoneage_pet_high_first_tw75_conditional_ranges.py": "5b9338878786d20e0c25664b77a513f0191d0245",
}
VIP_BLOB = "ed4cad533dabd11face900f012d2f3154c0554be"
PANEL_FIELDS = ("hp", "attack", "defense", "agility")
MASTER_LABELS = {
    "阔尔达": ("阔尔达", "闊爾達"),
    "阔米尔": ("阔米尔", "闊米爾"),
    "怀沃夫": ("怀沃夫", "懷沃夫"),
    "怀肯沃": ("怀肯沃", "懷肯沃"),
    "巴雅": ("巴雅",),
    "巴特": ("巴特",),
}


def pinned(path, expected):
    raw = path.read_bytes()
    actual = hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()
    if actual != expected:
        raise ValueError(f"unexpected Git blob for {path}: {actual}")
    return raw


def compare_candidate(row, target, earlier, model, panel_for, rolls):
    if row["row_sha256"] != earlier["source_row_sha256"]:
        raise ValueError(f"prior result is for another source row: {row['template_id']}")
    panels = Counter()
    witness = None
    for offsets in product(range(-2, 3), repeat=4):
        for draws in rolls:
            birth = model(template_base=row["base"], init_num=row["initnum"], lvup_point=0,
                          level=1, offsets=offsets, birth_rolls=draws)
            p = panel_for(birth.internal_stats)
            state = (p.max_hp, p.attack, p.defense, p.quick)
            panels[state] += 1
            if state == target and witness is None:
                witness = {"offsets": list(offsets), "allocation_counts": list(birth.birth_allocation_counts)}
    marginals = [[min(p[i] for p in panels), max(p[i] for p in panels)] for i in range(4)]
    if sum(panels.values()) != 178750 or marginals != earlier["level1_unmodified_work_panel_marginal_ranges"]:
        raise ValueError(f"birth replay disagrees with prior pinned marginals: {row['template_id']}")
    violations = {field: value - min(max(value, low), high)
                  for field, value, (low, high) in zip(PANEL_FIELDS, target, marginals)
                  if not low <= value <= high}
    return {"template_id": row["template_id"], "master_name": row["name"],
            "source_row_sha256": row["row_sha256"], "template_graphic": row["graphic"],
            "tw85_names_at_graphic": row["tw85_native_graphic_names"],
            "tw85_graphic_name_agrees": row["client_join_status"] == "TW85_NATIVE_SAME_GRAPHIC_NAME",
            "source_base": row["base"], "source_initnum": row["initnum"], "marginal_ranges": marginals,
            "outside_marginals": violations, "offset_allocation_compositions": sum(panels.values()),
            "distinct_feasible_panels": len(panels), "matching_compositions": panels[target],
            "example_matching_composition": witness, "original_same_deployment_verified": False}


def run(governance):
    raw = {name: pinned(governance / name, sha) for name, sha in GOVERNANCE_PINS.items()}
    source = json.loads(pinned(ROOT / VIP, VIP_BLOB))
    master = json.loads(raw[MASTER])["pet_flag_1_field_projections"]
    prior = {v["template_id"]: v for v in json.loads(raw[MARGINALS])["rows"]}
    sys.path.insert(0, str(governance.resolve()))
    from tools.stoneage_pet_growth_model import project_pet_birth
    from tools.stoneage_pet_detail30_base_panel import project_pet_source_base_panel
    from tools.stoneage_pet_high_first_tw75_conditional_ranges import BIRTH_ROLLS

    if tuple(source["panel_order"]) != PANEL_FIELDS or len(BIRTH_ROLLS) != 286:
        raise ValueError("unexpected observation order or allocation enumeration")
    observations = source["panels"]
    if len(observations) != len(MASTER_LABELS) or {r["name"] for r in observations} != set(MASTER_LABELS):
        raise ValueError("unexpected observation coverage")
    rows = []
    for index, observation in enumerate(observations):
        name = observation["name"]
        target = tuple(observation["panel"][stat] for stat in PANEL_FIELDS)
        if observation["level"] != 1 or observation["rebirth_count"] is not None:
            raise ValueError(f"unexpected observation scope for {name}")
        candidates = [r for r in master if r["pet_flag"] == 1 and r["name"] in MASTER_LABELS[name]]
        rows.append({"name": name, "panel_pointer": ["panels", index], "observation": list(target),
                     "level": 1, "rebirth_count": None, "accepted_search_spellings": list(MASTER_LABELS[name]),
                     "cn85_compiled_album_face": observation["native_album"]["face"],
                     "candidates": [compare_candidate(r, target, prior[r["template_id"]], project_pet_birth,
                                                      project_pet_source_base_panel, BIRTH_ROLLS)
                                    for r in candidates]})
    compared = [candidate for row in rows for candidate in row["candidates"]]
    return {
        "scope": "NAME_ONLY_CLAIMED_TW75_TEMPLATE_AND_LATER_PC_BASE_PANEL_MODEL_CONDITIONAL",
        "panel_order": list(PANEL_FIELDS), "source_vip_blob": VIP_BLOB,
        "source_model_blobs": GOVERNANCE_PINS, "rows": rows,
        "summary": {"observations": len(rows), "name_only_candidates": len(compared),
                    "without_candidate": sum(not row["candidates"] for row in rows),
                    "joint_compatible": sum(v["matching_compositions"] > 0 for v in compared),
                    "joint_incompatible": sum(v["matching_compositions"] == 0 for v in compared),
                    "graphic_name_conflicts": sum(not v["tw85_graphic_name_agrees"] for v in compared),
                    "official_field_closures": 0},
        "compositions_are_probabilities": False, "original_assets_published": False,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--governance-root", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(run(args.governance_root), ensure_ascii=False, indent=2))
