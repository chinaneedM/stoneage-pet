"""Recheck the exact saved-specimen skill, birth, growth and acquisition links."""
from collections import Counter
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RECEIPT = "evidence/asset-comparison/MIXED25-special-skill-field-crosswalk.json"

def load(root, path, digest):
    raw = (root / path).read_bytes()
    assert hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest() == digest, path
    return json.loads(raw)

def pointer(obj, path):
    for key in path:
        obj = obj[key]
    return obj

def main():
    receipt = load(ROOT, RECEIPT, "bf7ac56148a31a19d2b105a406d4ea79284abfa9")
    assert receipt["original_assets_published"] is False
    docs = {}
    for key, pin in receipt["pins"].items():
        assert pin["repository"] == ("chinaneedM/stoneage-pet" if key == "skill" else "chinaneedM/stoneage-rebuild")
        docs[key] = load(ROOT if key == "skill" else ROOT / "governance", pin["path"], pin["blob"])
    seen = set()
    for row in receipt["rows"]:
        pos = row["position"]
        assert pos not in seen
        seen.add(pos)
        skill = pointer(docs["skill"], row["skill_pointer"][:2])
        slot = pointer(docs["skill"], row["skill_pointer"])
        master = pointer(docs["master"], row["master_pointer"])
        birth = pointer(docs["birth"], row["conditional_pointer"])
        selected = pointer(docs["selected"], row["selected_pointer"])
        gap = pointer(docs["gaps"], row["gap_pointer"])
        assert row["master_pointer"] == ["pet_flag_1_field_projections", pos]
        assert row["conditional_pointer"] == row["selected_pointer"] == ["rows", pos]
        assert gap["tw75_row_index"] == pos
        assert (slot["name"], slot["template_id"], slot["template_sha256"], slot["slot_index"], slot["position"]) == (row["name"], row["template_id"], row["template_sha256"], row["slot_index"], pos)
        assert (master["name"], master["template_id"], master["row_sha256"]) == (row["name"], row["template_id"], row["template_sha256"])
        assert master["skill_slots"][row["slot_index"]] == row["skill_id"] == skill["skill_id"]
        assert birth["source_row_sha256"] == selected["row_sha256"] == gap["row_sha256"] == row["template_sha256"]
        assert birth["template_id"] == selected["template_id"] == gap["template_id"] == row["template_id"]
        assert selected["selected_row_sha256"] == row["template_sha256"]
        assert selected["selected_table_grade"] == row["selected_grade"] == "EXACT_SHARED_TEMPLATE_ROW"
        assert any(s["skill_id"] == row["skill_id"] and s["slot_index"] == row["slot_index"] and s["definition_row_sha256"] == skill["definition_row_sha256"] for s in selected["configured_skill_slots"])
        for field, key in (("selected_positive_routes", "positive_route_count"), ("selected_double_flag_routes", "double_pet_flag_route_count"), ("selected_lv1_double_flag_routes", "lv1_double_pet_flag_route_count"), ("saved_reward_instance_id", "saved_reward_instance_id")):
            assert row[field] == selected[key]
        assert row["prior_gap_state"] == gap["gap_state"]
        assert row["official_same_deployment_verified"] is False and gap["official_acquisition_verified"] is False
    rows = receipt["rows"]
    assert seen == {s["position"] for skill in docs["skill"]["rows"] for s in skill["configured_positions"]}
    assert len(rows) == len(seen) == 37
    assert {r["template_id"] for r in rows if r["selected_positive_routes"] > 0} == {957, 958, 959, 960}
    assert all(r["selected_double_flag_routes"] == r["selected_lv1_double_flag_routes"] == 0 and r["saved_reward_instance_id"] is None for r in rows)
    assert Counter(r["prior_gap_state"] for r in rows) == {"OTHER_SOURCE_REFERENCES_NOT_OFFICIAL_ACQUISITION": 25, "NO_QUALIFIED_ACQUISITION_REFERENCE_IN_THIS_BATCH": 12}
    assert receipt["summary"] == {"configured_positions": 37, "exact_shared_template_rows": 37, "positive_route_templates": 4, "double_flag_templates": 0, "level1_double_flag_templates": 0, "saved_reward_templates": 0, "prior_other_source_references": 25, "prior_no_qualified_reference": 12, "new_original_bytes": 0, "official_closures": 0}
    print("PET_SAVED_SKILL_FIELD_CROSSWALK_PASS 37 exact slots; 4 positive routes; no official acquisition closures")

if __name__ == "__main__":
    main()
