"""Verify saved starter roles and bee field conflicts against pinned receipts."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
def load(root, path, digest):
    raw = (root / path).read_bytes()
    assert hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest() == digest, path
    return json.loads(raw)
def at(obj, keys):
    for k in keys:
        obj = obj[k]
    return obj

def main():
    r = load(ROOT, "evidence/asset-comparison/MIXED25-weibo-bee-role-boundaries.json", "5c221bc5d1215b3ae5ace5da985b2e804daae3d7")
    d = {k: load(ROOT if p["repository"] == "chinaneedM/stoneage-pet" else ROOT / "governance", p["path"], p["blob"]) for k, p in r["pins"].items()}
    w = r["weibo"]
    st = d["starter"]["starters"][3]
    assert st["name"] == "威伯" and at(d["starter"], w["comparison_branch_pointer"])["actual_runtime_not_observed"]
    assert w["historical_elements"] == st["historical_elements"] == [60,40,0,0]
    assert w["saved_elements"] == [60,0,0,40] and w["element_conflict_retained"] and not st["historical_element_agrees"]
    assert at(d["weibo"], w["catalogue_pointer"])["reported_initial_skills"] == ["攻擊","防禦"]
    assert [(x["template_id"],x["enemy_id"]) for x in w["rows"]] == [(34,4),(1064,2079)]
    for x in w["rows"]:
        source = at(d["starter"], x["source_pointer"])
        v = at(d["variant"], x["variant_pointer"])
        m = at(d["master"], x["master_pointer"])
        assert source["template_id"] == v["template_id"] == m["template_id"] == x["template_id"]
        assert source["enemy_id"] == x["enemy_id"] and source["instance_level"] == [1,1]
        assert v["row_sha256"] == m["row_sha256"] == x["template_sha256"]
        assert source["skill_slots"] == m["skill_slots"]
        assert [s for s in m["skill_slots"] if s is not None] == x["configured_skill_ids"]
        assert v["selected_route_counts"] == x["saved_selected_route_counts"]
        assert x["official_starter_grant_verified"] is False
    assert w["rows"][0]["configured_skill_ids"] == [1,2] and w["rows"][1]["configured_skill_ids"] == [1,2,540]
    sk = at(d["selected"], w["skill_definition_pointer"])
    assert sk["skill_id"] == 540 and sk["name"] == w["configured_choice_skill"] == "修復"
    assert w["actual_starter_selection_verified"] is False
    b = r["bee"]
    assert [(x["template_id"],x["compiled_face"]) for x in b["rows"]] == [(1178,28540),(1179,28541)]
    for x in b["rows"]:
        c = at(d["bee"], x["source_pointer"])
        m = at(d["master"], x["master_pointer"])
        assert c["name"] == m["name"] == x["name"]
        assert c["candidate_comparisons"][0]["row_sha256"] == m["row_sha256"] == x["template_sha256"]
        assert c["reported_capacity"] == x["catalogue_capacity"] == 7
        assert m["skill_slot_capacity"] == x["saved_capacity"] == 6
        assert m["graphic"] == x["saved_graphic"] and m["tw85_native_graphic_names"] == x["compiled_graphic_names"]
        assert 638 in m["skill_slots"] and c["reported_initial_skills"][2] == x["catalogue_skill_label"] == "群蜂亂舞改"
        assert len(c["cn_compiled_positions"]) == x["cn_compiled_positions"] == 2
        assert len(c["tw_compiled_positions"]) == x["tw_compiled_positions"] == 3
        assert all(p["face"] == x["compiled_face"] for p in c["cn_compiled_positions"]+c["tw_compiled_positions"])
        assert x["official_same_deployment_verified"] is False
    sk = at(d["selected"], b["skill_definition_pointer"])
    assert sk["skill_id"] == 638 and sk["name"] == b["saved_skill_label"] == "群蜂亂舞"
    assert b["catalogue_label"] == "群蜂亂舞改" and b["official_capacity_verified"] is False
    e = at(d["event"], b["event"]["pointer"])
    assert e["name"] == b["event"]["name"] == "沃克比"
    assert e["source_text_name"] == b["event"]["source_text_name"] == "沃比克"
    assert e["acquisition"]["version"] == b["event"]["version"] == "CN8.5"
    assert e["acquisition"]["event"] == b["event"]["route"] == "幸运星"
    assert b["rows"][0]["cn2012_event_pointer"] == b["event"]["pointer"] and b["rows"][1]["cn2012_event_pointer"] is None
    assert not b["event"]["actual_reward_verified"] and not b["event"]["other_bee_reward_verified"]
    assert r["summary"] == {"starter_templates":2,"bee_templates":2,"capacity_conflicts":2,"official_closures":0,"new_original_bytes":0,"new_independent_sources":0}
    assert r["original_assets_published"] is False
    print("PET_WEIBO_BEE_ROLES_PASS 2 starter roles; 2 capacity conflicts; 1 regional event; official closures=0")

if __name__ == "__main__":
    main()
