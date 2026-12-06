"""Verify skill-effect context joins, not web provenance or original runtime."""
import hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
GOV=ROOT/"governance"
def main():
    o=json.loads((ROOT/"evidence/asset-comparison/HF89-eight-special-skill-effect-context-r1.json").read_bytes())
    for root,pins in ((GOV,o["governance_pins"]),(ROOT,o["pet_pins"])):
        for path,sha in pins.items():
            raw=(root/path).read_bytes()
            assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==sha,path
    p={x["skill_id"]:x for x in json.loads((GOV/"research/pets/PET-HIGH-FIRST-89-SPECIAL-SKILL-PERIOD-REFERENCES-R1.json").read_bytes())["rows"]}
    d={x["skill_id"]:x for x in json.loads((GOV/"research/pets/PET-HIGH-FIRST-76-SELECTED-MASTER-FIELDS-R1.json").read_bytes())["configured_skill_definitions"]}
    a={x["skill_id"]:x for x in json.loads((ROOT/"evidence/asset-comparison/MIXED25-special-skill-option-projection.json").read_bytes())["rows"]}
    c={x["skill_id"]:x["projection"] for x in json.loads((ROOT/"evidence/asset-comparison/MIXED25-compound-skill-option-projection.json").read_bytes())["rows"]}
    m={x["skill_id"]:x["magic_ids"] for x in json.loads((ROOT/"evidence/asset-comparison/MIXED25-combined-magic-reference-links.json").read_bytes())["links"]}
    pages={x["id"]:x for x in o["pages"]}
    assert set(pages)=={64,70,130,133,138,142,145,150}
    assert all(x["access"]=="DIRECT_RENDERED_TEXT" and x["publication_date"] is None and x["reported_birth_skill"] for x in pages.values())
    ids=[625,627,631,632,635,637,638,640]
    assert [x["skill_id"] for x in o["rows"]]==ids
    assert set(ids)=={i for i,x in p.items() if not x["witnesses"]}
    from collections import Counter
    grades=Counter()
    for x in o["rows"]:
        i=x["skill_id"];q=p[i]
        assert x["name"]==q["name"]==d[i]["name"]
        assert x["definition_sha256"]==q["definition_sha256"]==d[i]["row_sha256"]==a[i]["definition_row_sha256"]
        assert x["callback"]==d[i]["callback"]
        assert x["configured_positions"]==[{k:y[k] for k in ("template_id","name")} for y in q["configured_positions"]]
        assert x["prior_period_witness_count"]==len(q["witnesses"])==0
        assert x["saved_option_sha256"]==a[i]["option"]["sha256"]
        assert x["magic_ids"]==m.get(i,[])
        assert x["saved_marker_values"]==c.get(i,{}).get("marker_values")
        assert x["saved_battle_model"]==c.get(i,{}).get("battle_model")
        assert all(k in pages for k in x["pages"])
        if x["grade"]=="EXACT_LABEL_AND_PET_CONTEXT":
            w=pages[x["pages"][0]]
            assert w["label"]==x["name"] and set(w["pets"])=={y["name"] for y in x["configured_positions"]}
        assert not x["official_runtime_verified"] and not x["official_birth_skill_verified"]
        grades[x["grade"]]+=1
    assert grades==dict(EXACT_LABEL_AND_PET_CONTEXT=4,SPELLING_VARIANT_WITH_PARTIAL_PET_MATCH=1,RELATED_MODIFIED_LABEL_NOT_EQUIVALENT=1,NO_EXACT_EFFECT_REFERENCE=2)
    assert a[631]["option"]["sha256"]!=a[635]["option"]["sha256"]
    assert c[638]["battle_model"]["field6_modifiers"][0]["value"]==-30
    assert c[640]["marker_values"]=={"attack_pct":30}
    assert o["summary"]==dict(skills=8,configured_positions=sum(len(x["configured_positions"]) for x in o["rows"]),exact_label_and_pet_context=4,spelling_variant_partial_pet_match=1,related_modified_label=1,no_exact_effect_reference=2,direct_pages=8,new_independent_sources_verified=0,official_closures=0)
    assert o["original_assets_published"] is False
    print("PET_HF89_EIGHT_SKILL_CONTEXT_PASS",dict(grades))
if __name__=="__main__":
    main()
