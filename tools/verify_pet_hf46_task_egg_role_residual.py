"""Verify a later Mare reward link and classify unresolved task/egg roles."""
import hashlib
import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def load(path,blob):
    raw=path.read_bytes()
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==blob,path
    return json.loads(raw)
def main():
    r=json.loads((ROOT/"evidence/asset-comparison/HF46-task-egg-role-residual-r1.json").read_bytes())
    prev=load(ROOT/r["prior"]["path"],r["prior"]["blob"])
    p={path:load(ROOT/path,blob) for path,blob in r["pet_source_pins"].items()}
    g={path:load(ROOT/"governance"/path,blob) for path,blob in r["governance_pins"].items()}
    m=p["evidence/source-screen/descendant-mare-level-cap.json"]
    b=p["evidence/source-screen/TW2011-second-mare-reward-panel.json"]["conditional_birth_comparison"]["rows"]
    x=r["rows"][0]
    q=next(y for y in prev["residual"] if y["template_id"]==401)
    a=m["projection"]["setup"]["pet_rewards"]["2547"]
    assert a["template"]==x["template_id"]==401 and a["graphic"]==x["graphic"]==b[0]["graphic"]
    assert x["row_sha256"]==q["row_sha256"]==b[0]["r101_row_sha256"]
    assert a["level"]==x["level"]==[1,1] and x["instance"]==b[0]["instance"]==2547
    assert any(y["path"]==x["reward_script"] and y["lines"][str(x["reward_script_line"])]==["GetPet:2547"] for y in m["anchors"] if y["path"]==x["reward_script"])
    assert b[0]["matching_input_compositions"]==b[1]["matching_input_compositions"]==4302
    assert not x["period_panel_template_disambiguated"] and not x["official_acquisition_verified"]
    assert not m["same_official_deployment_verified"] and not m["original_runtime_executed"]
    residual=[y for y in prev["residual"] if y["template_id"]!=401]
    assert residual==r["residual"] and len(residual)==23
    rr={y["template_id"]:y for y in g["research/pets/PET-HIGH-FIRST-87-RESIDUAL-ACQUISITION-RECONCILIATION-R1.json"]["residual"]}
    egg={y["template_id"]:y for y in g["research/pets/PET-HIGH-FIRST-54-EGG-ROLE-AND-FUNCTION-ACCEPTED-R1.json"]["rows"]}
    roles=[]
    for y in residual:
        z=rr.get(y["template_id"])
        if not z or z["category"] not in ("TEMPORARY_TASK_ROLE_CANDIDATE","EGG_OR_HATCH_MAPPING_UNRESOLVED"):
            continue
        assert y["row_sha256"]==z["row_sha256"]
        e=egg.get(y["template_id"])
        if e:
            assert not e["original_getegg_mapping_verified"] and not e["later_code_mapping_to_this_template_verified"]
        roles.append(dict(template_id=y["template_id"],name=y["name"],row_sha256=y["row_sha256"],kind=z["category"],selected_instances=z["selected_instances"],prior_role=z["prior_role"],egg_grade=e["grade"] if e else None,permanent_acquisition_verified=False,retain_residual=True))
    assert roles==r["role_candidates"]
    c=g["research/pets/PET-HIGH-FIRST-55-LATER-FUSION-HATCHING-R1.json"]["comparison"]["config"]
    assert c["lookup_namespace"]=="ENEMY_ID" and c["egg_id_values_in_file_order"]==[2055,1045]
    assert c["other_value_instance_collision"]["template"]==294 and c["selected_egg_instance_if_file_loaded"]==2055
    assert not g["research/pets/PET-HIGH-FIRST-55-LATER-FUSION-HATCHING-R1.json"]["actual_hatching_verified"] and not g["research/pets/PET-HIGH-FIRST-54-EGG-ROLE-AND-FUNCTION-ACCEPTED-R1.json"]["actual_hatch_result_verified"]
    assert sum(y["kind"]=="TEMPORARY_TASK_ROLE_CANDIDATE" for y in roles)==5 and len(roles)==8
    assert r["summary"]==dict(historical_cohort=102,prior_links=78,additional_links=1,cumulative_links=79,residual=23,temporary_task_candidates=5,egg_or_hatch_candidates=3,other_residual=15,new_independent_sources=0,official_closures=0)
    assert r["original_assets_published"] is False
    print("PET_HF46_TASK_EGG_ROLE_RESIDUAL_PASS")
if __name__=="__main__":
    main()
