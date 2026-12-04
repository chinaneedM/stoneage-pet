"""Bounded adjacent archive probe; no assumed relation between forum and catalogue numbers."""
import hashlib,json
from pathlib import Path
from pet_hf46_dojo_jellyfish_source_probe import probe,prior_hits
ROOT=Path(__file__).resolve().parents[1]
def load(repo,p):
    raw=(repo/p["path"]).read_bytes()
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==p["blob"]
    return json.loads(raw)
def main():
    p=json.loads((ROOT/"evidence/source-screen/HF46-adjacent-2004-catalogue-batch2-probe-plan-r1.json").read_bytes())
    old=load(ROOT,p["prior"])
    master=load(ROOT/"governance",p["master"])
    helper=(ROOT/p["helper"]["path"]).read_bytes()
    assert hashlib.sha1(b"blob "+str(len(helper)).encode()+b"\0"+helper).hexdigest()==p["helper"]["blob"]
    ids=(116,130,131,132,147)
    fields=("template_id","name","row_sha256","elements","graphic","skill_slot_capacity")
    rows=[{k:y[k] for k in fields} for i in ids for y in master["pet_flag_1_field_projections"] if y["template_id"]==i]
    assert rows==p["rows"] and len(rows)==5
    for y in rows:
        assert any(x["template_id"]==y["template_id"] and x["row_sha256"]==y["row_sha256"] for x in old["residual"])
    assert old["summary"]["cumulative_links"]==82 and len(old["residual"])==20
    assert [s["forum_id"] for s in p["sources"]]==["180","181","182","183","184"]
    assert p["new_qualified_links"]==p["new_independent_sources"]==p["official_closures"]==0 and not p["original_assets_published"]
    out=[]
    for s in p["sources"]:
        z=probe(s)
        z["preflight_pet_paths"]=prior_hits(ROOT,p["pet_base"],s["forum_id"])
        z["preflight_governance_paths"]=prior_hits(ROOT/"governance",p["governance"],s["forum_id"])
        out.append(z)
    result={"schema":"stoneage.pet.hf46_adjacent_2004_catalogue_batch2_probe.r1","rows":out,"new_accepted_sources":0,"official_closures":0}
    Path("hf46-adjacent-2004-catalogue-batch2-probe.json").write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(result,ensure_ascii=False))
if __name__=="__main__":
    main()
