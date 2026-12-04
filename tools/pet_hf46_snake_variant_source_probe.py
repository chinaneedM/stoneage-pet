"""Probe two snake catalogue sources using existing bounded HTTP and prior-ID functions."""
import hashlib
import json
from pathlib import Path
from pet_hf46_dojo_jellyfish_source_probe import probe, prior_hits
ROOT=Path(__file__).resolve().parents[1]
def load(repo, p):
    raw=(repo/p["path"]).read_bytes()
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==p["blob"]
    return json.loads(raw)
def main():
    p=json.loads((ROOT/"evidence/source-screen/HF46-snake-variant-source-probe-plan-r1.json").read_bytes())
    old=load(ROOT,p["prior"])
    master=load(ROOT/"governance",p["master"])
    variants=load(ROOT/"governance",p["variants"])
    fields=("template_id","name","row_sha256","elements","graphic","skill_slot_capacity")
    rows=[{k:y[k] for k in fields} for i in (135,136,993,994) for y in master["pet_flag_1_field_projections"] if y["template_id"]==i]
    assert rows==p["rows"] and len(rows)==4
    assert [x["elements"] for x in rows]==[[90,10,0,0],[0,0,90,10],[70,0,0,30],[30,70,0,0]]
    assert len({x["graphic"] for x in rows})==4
    for y in rows[:2]:
        assert any(x["template_id"]==y["template_id"] and x["row_sha256"]==y["row_sha256"] for x in old["residual"])
    for y in rows[2:]:
        assert any(x["template_id"]==y["template_id"] and x["row_sha256"]==y["row_sha256"] for x in variants["rows"])
    assert old["summary"]["cumulative_links"]==81 and len(old["residual"])==21
    assert p["new_qualified_links"]==p["new_independent_sources"]==p["official_closures"]==0 and not p["original_assets_published"]
    out=[]
    for s in p["sources"]:
        z=probe(s)
        z["preflight_pet_paths"]=prior_hits(ROOT,p["pet_base"],s["forum_id"])
        z["preflight_governance_paths"]=prior_hits(ROOT/"governance",p["governance"],s["forum_id"])
        out.append(z)
    result={"schema":"stoneage.pet.hf46_snake_variant_source_probe.r1","rows":out,"new_accepted_sources":0,"official_closures":0}
    Path("hf46-snake-variant-source-probe.json").write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(result,ensure_ascii=False))
if __name__=="__main__":
    main()
