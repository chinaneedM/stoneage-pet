"""Replay source-compatible Dadi identity crosswalk and bounded forum availability probe."""
import argparse
import hashlib
import html.parser
import json
import re
import urllib.request
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def load(path,blob):
    raw=(ROOT/path).read_bytes()
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==blob,path
    return json.loads(raw)
def face(x):
    return x.get("portrait_alias",x.get("face"))
def verify():
    r=json.loads((ROOT/"evidence/asset-comparison/HF46-dadi-route-identity-crosswalk-r1.json").read_bytes())
    prev=load(r["prior"]["path"],r["prior"]["blob"])
    prior={x["template_id"]:x for x in prev["rows"]}
    pet={p:load(p,b) for p,b in r["pet_source_pins"].items()}
    gov={p:load("governance/"+p,b) for p,b in r["governance_pins"].items()}
    m={x["template_id"]:x for x in gov["research/pets/PET-HIGH-FIRST-15-TW75-MASTER-FIELD-CATALOG-R1.json"]["pet_flag_1_field_projections"]}
    c={x["template_id"]:x for x in gov["research/pets/PET-HIGH-FIRST-92-DATED-CATALOGUE-CROSSWALK-R1.json"]["rows"]}
    assert [x["template_id"] for x in r["rows"]]==[797,809,822]
    for x in r["rows"]:
        t=x["template_id"]; v=m[t]; q=prior[t]; z=c[t]
        cat=x["catalogue"]; section,i=cat["pointer"]; a=pet[cat["path"]][section][i]
        candidate=next(y for y in a["candidate_comparisons"] if y["template_id"]==t)
        assert x["name"]==q["name"]==v["name"]==a["name"]
        assert x["row_sha256"]==q["row_sha256"]==v["row_sha256"]==candidate["row_sha256"]==z["template_row_sha256"]
        assert x["operator_route"]==q["name_positions"][0]
        assert cat["elements"]==v["elements"]==[10*n for n in a["reported_element_points"]]
        assert cat["capacity"]==v["skill_slot_capacity"]==a["reported_capacity"]
        assert cat["acquisition"]==a.get("reported_level1_acquisition_context",a.get("reported_acquisition_context"))
        assert cat["habitat"]==a.get("reported_habitat")
        cn,tw=a["cn_compiled_positions"][0],a["tw_compiled_positions"][0]
        assert x["shared_cn_tw_portrait_alias"]==face(cn)==face(tw)
        assert x["cn_record_sha256"]==cn["row_sha256"] and x["tw_record_sha256"]==tw["row_sha256"]
        assert x["graphic"]==v["graphic"]==z["refs"][0]["graphic"]
        assert x["crosswalk_grade"]==z["grade"]=="UNIQUE_NAME_GRAPHIC_ELEMENT_COMPATIBLE"
        assert x["master_comparison_status"]==v["comparison_status"]
        assert x["retain_residual"] and not x["official_acquisition_verified"]
    x=r["mera"]; v=m[1140]; q=prior[1140]
    assert x["row_sha256"]==q["row_sha256"]==v["row_sha256"] and x["operator_route"]==q["name_positions"][0]
    assert x["graphic"]==v["graphic"] and x["elements"]==v["elements"] and x["capacity"]==v["skill_slot_capacity"]
    assert x["tw85_native_graphic_names"]==v["tw85_native_graphic_names"] and set(v["tw85_native_graphic_names"].values())=={"美拉"}
    assert x["master_comparison_status"]==v["comparison_status"]=="SAME_ID_DIFFERENT_TAIL"
    assert x["retain_residual"] and not x["official_acquisition_verified"]
    assert prev["summary"]["qualified_index_links"]==80 and prev["summary"]["residual"]==22
    assert r["summary"]==dict(ordinary_compatible_crosswalks=3,native_graphic_compatible_mera=1,qualified_index_links=80,residual=22,new_qualified_links=0,new_independent_sources=0,official_closures=0)
    assert not r["original_assets_published"]
    return r
class Visible(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True); self.parts=[]; self.skip=0
    def handle_starttag(self,tag,attrs):
        if tag in ("script","style"): self.skip+=1
    def handle_endtag(self,tag):
        if tag in ("script","style") and self.skip: self.skip-=1
    def handle_data(self,data):
        if not self.skip: self.parts.append(data)
def probe(r):
    out=[]
    for lead in r["indexed_leads"]:
        a={"url":lead["url"],"source_accepted":False}
        try:
            req=urllib.request.Request(lead["url"],headers={"User-Agent":"Mozilla/5.0","Accept-Encoding":"identity"})
            with urllib.request.urlopen(req,timeout=15) as f:
                raw=f.read(2*1024*1024+1); a.update(status=f.status,resolved=f.geturl(),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
            if len(raw)>2*1024*1024: raise ValueError("response too large")
            parser=Visible(); parser.feed(raw.decode("utf-8-sig"))
            text=re.sub(r"\s+","", " ".join(parser.parts))
            a["visible_term_counts"]={term:text.count(re.sub(r"\s+","",term)) for term in lead["terms"]}
        except Exception as e:
            a.update(error_type=type(e).__name__,error=str(e)[:200])
        out.append(a)
    print(json.dumps({"schema":"stoneage.pet.mera_forum_availability_probe.r1","rows":out,"new_accepted_sources":0},ensure_ascii=False))
if __name__=="__main__":
    p=argparse.ArgumentParser(); p.add_argument("--probe",action="store_true")
    args=p.parse_args(); r=verify()
    print("PET_HF46_DADI_ROUTE_IDENTITY_PASS")
    if args.probe: probe(r)
