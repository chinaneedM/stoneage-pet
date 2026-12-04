"""Bounded direct source read and exact prior-ID preflight for four residual targets."""
import hashlib
import html.parser
import json
import re
import subprocess
import urllib.request
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
PLAN=ROOT/"evidence/source-screen/HF46-dojo-jellyfish-source-probe-plan-r1.json"
class Visible(html.parser.HTMLParser):
    blocks={"div","p","li","tr","td","br","h1","h2","h3","title","section","article","blockquote"}
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts=[]; self.skip=0
    def handle_starttag(self,tag,attrs):
        if tag in ("script","style"): self.skip+=1
        if not self.skip and tag in self.blocks: self.parts.append("\n")
    def handle_endtag(self,tag):
        if tag in ("script","style") and self.skip: self.skip-=1
        if not self.skip and tag in self.blocks: self.parts.append("\n")
    def handle_data(self,data):
        if not self.skip: self.parts.append(data)
def prior_hits(repo,ref,forum_id):
    pattern=r"(sn=|sn%3[Dd]|sn&#61;|snA=)"+forum_id+r"([^0-9]|$)"
    p=subprocess.run(["git","-C",str(repo),"grep","-I","-l","-E",pattern,ref,"--","."],text=True,capture_output=True)
    if p.returncode not in (0,1): raise RuntimeError(p.stderr[:300])
    return p.stdout.splitlines()
def probe(s):
    out={"id":s["id"],"url":s["url"],"forum_id":s["forum_id"],"status":"BLOCKED","source_accepted":False}
    try:
        req=urllib.request.Request(s["url"],headers={"User-Agent":"Mozilla/5.0","Accept-Encoding":"identity"})
        with urllib.request.urlopen(req,timeout=20) as f:
            raw=f.read(2*1024*1024+1); out.update(http_status=f.status,resolved=f.geturl(),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
        if len(raw)>2*1024*1024: raise ValueError("response too large")
        parser=Visible(); parser.feed(raw.decode("utf-8-sig"))
        lines=[re.sub(r"\s+"," ",x).strip() for x in "".join(parser.parts).splitlines()]
        lines=[x for x in lines if x]
        out["visible_line_count"]=len(lines); out["status"]="BODY_READ"
        hits=[]
        for i,line in enumerate(lines):
            for term in s["terms"]:
                if term not in line: continue
                k=line.index(term)
                hits.append({"line":i,"term":term,"line_sha256":hashlib.sha256(line.encode()).hexdigest(),"anchor":line[max(0,k-18):k+len(term)+24]})
                break
        out["anchors"]=hits[:40]; out["anchor_count"]=len(hits)
        out["date_like_lines"]=[{"line":i,"date":m.group(0)} for i,x in enumerate(lines) if (m:=re.search(r"(?:19|20)\d{2}[-/.年]\d{1,2}[-/.月]\d{1,2}",x))][:30]
    except Exception as e:
        out.update(error_type=type(e).__name__,error=str(e)[:200])
    return out
def main():
    r=json.loads(PLAN.read_bytes())
    raw=(ROOT/r["prior"]["path"]).read_bytes()
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==r["prior"]["blob"]
    prior=json.loads(raw)
    assert prior["summary"]["cumulative_links"]==81 and len(prior["residual"])==21
    expected=[{k:x[k] for k in ("template_id","name","row_sha256")} for x in prior["residual"] if x["template_id"] in (1075,1076,1099,1103)]
    assert r["targets"]==expected and len(expected)==4
    assert r["new_independent_sources"]==r["new_qualified_links"]==r["official_closures"]==0
    assert not r["original_assets_published"]
    rows=[]
    for s in r["sources"]:
        out=probe(s)
        try:
            out["preflight_pet_paths"]=prior_hits(ROOT,r["pet_base"],s["forum_id"])
            out["preflight_governance_paths"]=prior_hits(ROOT/"governance",r["governance"],s["forum_id"])
        except Exception as e:
            out["preflight_error"]=str(e)[:200]
        rows.append(out)
    result={"schema":"stoneage.pet.hf46_dojo_jellyfish_source_probe.r1","rows":rows,"new_accepted_sources":0,"official_closures":0}
    Path("hf46-dojo-jellyfish-source-probe.json").write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(result,ensure_ascii=False))
if __name__=="__main__":
    main()
