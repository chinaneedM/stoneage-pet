"""Read pinned forum pages, bounded contextual anchors and prior URL occurrences."""
import hashlib
import html.parser
import json
import re
import subprocess
import urllib.request
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
PLAN=ROOT/"evidence/source-screen/HF46-mera-forum-text-readback-plan-r1.json"
def git_blob(path):
    data=(ROOT/path).read_bytes()
    return hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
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
    a={"url":s["url"],"forum_id":s["forum_id"],"status":"BLOCKED","source_accepted":False}
    try:
        req=urllib.request.Request(s["url"],headers={"User-Agent":"Mozilla/5.0","Accept-Encoding":"identity"})
        with urllib.request.urlopen(req,timeout=20) as f:
            raw=f.read(2*1024*1024+1); a.update(http_status=f.status,resolved=f.geturl(),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
        if len(raw)!=s["bytes"] or a["sha256"]!=s["sha256"]:
            a["status"]="BYTE_PIN_CHANGED"; return a
        parser=Visible(); parser.feed(raw.decode("utf-8-sig"))
        lines=[re.sub(r"\s+"," ",x).strip() for x in "".join(parser.parts).splitlines()]
        lines=[x for x in lines if x]
        a["visible_line_count"]=len(lines)
        a["status"]="PINNED_BODY_ANCHORS"
        # Short visible-text anchors for human review, not an automatic source acceptance.
        # Keep raw pages out of repository and restrict emitted context.
        terms=["美拉","夕姬與洛林","恐龍博士","玄武","地10","地 10","孵化","美拉蛋"]
        hits=[]
        for i,line in enumerate(lines):
            for term in terms:
                if term not in line: continue
                k=line.index(term)
                hits.append({"line":i,"term":term,"line_sha256":hashlib.sha256(line.encode()).hexdigest(),
                             "anchor":line[max(0,k-20):k+len(term)+28]})
                break
        a["anchors"]=hits[:35]
        a["anchor_count"]=len(hits)
        a["date_like_lines"]=[{"line":i,"date":m.group(0)} for i,x in enumerate(lines) if (m:=re.search(r"(?:19|20)\d{2}[-/.年]\d{1,2}[-/.月]\d{1,2}",x))][:15]
    except Exception as e:
        a.update(error_type=type(e).__name__,error=str(e)[:200])
    return a
def main():
    r=json.loads(PLAN.read_bytes())
    assert git_blob(r["prior"]["path"])==r["prior"]["blob"]
    prior=json.loads((ROOT/r["prior"]["path"]).read_bytes())
    assert [s["url"] for s in r["sources"]]==[s["url"] for s in prior["indexed_leads"]]
    assert len(r["sources"])==3 and all(s["status"]==200 and not s["source_accepted"] for s in r["sources"])
    assert r["new_independent_sources"]==r["new_qualified_links"]==r["official_closures"]==0
    out=[]
    for s in r["sources"]:
        a=probe(s)
        try:
            a["preflight_pet_paths"]=prior_hits(ROOT,r["novelty_scan_pet_base"],s["forum_id"])
            a["preflight_governance_paths"]=prior_hits(ROOT/"governance",r["governance"],s["forum_id"])
        except Exception as e:
            a["preflight_error"]=str(e)[:200]
        out.append(a)
    result={"schema":"stoneage.pet.hf46_mera_forum_body_probe.r1","rows":out,"new_accepted_sources":0,"official_closures":0}
    Path("hf46-mera-forum-body-probe.json").write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(result,ensure_ascii=False))
if __name__=="__main__":
    main()
