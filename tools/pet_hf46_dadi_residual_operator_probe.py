"""Bounded readback of a pinned operator list; emit metadata, never raw HTML."""
import argparse
import hashlib
import html.parser
import json
import re
import unicodedata
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PLAN = ROOT / "evidence/asset-comparison/HF46-dadi-residual-operator-probe-plan-r1.json"

def sha(data):
    return hashlib.sha256(data).hexdigest()

def load_blob(path, expected):
    data = (ROOT / path).read_bytes()
    assert hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest() == expected
    return json.loads(data)

def normalize(s):
    return " ".join(unicodedata.normalize("NFKC", s).split())

class Div:
    def __init__(self, parent=None):
        self.parent = parent
        self.children = []
        self.parts = []
    def value(self):
        return normalize("".join(self.parts))

class Parser(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.root = Div()
        self.current = self.root
        self.divs = []
        self.ignored = 0
    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.ignored += 1
        if self.ignored:
            return
        if tag == "div":
            node = Div(self.current)
            self.current.children.append(node)
            self.current = node
            self.divs.append(node)
        if tag == "br":
            self.handle_data(" ")
    def handle_endtag(self, tag):
        if tag in ("script", "style") and self.ignored:
            self.ignored -= 1
            return
        if not self.ignored and tag == "div" and self.current.parent is not None:
            self.current = self.current.parent
    def handle_data(self, data):
        if self.ignored:
            return
        node = self.current
        while node is not None:
            node.parts.append(data)
            node = node.parent

def descendants(node):
    out = []
    for child in node.children:
        out.append(child)
        out.extend(descendants(child))
    return out

def match_name(line, name):
    # Do not let a short name match a longer same-prefix pet.
    return bool(re.match(r"^" + re.escape(normalize(name)) + r"(?:$|[\s:：\-–—(（])", line))

def locate(text, count, controls):
    parser = Parser()
    parser.feed(text)
    candidates = set()
    for parent in [parser.root, *parser.divs]:
        all_nodes = descendants(parent)
        for nodes in (parent.children, all_nodes, [d for d in all_nodes if not d.children]):
            lines = tuple(d.value() for d in nodes)
            for seq in (lines, tuple(x for x in lines if x)):
                if len(seq) == count and all(match_name(seq[int(i)], name) for i, name in controls.items()):
                    candidates.add(seq)
    if len(candidates) != 1:
        raise ValueError("position controls did not establish one unique sequence")
    return next(iter(candidates))

def verify_plan():
    plan = json.loads(PLAN.read_bytes())
    old = load_blob(plan["prior"]["path"], plan["prior"]["blob"])
    op = plan["operator_prior"]
    prior = load_blob(op["path"], op["blob"])
    source = next(x for x in prior["sources"] if x["id"] == op["source_id"])
    assert op["url"] == source["url"] == "http://www.stoneage.com.tw/news.php?id=259"
    assert op["expected_bytes"] == source["readback"]["bytes"]
    assert op["expected_sha256"] == source["readback"]["sha256"]
    assert plan["expected_body_div_positions"] == prior["operator_list_readback"]["operator_body_div_positions"]
    assert len(old["residual"]) == 22
    roles = {x["template_id"] for x in old["role_candidates"]}
    targets = [x for x in old["residual"] if x["template_id"] not in roles] + [x for x in old["residual"] if x["template_id"] == 1140]
    assert plan["targets"] == [{k:x[k] for k in ("template_id", "name", "row_sha256")} for x in targets]
    assert len(targets) == 15
    assert plan["new_acquisition_links"] == plan["official_closures"] == plan["new_independent_sources"] == 0
    assert not plan["original_assets_published"]
    return plan

def self_test():
    text = "<div><div>甲</div><div>乙-地點</div><div>乙二</div></div>"
    rows = locate(text, 3, {"0":"甲","1":"乙"})
    assert rows == ("甲", "乙-地點", "乙二")
    assert not match_name(rows[2], "乙")
    try:
        locate(text, 3, {"0":"不存在"})
    except ValueError:
        pass
    else:
        raise AssertionError("bad controls accepted")

def probe(plan):
    op = plan["operator_prior"]
    result = {"schema":"stoneage.pet.hf46_dadi_residual_operator_probe_result.r1",
              "url":op["url"],"expected_sha256":op["expected_sha256"],
              "status":"BLOCKED","attempts":[],"rows":[],"new_acquisition_links":0,
              "official_closures":0,"raw_payload_published":False}
    for url in (op["url"], op["url"].replace("http://", "https://", 1)):
        try:
            req = urllib.request.Request(url, headers={"User-Agent":"Mozilla/5.0","Accept-Encoding":"identity"})
            with urllib.request.urlopen(req, timeout=15) as f:
                raw = f.read(1024 * 1024 + 1)
                final = f.geturl()
                status = f.status
            attempt = {"requested":url,"resolved":final,"status":status,"bytes":len(raw),"sha256":sha(raw)}
            result["attempts"].append(attempt)
        except Exception as e:
            result["attempts"].append({"requested":url,"error_type":type(e).__name__,"error":str(e)[:200]})
            continue
        if len(raw) != op["expected_bytes"] or sha(raw) != op["expected_sha256"]:
            continue
        for encoding in ("utf-8-sig","cp950"):
            try:
                text = raw.decode(encoding)
                seq = locate(text, plan["expected_body_div_positions"], plan["control_positions"])
            except (UnicodeError, ValueError):
                continue
            result["status"] = "PINNED_BYTES_AND_POSITIONS_VERIFIED"
            result["encoding"] = encoding
            result["source_sha256"] = sha(raw)
            for target in plan["targets"]:
                hits = [{"position":i,"literal":row,"previous":seq[i-1] if i else None,
                         "next":seq[i+1] if i+1<len(seq) else None}
                        for i,row in enumerate(seq) if match_name(row,target["name"])]
                result["rows"].append({"template_id":target["template_id"],"name":target["name"],
                                       "row_sha256":target["row_sha256"],"name_positions":hits,
                                       "same_deployment_verified":False,"official_acquisition_verified":False})
            return result
        result["status"] = "PINNED_BYTES_POSITION_CONTROLS_BLOCKED"
    return result

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--probe",action="store_true")
    p.add_argument("--output",type=Path,default=Path("hf46-dadi-residual-probe.json"))
    args=p.parse_args()
    self_test()
    plan=verify_plan()
    if args.probe:
        result=probe(plan)
        args.output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
        print(json.dumps(result,ensure_ascii=False))
    else:
        print("PET_HF46_DADI_RESIDUAL_PROBE_PLAN_PASS")

if __name__ == "__main__":
    main()
