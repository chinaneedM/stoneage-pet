"""Verify exact 2002 overlap, decimal arithmetic, and evidence limits."""
import hashlib,json
from decimal import Decimal
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
o=json.loads((ROOT/"evidence/source-screen/CN2003-growth-compilation-overlap.json").read_bytes())
raw=(ROOT/o["prior"]["path"]).read_bytes()
assert hashlib.sha1(b"blob "+str(len(raw)).encode()+bytes(1)+raw).hexdigest()==o["prior"]["blob"]
prior=json.loads(raw)
assert o["source"]["url"]=="https://news.17173.com/z/stoneage/content/2003-9-24/n973_890114.html?_platform=PC"
assert o["source"]["raw_sha256"] is None
counts={"ABOVE":0,"WITHIN":0,"BELOW":0}
lines=[]
for r in o["rows"]:
    p=prior["rows"][r["prior_row_index"]]
    assert p["source_id"]==o["prior"]["source_id"] and p["name"]==r["name"]
    assert p["reported_growth_interval"]==r["prior_growth_interval"]
    lo,hi=map(lambda v:Decimal(str(v)),r["prior_growth_interval"])
    v=Decimal(r["total_growth_literal"])
    assert Decimal(r["hp_growth_literal"])>0
    relation="ABOVE" if v>hi else "BELOW" if v<lo else "WITHIN"
    assert relation==r["numeric_relation"]
    counts[relation]+=1
    lines.append(r["line"])
    assert r["stage"]=="UNREBORN_SECTION_AS_PRINTED"
    assert r["level_endpoints"] is None and r["original_stat_panels"] is None
    assert not r["official_growth_verified"]
assert lines==[37,38,43,44,45,81,82,83,85,86,87,88,89,90,93,94,95,96,97,98,102,103,113,114,136]
assert len(set(lines))==25
assert set(r["name"] for r in o["rows"])==set(p["name"] for p in prior["rows"])
assert o["summary"]==dict(selected_reported_rate_pairs=25,distinct_labels=15,numeric_relation=counts,new_paired_stat_endpoints=0,official_closures=0)
assert o["source"]["prior_reference_status"]=="KNOWN_HISTORIC_SOURCE_FIELD_EXTRACTION_NOT_NEW_SOURCE"
assert o["source_dedup"]["new_independent_source_count"]==0
GOV=ROOT/"governance"
for path,sha in o["prior_source_refs"].items():
    raw=(GOV/path).read_bytes()
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+bytes(1)+raw).hexdigest()==sha,path
    assert b"n973_890114" in raw
prior_source=json.loads((GOV/"research/pets/PET-HIGH-FIRST-11-2003-SHEEP-YEAR-PC-SOURCES-R1.json").read_bytes())
assert o["source"]["prior_current_response_sha256"].encode() in (GOV/"research/pets/PET-HIGH-FIRST-11-2003-SHEEP-YEAR-PC-SOURCES-R1.json").read_bytes()
import sys
sys.path.insert(0,str(ROOT/"tools"))
from pet_source_url_preflight import report
pre=report(o["source"]["url"],ROOT,ref=o["source_dedup"]["active_base"],archive=GOV,archive_ref=o["source_dedup"]["historical_base"])
assert pre["historical"]["status"]=="PRIOR_REFERENCE_FOUND"
assert len(pre["historical"]["hits"])>0
print("CN2003_COMPILATION_OVERLAP_PASS",counts,"prior URL hits",len(pre["active"]["hits"]),len(pre["historical"]["hits"]))
