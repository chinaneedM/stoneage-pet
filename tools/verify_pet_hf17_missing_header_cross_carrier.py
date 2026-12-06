"""Verify cross-carrier evidence pins and conditional rectangle geometry using disjoint boundary cells."""
import hashlib,json,re,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
O=json.loads((ROOT/"evidence/asset-comparison/HF17-missing-header-cross-carrier-dimensions-r1.json").read_bytes())
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def pin(root,commit,path,sha):
    b=subprocess.check_output(["git","-C",str(root),"show",commit+":"+path])
    assert blob(b)==sha,path
    return b
a=(ROOT/O["parent"]["path"]).read_bytes()
assert blob(a)==O["parent"]["blob"]
missing={}
for r in json.loads(a)["rows"]:
    if r["status"]=="NO_HEADER":
        missing.setdefault(r["floor"],[]).append(r["template_id"])
assert sorted(missing)==[816,8016,9000]
g=O["governance"]
v={p:pin(ROOT/"governance",g["commit"],p,s) for p,s in g["pins"].items()}
m=json.loads(v["research/pets/PET-HIGH-FIRST-18-COMPARISON-MAP-HEADERS-R1.json"])
assert all(r["status"]=="MISSING" and not r["candidates"] for r in m["rows"] if r["floor"] in missing)
assert {r["floor"] for r in m["rows"] if r["floor"] in missing}==set(missing)
i=v["research/recovered/STONEAGE-HISTORICAL-MAPEXE-INVENTORY-R1.txt"].decode()
assert O["period_archive"]["archive_sha256"] in i.splitlines()[0]
assert O["period_archive"]["url"] in i.splitlines()[0]
d=json.loads(v["research/recovered/STONEAGE-MAP-SCENE-MODULE-04-955-ORIGINAL-DAT-4166-RD-PIXEL-INDEX-R1.json"])
assert d["provenance"]["original_mixed25_community_RAR_sha256"]==O["mixed_client_archive_sha256"]
assert d["per_floor_source_row_columns"][:5]==["original_DAT_file_basename","source_file_bytes","source_full_file_SHA256","original_header_width","original_header_height"]
mi={}
for line in i.splitlines():
    if line.startswith("DAT|"):
        q=dict(x.split("=",1) for x in line.split("|")[1:])
        name=q["path"].rsplit("/",1)[-1].lower()
        if name in ("816.dat","8016.dat","9000.dat"):
            assert name not in mi
            mi[name]=q
md={}
for row in d["per_floor_source_rows"]:
    name=row[0].lower()
    if name in ("816.dat","8016.dat","9000.dat"):
        assert name not in md
        md[name]=row
assert set(mi)==set(md)=={"816.dat","8016.dat"}
c=O["comparison"]
raw=pin(ROOT/"comparison",c["commit"],"gmsv/data/encount.txt",c["pins"]["gmsv/data/encount.txt"])
rows=[]
for l in raw.splitlines():
    if not l.strip() or l.lstrip().startswith(b"#"):continue
    t=[x.strip() for x in l.strip().split(b",")]
    assert len(t)==33
    f=int(t[1])
    x,y,X,Y=map(int,t[2:6])
    rows.append((f,[len(rows)+1,int(t[0]),int(t[9]),[min(x,X),min(y,Y),max(x,X),max(y,Y)]]))
assert len(rows)==1197
for r in O["rows"]:
    f=r["floor"]
    assert r["template_ids"]==missing[f]
    rr=[x for k,x in rows if k==f]
    assert rr==r["area_rows"]
    target=next(x for x in rr if x[0]==r["target_ordinal"])
    if r["dimensions"] is None:
        assert f==9000 and r["conditional_winner_coordinates"] is None
        continue
    name=r["source_filename"]
    w,h=r["dimensions"]
    a=mi[name];b=md[name]
    assert a["valid_three_layer"]=="1"
    assert [int(a["size"]),a["sha256"],int(a["width"]),int(a["height"])]==b[1:5]==[r["source_bytes"],r["matching_full_file_sha256"],w,h]
    x,y,X,Y=target[3]
    x,y,X,Y=max(0,x),max(0,y),min(w-1,X),min(h-1,Y)
    assert x<=X and y<=Y
    xs=sorted({x,X+1}|{max(x,min(X+1,t)) for z in rr for t in (z[3][0],z[3][2]+1)})
    ys=sorted({y,Y+1}|{max(y,min(Y+1,t)) for z in rr for t in (z[3][1],z[3][3]+1)})
    counts={}
    for x1,x2 in zip(xs,xs[1:]):
        for y1,y2 in zip(ys,ys[1:]):
            winner=min((z for z in rr if z[3][0]<=x1<=z[3][2] and z[3][1]<=y1<=z[3][3]),key=lambda z:(-z[2],z[0]))
            k=str(winner[0]);counts[k]=counts.get(k,0)+(x2-x1)*(y2-y1)
    assert counts==r["conditional_winner_coordinates"]
    assert sum(counts.values())==(X-x+1)*(Y-y+1)==r["conditional_clipped_coordinates"]
assert O["summary"]==dict(same_carrier_header_missing_templates=13,distinct_missing_floors=3,cross_carrier_exact_hash_matches=2,templates_with_conditional_dimension_evidence=7,templates_without_dimension_evidence_in_checked_inventories=6,official_closures=0)
print("HF17_MISSING_HEADER_CROSS_CARRIER_PASS")
