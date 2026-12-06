"""Rebuild all positive Lv1 references for five shadowed HF17 templates.
Independently count selected coordinates by partitioning integer rectangles.
"""
import hashlib
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
O = json.loads((ROOT / "evidence/asset-comparison/HF17-shadowed-level1-alternates-r1.json").read_bytes())

def blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()

def read_pinned(root, path, sha):
    raw = (root / path).read_bytes()
    assert blob(raw) == sha, path
    return raw

def checkout_pinned(root, path, sha, commit):
    raw = subprocess.check_output(["git", "-C", str(root), "show", commit + ":" + path])
    assert blob(raw) == sha, path
    return raw

def n(s):
    return int(s) if s else -1

def parse(raw, width):
    rows = [[x.strip() for x in line.strip().split(b",")] for line in raw.splitlines()
            if line.strip() and not line.lstrip().startswith(b"#")]
    assert all(len(row) == width for row in rows)
    return rows

parent = json.loads(read_pinned(ROOT, O["parent"]["path"], O["parent"]["blob"]))
ids = parent["summary"]["no_selected_template_ids"]
assert ids == [93,95,211,821,1084]
gp = O["governance"]
g = {p: json.loads(checkout_pinned(ROOT / "governance", p, sha, gp["commit"])) for p,sha in gp["pins"].items()}
hf, maps = (g[p] for p in sorted(g))
expected = {r["template_id"]:r["lv1_positive_reference_count"] for r in hf["rows"] if r["template_id"] in ids}
headers = {r["floor"]:r["candidates"] for r in maps["rows"]}
cp = O["comparison"]
data = {p: checkout_pinned(ROOT / "comparison",p,sha,cp["commit"]) for p,sha in cp["pins"].items()}
enemy, group, enc, base = [parse(data["gmsv/data/"+p+".txt"],w) for p,w in
                          [("enemy1",34),("group1",24),("encount",33),("enemybase1",56)]]
assert [len(enemy),len(group),len(enc)] == O["summary"]["source_rows"] == [2958,1392,1197]
assert all(sum(n(row[6]) == tid for row in base) == 1 for tid in ids)
em = {n(row[3]):row for row in enemy}
gm = {n(row[1]):row for row in group}
assert len(em) == len(enemy) and len(gm) == len(group)

def norm(row):
    x,y,X,Y = map(n,row[2:6])
    return min(x,X),min(y,Y),max(x,X),max(y,Y)

def overlap(a,b):
    x,y,X,Y = max(a[0],b[0]),max(a[1],b[1]),min(a[2],b[2]),min(a[3],b[3])
    return (x,y,X,Y) if x<=X and y<=Y else None

areas = [(i,n(row[1]),n(row[9]),norm(row)) for i,row in enumerate(enc,1)]
assert all(z > 0 for _,_,z,_ in areas)

def selected(i, floor, z, rect, m):
    clip = overlap(rect,(0,0,m["width"]-1,m["height"]-1))
    if clip is None:
        return 0
    x,y,X,Y = clip
    blockers = [t for j,f,p,r in areas if f==floor and (p>z or p==z and j<i)
                if (t:=overlap(clip,r)) is not None]
    xs = sorted({x,X+1} | {v for a in blockers for v in (a[0],a[2]+1)})
    ys = sorted({y,Y+1} | {v for a in blockers for v in (a[1],a[3]+1)})
    return sum((xx2-xx)*(yy2-yy) for xx,xx2 in zip(xs,xs[1:])
               for yy,yy2 in zip(ys,ys[1:])
               if not any(a<=xx<=c and b<=yy<=d for a,b,c,d in blockers))

out = {str(t):[] for t in ids}
for i,row in enumerate(enc,1):
    floor,z,rect = n(row[1]),n(row[9]),norm(row)
    for gid,gw in zip(map(n,row[10:20]),map(n,row[20:30])):
        if gid<0 or gw<=0 or gid not in gm:
            continue
        gr = gm[gid]
        resolved = [v for v in map(n,gr[4:14]) if v>=0 and v in em]
        if not resolved or len(set(resolved))!=len(resolved):
            continue
        for eid,ew in zip(map(n,gr[4:14]),map(n,gr[14:24])):
            if eid not in em or ew<=0:
                continue
            e=em[eid]
            tid=n(e[4])
            if tid not in ids or n(e[13])!=1:
                continue
            lo,hi=n(e[5]),n(e[6])
            if lo==0:
                lo=hi
            if not min(lo,hi)<=1<=max(lo,hi):
                continue
            assert floor in headers and headers[floor]
            out[str(tid)].append([i,n(row[0]),floor,gid,eid,
                                  [selected(i,floor,z,rect,m) for m in headers[floor]]])
assert {int(t):len(v) for t,v in out.items()} == expected
assert out == O["rows"]
has = {int(t):sum(any(r[-1]) for r in v) for t,v in out.items()}
assert has == {93:0,95:0,211:12,821:12,1084:0}
assert sum(map(len,out.values())) == O["summary"]["references"] == 33
assert sum(has.values()) == O["summary"]["references_with_selected_coordinates"] == 24
assert O["summary"]["templates_with_selected_coordinates"] == [t for t in ids if has[t]]
assert O["summary"]["templates_without_selected_coordinates"] == [t for t in ids if not has[t]]
assert O["summary"]["official_closures"] == 0
print("HF17_SHADOWED_ALTERNATES_PASS",has)
