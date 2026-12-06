"""Replay all matching rectangles and positive target refs at five documentary points."""
import hashlib,json,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
O=json.loads((ROOT/"evidence/source-screen/HF17-three-shadowed-period-coordinate-crosswalk.json").read_bytes())
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def pinned(root,commit,path,sha):
    b=subprocess.check_output(["git","-C",str(root),"show",commit+":"+path])
    assert blob(b)==sha,path
    return b
def n(s):return int(s) if s else -1
def parse(b,w):
    r=[[x.strip() for x in l.strip().split(b",")] for l in b.splitlines() if l.strip() and not l.lstrip().startswith(b"#")]
    assert all(len(x)==w for x in r)
    return r
a=(ROOT/O["parent"]["path"]).read_bytes()
assert blob(a)==O["parent"]["blob"]
assert json.loads(a)["summary"]["templates_without_selected_coordinates"]==[93,95,1084]
g=O["governance"]
v={p:pinned(ROOT/"governance",g["commit"],p,s) for p,s in g["pins"].items()}
cat=json.loads(v["research/pets/PET-HIGH-FIRST-15-TW75-MASTER-FIELD-CATALOG-R1.json"])
names={r["template_id"]:r["name"] for r in cat["pet_flag_1_field_projections"]}
assert [names[i] for i in (93,95,1084)]==["邦浦洛斯","布魯頓","奧特普"]
maps={r["floor"]:r["candidates"] for r in json.loads(v["research/pets/PET-HIGH-FIRST-18-COMPARISON-MAP-HEADERS-R1.json"])["rows"]}
quest=v["docs/specs/STONEAGE-CN2003-FIVE-BROTHERS-SOURCE-R1.md"].decode()
assert "布鲁顿" in quest and "邦浦洛斯" in quest
c=O["comparison"]
data={p:pinned(ROOT/"comparison",c["commit"],p,s) for p,s in c["pins"].items()}
e,g,a=[parse(data["gmsv/data/"+p+".txt"],w) for p,w in [("enemy1",34),("group1",24),("encount",33)]]
assert [len(e),len(g),len(a)]==[2958,1392,1197]
em={n(r[3]):r for r in e};gm={n(r[1]):r for r in g}
assert len(em)==len(e) and len(gm)==len(g)
def refs(r,tid):
    out=[]
    for gid,gw in zip(map(n,r[10:20]),map(n,r[20:30])):
        if gid<0 or gw<=0 or gid not in gm:continue
        gr=gm[gid]
        resolved=[i for i in map(n,gr[4:14]) if i>=0 and i in em]
        if not resolved or len(set(resolved))!=len(resolved):continue
        for eid,ew in zip(map(n,gr[4:14]),map(n,gr[14:24])):
            if eid not in em or ew<=0:continue
            er=em[eid]
            if n(er[4])!=tid or n(er[13])!=1:continue
            lo,hi=n(er[5]),n(er[6])
            if lo==0:lo=hi
            out.append([gid,eid,min(lo,hi),max(lo,hi),gw,ew])
    return out
count_lv1=count_non=0
for tid,f,x,y,src,expected in O["points"]:
    assert len(maps[f])==1
    m=maps[f][0]
    assert 0<=x<m["width"] and 0<=y<m["height"]
    found=[]
    for i,r in enumerate(a,1):
        X,Y,U,V=map(n,r[2:6])
        if n(r[1])==f and min(X,U)<=x<=max(X,U) and min(Y,V)<=y<=max(Y,V):
            found.append([i,n(r[0]),n(r[9]),refs(r,tid)])
    found.sort(key=lambda r:(-r[2],r[0]))
    assert found==expected,(tid,x,y,found)
    winner=found[0][-1]
    count_lv1+=any(r[2]<=1<=r[3] for r in winner)
    count_non+=any(r[2]>1 for r in winner)
assert len(O["points"])==5 and count_lv1==0 and count_non==4
assert O["summary"]["official_closures"]==0
print("HF17_PERIOD_POINT_CROSSWALK_PASS",count_lv1,count_non)
