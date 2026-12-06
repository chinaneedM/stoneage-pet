"""Replay floor9000 positive groups, saved reward joins, and the alternate Lv1 route."""
import hashlib,json,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
O=json.loads((ROOT/"evidence/asset-comparison/HF17-floor9000-reward-and-alternate-r1.json").read_bytes())
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def pin(root,commit,path,sha):
    b=subprocess.check_output(["git","-C",str(root),"show",commit+":"+path])
    assert blob(b)==sha,path
    return b
a=(ROOT/O["parent"]["path"]).read_bytes()
assert blob(a)==O["parent"]["blob"]
prior=next(r for r in json.loads(a)["rows"] if r["floor"]==9000)
assert prior["dimensions"] is None
ids=prior["template_ids"]
g=O["governance"]
v={p:json.loads(pin(ROOT/"governance",g["commit"],p,s)) for p,s in g["pins"].items()}
def get(s):return next(x for p,x in v.items() if s in p)
reward=get("42-REWARD")["rows"]
cat={r["template_id"]:r for r in get("15-TW75")["pet_flag_1_field_projections"]}
maps={r["floor"]:r for r in get("18-COMPARISON")["rows"]}
hf={r["template_id"]:r for r in get("17-COMPARISON")["rows"]}
assert maps[9000]["status"]=="MISSING" and not maps[9000]["candidates"]
c=O["comparison"]
def n(s):return int(s) if s else -1
def parse(name,w):
    p="gmsv/data/"+name+".txt"
    raw=pin(ROOT/"comparison",c["commit"],p,c["pins"][p])
    rows=[[x.strip() for x in l.strip().split(b",")] for l in raw.splitlines() if l.strip() and not l.lstrip().startswith(b"#")]
    assert all(len(x)==w for x in rows)
    return rows
e,g,a=parse("enemy1",34),parse("group1",24),parse("encount",33)
assert [len(e),len(g),len(a)]==[2958,1392,1197]
em={n(r[3]):r for r in e};gm={n(r[1]):r for r in g}
assert len(em)==len(e) and len(gm)==len(g)
def groups(row):
    out=[]
    for gid,gw in zip(map(n,row[10:20]),map(n,row[20:30])):
        if gid<0 or gw<=0 or gid not in gm:continue
        gr=gm[gid]
        resolved=[i for i in map(n,gr[4:14]) if i>=0 and i in em]
        if not resolved or len(set(resolved))!=len(resolved):continue
        members=[]
        for eid,ew in zip(map(n,gr[4:14]),map(n,gr[14:24])):
            if eid not in em or ew<=0:continue
            r=em[eid];lo,hi=n(r[5]),n(r[6])
            if lo==0:lo=hi
            members.append([eid,n(r[4]),n(r[13]),min(lo,hi),max(lo,hi),ew])
        out.append([gid,gw,members])
    return out
def rect(row):
    x,y,X,Y=map(n,row[2:6])
    return [min(x,X),min(y,Y),max(x,X),max(y,Y)]
f=O["floor9000"]
rr=[(i,r) for i,r in enumerate(a,1) if n(r[1])==9000]
assert len(rr)==1
i,r=rr[0]
assert [i,n(r[0]),rect(r),n(r[9])]==[f["ordinal"],f["index"],f["rect"],f["z"]]
assert groups(r)==f["groups"]
members=[m for _,_,ms in f["groups"] for m in ms]
assert len(members)==17 and len({m[1] for m in members})==17
assert all(m[2:5]==[1,1,1] for m in members)
reward_ids={r["template_id"] for r in reward}
assert set(ids)=={r["template_id"] for r in O["residual"]}
assert {m[1] for m in members}&reward_ids=={12,171,173,274,312}
for q in O["residual"]:
    t=q["template_id"]
    assert cat[t]["name"]==q["name"]
    assert hf[t]["lv1_positive_reference_count"]==q["lv1_positive_reference_count"]
    w=[r for r in reward if r["template_id"]==t]
    if q["reward_instance"] is None:
        assert not w
    else:
        assert len(w)==1
        w=w[0]
        assert w["award_instance_id"]==q["reward_instance"]
        assert w["template_row_fields_sha256"]==cat[t]["row_sha256"]
        assert [s["path"] for s in w["script_refs"]]==q["script_paths"]
        assert w["instance_level"] is None and w["instance_pet_flag"] is None and not w["actual_award_verified"]
routes=[]
for i,r in enumerate(a,1):
    for gid,gw,ms in groups(r):
        for eid,t,p,lo,hi,ew in ms:
            if t==253 and p==1 and lo<=1<=hi:
                routes.append((i,n(r[0]),n(r[1]),gid,gw,eid,ew,lo,hi))
assert routes==[(987,1057,9000,1308,96,332,3,1,1),(1140,1284,400,528,1,1065,1,1,1)]
alt=O["alternate_253"]
r=a[alt["ordinal"]-1]
assert (n(r[0]),n(r[1]),n(r[9]),rect(r))==(alt["index"],alt["floor"],alt["z"],alt["rect"])
m=maps[400]
assert m["status"]=="UNIQUE_HEADER" and len(m["candidates"])==1
m=m["candidates"][0]
assert [m["width"],m["height"]]==alt["dimensions"] and m["blob"]==alt["map_blob"] and m["names"]["gb18030"]==alt["map_name_gb18030"]
w,h=alt["dimensions"]
x,y,X,Y=alt["rect"]
rs=[(i,n(r[9]),rect(r)) for i,r in enumerate(a,1) if n(r[1])==400]
assert len(rs)==alt["floor_encounter_rows"]
count=0
for yy in range(max(0,y),min(Y,h-1)+1):
    for xx in range(max(0,x),min(X,w-1)+1):
        win=min((s for s in rs if s[2][0]<=xx<=s[2][2] and s[2][1]<=yy<=s[2][3]),key=lambda s:(-s[1],s[0]))
        count+=win[0]==alt["ordinal"]
assert count==alt["selected_coordinates"]==10800
assert O["summary"]==dict(residual_templates=6,floor9000_positive_groups=5,floor9000_positive_members=17,floor9000_saved_reward_index_matches=5,residual_with_saved_reward_reference=5,residual_with_same_carrier_alternate_selected_geometry=1,official_closures=0)
print("HF17_FLOOR9000_RESIDUAL_PASS")
