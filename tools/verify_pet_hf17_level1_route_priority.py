"""Independently replay first-reference static priority using rectangle subtraction."""
import hashlib,json,re,subprocess
from pathlib import Path
from collections import Counter
ROOT=Path(__file__).resolve().parents[1]
COMP=ROOT/"comparison"
o=json.loads((ROOT/"evidence/asset-comparison/HF17-first-level1-route-priority-r1.json").read_bytes())
def hashblob(raw):
    return hashlib.sha1(b"blob "+str(len(raw)).encode()+bytes(1)+raw).hexdigest()
raw=(ROOT/o["parent"]["path"]).read_bytes()
assert hashblob(raw)==o["parent"]["blob"]
geo=json.loads(raw)
files={}
for path,sha in o["comparison"]["source_pins"].items():
    raw=subprocess.check_output(["git","-C",str(COMP),"show",o["comparison"]["commit"]+":"+path])
    assert hashblob(raw)==sha,path
    files[path]=raw
e=re.sub(rb"\s+",b"",files["gmsv/src/char/encount.c"])
u=re.sub(rb"\s+",b"",files["gmsv/src/util.c"])
assert b"#defineENCOUNT_ENEMYMAXCREATENUM10" in e
assert b"#defineENCOUNT_GROUPMAXNUM10" in re.sub(rb"\s+",b"",files["gmsv/src/include/encount.h"])
assert b"encountfile=./data/encount.txt" in files["gmsv/setup.cf"]
for s in (b".rect.x=min(x1,x2);",b".rect.y=min(y1,y2);",b".rect.width=max(x1,x2)-min(x1,x2);",b".rect.height=max(y1,y2)-min(y1,y2);",b"if(curZorder>0)",b"if(curZorder>ENCOUNT_getZorderFromArray(index))",b"if(checkRedundancy(ENCOUNT_table[encount_readlen].groupid,",b".encountprob_max=atoi(token);"):
    assert s in e,s
assert b"rect->x<=p->x&&p->x<=rect->x+rect->width&&rect->y<=p->y&&p->y<=rect->y+rect->height" in u
assert b"if(*(src+i)!=-1)" in u
assert b"length=last-src;" in u and b"strncpysafe(buf,buflen,src,length);" in u
rows=[]
exceptions=[]
for line in files["gmsv/data/encount.txt"].splitlines():
    if not line.strip() or line.startswith(b"#"): continue
    t=line.split(b",")
    ordinal=len(rows)+1
    assert len(t)==33 and all(re.fullmatch(rb"-?\d+",v) or (ordinal==228 and n==7 and v==b"") for n,v in enumerate(t[:10]))
    idx,f,x,y,X,Y,mi,ma,maxnum,z=(int(v or b"0") for v in t[:10])
    groups=[int(v) for v in t[10:20] if v and int(v)!=-1]
    assert 1<=maxnum<=10 and len(groups)==len(set(groups)) and z>0
    if t[7]==b"": exceptions.append(dict(row_ordinal=ordinal,index=idx,floor=f,field="encountprob_max",literal="",atoi_value=0,group_slots_nonempty=len(groups)))
    rows.append(dict(ordinal=ordinal,index=idx,floor=f,raw=[x,y,X,Y],rect=[min(x,X),min(y,Y),max(x,X),max(y,Y)],z=z))
assert len(rows)==1197
assert exceptions==o["loader_exceptions"]==[dict(row_ordinal=228,index=254,floor=10408,field="encountprob_max",literal="",atoi_value=0,group_slots_nonempty=0)]
def area(r):
    return (r[2]-r[0]+1)*(r[3]-r[1]+1)
def subtract(a,b):
    x,y,X,Y=a
    i,j,I,J=max(x,b[0]),max(y,b[1]),min(X,b[2]),min(Y,b[3])
    if i>I or j>J: return [a],0
    pieces=[(x,y,i-1,Y),(I+1,y,X,Y),(i,y,I,j-1),(i,J+1,I,Y)]
    return [p for p in pieces if p[0]<=p[2] and p[1]<=p[3]],area((i,j,I,J))
assert len(o["rows"])==len(geo["rows"])==230
for r,g in zip(o["rows"],geo["rows"]):
    route=g["route"]
    target=rows[route["encounter_row_ordinal"]-1]
    assert (target["index"],target["floor"],target["raw"])==(route["encounter_index"],route["floor"],route["rect"])
    assert (r["template_id"],r["encounter_row_ordinal"],r["encounter_index"],r["floor"],r["zorder"],r["level_kind"])==(g["template_id"],target["ordinal"],target["index"],target["floor"],target["z"],g["level_kind"])
    rivals=sorted((s for s in rows if s["floor"]==target["floor"] and (-s["z"],s["ordinal"])<(-target["z"],target["ordinal"])),key=lambda s:(-s["z"],s["ordinal"]))
    candidates=[]
    for m in g["map_candidates"]:
        remaining=[tuple(m["valid_rectangle"])] if m["valid_rectangle"] else []
        blocked=[]
        for s in rivals:
            if not remaining: break
            nxt=[]
            n=0
            for a in remaining:
                parts,taken=subtract(a,s["rect"])
                nxt.extend(parts)
                n+=taken
            remaining=nxt
            if n: blocked.append(dict(row_ordinal=s["ordinal"],index=s["index"],zorder=s["z"],coordinates=n))
        selected=sum(map(area,remaining))
        assert selected+sum(b["coordinates"] for b in blocked)==m["coordinate_count"]
        candidates.append(dict(map_path=m["path"],map_blob=m["blob"],total_valid_coordinates=m["coordinate_count"],selected_coordinates=selected,winning_blockers=sorted(blocked,key=lambda b:b["row_ordinal"])))
    assert candidates==r["candidates"]
    status=("NO_HEADER" if not candidates else "NO_SELECTED_COORDINATES" if not any(c["selected_coordinates"] for c in candidates) else "ALL_NONEMPTY_INTERSECTIONS_FULLY_SELECTED" if all(c["selected_coordinates"]==c["total_valid_coordinates"] for c in candidates) else "PARTIALLY_SELECTED")
    assert status==r["status"] and not r["official_capture_verified"]
counts=Counter(r["status"] for r in o["rows"])
assert counts==o["summary"]["counts"]==dict(ALL_NONEMPTY_INTERSECTIONS_FULLY_SELECTED=167,PARTIALLY_SELECTED=45,NO_SELECTED_COORDINATES=5,NO_HEADER=13)
assert o["summary"]["no_selected_template_ids"]==[r["template_id"] for r in o["rows"] if r["status"]=="NO_SELECTED_COORDINATES"]==[93,95,211,821,1084]
assert o["summary"]["empty_intersection_candidates"]==sum(not c["total_valid_coordinates"] for r in o["rows"] for c in r["candidates"])
assert o["summary"]["map_candidate_positions"]==sum(len(r["candidates"]) for r in o["rows"])
assert o["summary"]["official_closures"]==0
print("HF17_PRIORITY_PASS",dict(counts))
