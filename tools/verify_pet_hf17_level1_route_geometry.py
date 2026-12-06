"""Replay all first Lv1 reference geometry, preserve raw and map alternatives."""
import argparse,hashlib,json,subprocess,re
from collections import Counter
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
o=json.loads((ROOT/"evidence/asset-comparison/HF17-first-level1-route-geometry-r1.json").read_bytes())
GOV=ROOT/"governance"
COMP=ROOT/"comparison"
def pin(repo,rev,path,sha):
    raw=subprocess.check_output(["git","-C",str(repo),"show",rev+":"+path])
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+bytes(1)+raw).hexdigest()==sha,path
    return raw
def verify():
    a,b=[json.loads(pin(GOV,o["governance_commit"],path,sha)) for path,sha in o["pins"].items()]
    assert a["comparison_commit"]==b["comparison_commit"]==o["comparison"]["commit"]
    assert b["comparison_tree"]==o["comparison"]["tree"]
    assert b["pet17_blob"]==o["pins"]["research/pets/PET-HIGH-FIRST-17-COMPARISON-SKILL-ENCOUNTER-R1.json"]
    files={p:re.sub(rb"\s+",b"",pin(COMP,o["comparison"]["commit"],p,s)) for p,s in o["comparison"]["source_pins"].items()}
    e=files["gmsv/src/char/encount.c"]
    u=files["gmsv/src/util.c"]
    m=files["gmsv/src/map/readmap.c"]
    for s in [b".rect.x=min(x1,x2);",b".rect.width=max(x1,x2)-min(x1,x2);",b".rect.y=min(y1,y2);",b".rect.height=max(y1,y2)-min(y1,y2);",b"CoordinateInRect(&ENCOUNT_table[i].rect,x,y)"]:
        assert s in e,s
    assert b"rect->x<=p->x&&p->x<=rect->x+rect->width&&rect->y<=p->y&&p->y<=rect->y+rect->height" in u
    assert b"returnPointInRect(rect,&p);" in u
    assert b"if(x<0||MAP_getfloorX(floor)<=x)returnFALSE;" in m
    assert b"if(y<0||MAP_getfloorY(floor)<=y)returnFALSE;" in m
    maps={r["floor"]:r for r in b["rows"]}
    selected=[r for r in a["rows"] if r["comparison_status"]=="EXACT_NONNAME_50_FIELD_TAIL" and r.get("first_lv1_route") and r["first_lv1_route"]["level"][0]==1]
    assert len(selected)==len(o["rows"])==230
    for r,s in zip(o["rows"],selected):
        q=s["first_lv1_route"]
        assert r["template_id"]==s["template_id"] and r["route"]==q
        assert r["level_kind"]==("FIXED_LEVEL_ONE" if q["level"][1]==1 else "VARIABLE_INCLUDES_ONE")
        x,y,X,Y=q["rect"]
        n=[min(x,X),min(y,Y),max(x,X),max(y,Y)]
        assert r["normalized_inclusive_rectangle"]==n and r["raw_reversed"]==(n!=q["rect"])
        header=maps.get(q["floor"],{})
        assert r["map_header_status"]==header.get("status","ABSENT")
        c=[]
        for k in header.get("candidates",[]):
            z=[max(n[0],0),max(n[1],0),min(n[2],k["width"]-1),min(n[3],k["height"]-1)]
            area=max(0,z[2]-z[0]+1)*max(0,z[3]-z[1]+1)
            c.append(dict(path=k["path"],blob=k["blob"],width=k["width"],height=k["height"],names=k["names"],valid_rectangle=z if area else None,coordinate_count=area,whole_rectangle_in_bounds=z==n))
        assert r["map_candidates"]==c
        status=("NO_HEADER" if not c else "ALL_FULL" if all(k["whole_rectangle_in_bounds"] for k in c) else "NONE_INTERSECT" if not any(k["coordinate_count"] for k in c) else "SOME_FULL" if any(k["whole_rectangle_in_bounds"] for k in c) else "ALL_PARTIAL" if all(k["coordinate_count"] for k in c) else "SOME_PARTIAL")
        assert r["classification"]==status and not r["official_capture_verified"]
    def counts(rs):
        count=Counter(r["classification"] for r in rs)
        return {k:count[k] for k in ["ALL_FULL","SOME_FULL","ALL_PARTIAL","SOME_PARTIAL","NONE_INTERSECT","NO_HEADER"]}
    rows=o["rows"]
    summary=dict(rows=len(rows),floors=len({r["route"]["floor"] for r in rows}),fixed=counts([r for r in rows if r["level_kind"]=="FIXED_LEVEL_ONE"]),variable=counts([r for r in rows if r["level_kind"]=="VARIABLE_INCLUDES_ONE"]),all=counts(rows),reversed=sum(r["raw_reversed"] for r in rows),multiple_headers=sum(len(r["map_candidates"])>1 for r in rows),official_closures=0)
    assert summary==o["summary"]
    assert summary["fixed"]==dict(ALL_FULL=187,SOME_FULL=14,ALL_PARTIAL=7,SOME_PARTIAL=0,NONE_INTERSECT=0,NO_HEADER=9)
    assert summary["variable"]==dict(ALL_FULL=5,SOME_FULL=4,ALL_PARTIAL=0,SOME_PARTIAL=0,NONE_INTERSECT=0,NO_HEADER=4)
    assert summary["reversed"]==15
    print("HF17_LEVEL1_GEOMETRY_PASS",json.dumps(summary))
if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--query",action="store_true")
    parser.add_argument("--template",type=int)
    parser.add_argument("--classification",choices=["ALL_FULL","SOME_FULL","ALL_PARTIAL","SOME_PARTIAL","NONE_INTERSECT","NO_HEADER"])
    args=parser.parse_args()
    if args.query:
        rows=[r for r in o["rows"] if (args.template is None or r["template_id"]==args.template) and (args.classification is None or r["classification"]==args.classification)]
        print(json.dumps(dict(scope=o["scope"],rows=rows),ensure_ascii=False,indent=2))
    else:
        verify()
