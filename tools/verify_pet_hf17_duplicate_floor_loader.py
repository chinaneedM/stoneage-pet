"""Verify prior map/geometry pins and later loader last-successful registration semantics."""
import hashlib,json,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
O=json.loads((ROOT/"evidence/asset-comparison/HF17-duplicate-floor-loader-boundary-r1.json").read_bytes())
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def pin(root,commit,path,sha):
    b=subprocess.check_output(["git","-C",str(root),"show",commit+":"+path])
    assert blob(b)==sha,path
    return b
raw=(ROOT/O["parent"]["path"]).read_bytes()
assert blob(raw)==O["parent"]["blob"]
P=json.loads(raw)
G=O["governance"]
M=json.loads(pin(ROOT/"governance",G["commit"],"research/pets/PET-HIGH-FIRST-18-COMPARISON-MAP-HEADERS-R1.json",G["pins"]["research/pets/PET-HIGH-FIRST-18-COMPARISON-MAP-HEADERS-R1.json"]))
S=O["comparison"]
D={p:pin(ROOT/"comparison",S["commit"],p,s) for p,s in S["pins"].items()}
assert b"mapdir=data/map" in D["gmsv/setup.cf"].splitlines()
def ordered(block,*tokens):
    pos=-1
    for t in tokens:
        pos=block.index(t,pos+1)
    return pos
def between(src,start,end):
    i=src.index(start)
    return src[i:src.index(end,i+len(start))]
u=D["gmsv/src/util.c"]
rrd=between(u,b"BOOL rrd(",b"BOOL checkStringsUnique(")
ordered(rrd,b"opendir( dirname )",b"readdir( d )",b"if( S_ISDIR( st.st_mode ) )",b"rrd( dirn , buf ,bufsize, index)",b"strcpysafe( buf[*index].string",b"(*index)++",b"int rgetFileName",b"rrd( dirname , string ,size ,&index )")
assert b"qsort(" not in rrd and b"scandir(" not in rrd
r=D["gmsv/src/map/readmap.c"]
one=between(r,b"static BOOL MAP_readMapOne(",b"#ifdef _MAP_NOEXIT\nunsigned int MAP_getExFloor_XY")
ordered(one,b"mapindex=MAP_mapnum_index",b"id = ntohs( data[0] )",b"xsiz = ntohs( data[0] )",b"ysiz = ntohs( data[0] )",b"if( !IsValidImagenumber( tile[i] ) )",b"if( !IsValidImagenumber( obj[i] ) )",b"if( invaliddata )goto FREELINK",b"MAP_map[mapindex].id = id",b"FCLOSERETURNTRUE:",b"MAP_mapnum_index++",b"return TRUE;")
load=between(r,b"BOOL MAP_readMapDir(",b"int MAP_getfloorX(")
ordered(load,b"rgetFileName( dirname, filenames",b"MAP_readMapOne( filenames[i].string )",b"MAP_mapnum = MAP_mapnum_index",b"MAP_idjumptbl[i] = -1",b"MAP_idjumptbl[MAP_map[i].id]  = i",b"return MAP_idjumptbl[floorid]")
assert b"qsort(" not in load
floors=[]
for f in M["rows"]:
    if len(f["candidates"])<2:continue
    c=[{k:x[k] for k in ("path","blob","width","height")} for x in f["candidates"]]
    floors.append(dict(floor=f["floor"],status=f["status"],candidates=c,same_blob=len({x["blob"] for x in c})==1))
assert floors==O["floors"]
byfloor={x["floor"]:x for x in floors}
affected=[]
for x in P["rows"]:
    if x["floor"] not in byfloor:continue
    c=[dict(path=y["map_path"],blob=y["map_blob"],total=y["total_valid_coordinates"],selected=y["selected_coordinates"]) for y in x["candidates"]]
    assert [(y["path"],y["blob"]) for y in c]==[(y["path"],y["blob"]) for y in byfloor[x["floor"]]["candidates"]]
    affected.append(dict(template_id=x["template_id"],floor=x["floor"],prior_status=x["status"],candidates=c))
assert affected==O["affected"]
f200=[r for r in affected if r["floor"]==200]
assert all(r["candidates"][0]["total"]==0 and r["candidates"][1]["total"]>0 for r in f200)
assert all(r["candidates"][0]["selected"]==r["candidates"][1]["selected"] for r in affected if r["floor"]!=200)
assert O["summary"]==dict(duplicate_floor_ids=len(floors),dimension_conflict_floors=sum(len({(c["width"],c["height"]) for c in f["candidates"]})>1 for f in floors),same_blob_floors=sum(f["same_blob"] for f in floors),distinct_blob_floors=sum(not f["same_blob"] for f in floors),first_reference_templates=len(affected),floor200_templates=len(f200),floor200_large_only_selected=sum(r["candidates"][0]["selected"]==0 and r["candidates"][1]["selected"]>0 for r in f200),floor200_neither_selected=sum(all(c["selected"]==0 for c in r["candidates"]) for r in f200),official_closures=0)
# Pure model of the observed assignment, not execution of the original loader.
for f in floors:
    a,b=f["candidates"]
    for order,winner in [([a,b],b),([b,a],a),([a],a),([b],b)]:
        lookup={}
        for c in order:lookup[f["floor"]]=c
        assert lookup[f["floor"]]==winner
print("HF17_DUPLICATE_FLOOR_LOADER_PASS",O["summary"])
