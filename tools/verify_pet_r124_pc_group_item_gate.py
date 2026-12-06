"""Verify selected later group776 gate, item record and clipped map geometry."""
import hashlib,json,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
O=json.loads((ROOT/"evidence/asset-comparison/R124-pc-group-item-gate-r1.json").read_bytes())
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def pin(root,commit,path,sha):
    b=subprocess.check_output(["git","-C",str(root),"show",commit+":"+path])
    assert blob(b)==sha,path
    return b
G=O["governance"]
V={p:json.loads(pin(ROOT/"governance",G["commit"],p,s)) for p,s in G["pins"].items()}
M={r["floor"]:r for r in V["research/pets/PET-HIGH-FIRST-18-COMPARISON-MAP-HEADERS-R1.json"]["rows"]}
H={r["template_id"]:r for r in V["research/pets/PET-HIGH-FIRST-17-COMPARISON-SKILL-ENCOUNTER-R1.json"]["rows"]}
S=O["comparison"]
D={p:pin(ROOT/"comparison",S["commit"],p,s) for p,s in S["pins"].items()}
def n(x):return int(x) if x else -1
def rows(name,w):
    a=[[x.strip() for x in l.strip().split(b",")] for l in D["gmsv/data/"+name+".txt"].splitlines() if l.strip() and not l.lstrip().startswith(b"#")]
    assert all(len(x)==w for x in a)
    return a
e,g,a=rows("enemy1",34),rows("group1",24),rows("encount",33)
assert [len(e),len(g),len(a)]==[2958,1392,1197]
cfg=D["gmsv/setup.cf"].splitlines()
for s in (b"itemset6file=data/itemset6.txt",b"groupfile=./data/group1.txt",b"encountfile=./data/encount.txt",b"enemyfile=./data/enemy1.txt"):
    assert s in cfg
I=O["item"]; hits=[]
for j,l in enumerate(D[I["table"]].splitlines(),1):
    r=l.split(b",")
    if len(r)>I["column"] and r[I["column"]]==str(I["id"]).encode():hits.append((j,r))
assert len(hits)==1
j,r=hits[0]
assert j==I["physical_line"] and len(r)==I["width"]
assert r[0]==r[1]==bytes.fromhex(I["name_hex"])
assert r[0].decode("gbk")==I["name_gbk"]
gm={n(r[1]):r for r in g};em={n(r[3]):r for r in e}
assert len(gm)==len(g) and len(em)==len(e)
r=gm[776]
assert list(map(n,r[2:4]))==[12636,-1]
assert [[n(x),n(em[n(x)][4]),n(y)] for x,y in zip(r[4:14],r[14:24]) if n(x)>=0]==O["group"]["members"]
for eid,tid,_ in O["group"]["members"]:
    assert list(map(n,em[eid][5:7]))==[1,1] and n(em[eid][13])==1
for t in (716,717):
    assert H[t]["lv1_positive_reference_count"]==2 and H[t]["first_lv1_route"]["group_item_gates"]==[12636,-1]
assert [i for i,r in enumerate(a,1) if b"776" in r[10:20]]==[599,615]
for f in O["floors"]:
    m=M[f["floor"]]
    assert m["status"]=="UNIQUE_HEADER" and len(m["candidates"])==1
    m=m["candidates"][0]
    assert m["blob"]==f["header_blob"] and [m["width"],m["height"]]==f["dimensions"]
    rs=[(i,r) for i,r in enumerate(a,1) if n(r[1])==f["floor"]]
    assert len(rs)==1 and rs[0][0]==f["ordinal"]
    r=rs[0][1]
    assert n(r[0])==f["index"] and list(map(n,r[2:6]))==f["rect"]
    assert [[n(x),n(y)] for x,y in zip(r[10:20],r[20:30]) if n(x)>=0]==f["groups"]
    assert all(list(map(n,gm[k][2:4]))==[-1,-1] for k,w in f["groups"] if k!=776)
    x,y,X,Y=f["rect"];w,h=f["dimensions"]
    assert (min(w-1,X)-max(0,x)+1)*(min(h-1,Y)-max(0,y)+1)==f["eligible_coordinates"]
src=D["gmsv/src/char/enemy.c"]
start=src.index(b"int *ENEMY_getEnemy(")
block=src[start:start+7000]
tokens=[b"GROUP_APPEARBYITEMID",b"CHAR_getItemIndex( charaindex, j)",b"ITEM_getInt( itemindex, ITEM_ID) == itemid",b"if( j == CHAR_MAXITEMHAVE ) continue;",b"GROUP_NOTAPPEARBYITEMID",b"if( j != CHAR_MAXITEMHAVE ) continue;",b"wr[found] = ENCOUNT_getGroupProbFromArray"]
pos=[block.index(t) for t in tokens]
assert pos==sorted(pos)
assert O["summary"]["official_closures"]==0
print("R124_PC_GROUP_ITEM_GATE_PASS")
