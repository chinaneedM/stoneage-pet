"""Verify static guardian role, route geometry and character rebirth code anchors."""
import hashlib,json,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
O=json.loads((ROOT/"evidence/asset-comparison/R124-four-guardian-transmigration-r1.json").read_bytes())
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def pin(root,commit,path,sha):
    b=subprocess.check_output(["git","-C",str(root),"show",commit+":"+path])
    assert blob(b)==sha,path
    return b
P=(ROOT/O["parent"]["path"]).read_bytes()
assert blob(P)==O["parent"]["blob"]
P={r["template_id"]:r for r in json.loads(P)["rows"]}
G=O["governance"]
V={p:json.loads(pin(ROOT/"governance",G["commit"],p,s)) for p,s in G["pins"].items()}
M={r["floor"]:r for r in V["research/pets/PET-HIGH-FIRST-18-COMPARISON-MAP-HEADERS-R1.json"]["rows"]}
H={r["template_id"]:r for r in V["research/pets/PET-HIGH-FIRST-17-COMPARISON-SKILL-ENCOUNTER-R1.json"]["rows"]}
S=O["comparison"]
D={p:pin(ROOT/"comparison",S["commit"],p,s) for p,s in S["pins"].items()}
def n(s):return int(s) if s else -1
def parse(name,w):
    r=[[x.strip() for x in l.strip().split(b",")] for l in D["gmsv/data/"+name+".txt"].splitlines() if l.strip() and not l.lstrip().startswith(b"#")]
    assert all(len(x)==w for x in r)
    return r
e,g,a=parse("enemy1",34),parse("group1",24),parse("encount",33)
assert [len(e),len(g),len(a)]==[2958,1392,1197]
geo=O["geometry"]
group=[r for r in g if n(r[1])==754]
assert len(group)==1
group=group[0]
assert list(map(n,group[2:4]))==[-1,-1]
assert list(map(n,group[4:14]))==[1373,1374,1375,1376]+[-1]*6
assert list(map(n,group[14:24]))==[1]*4+[-1]*6
floors=[r[0] for r in O["floors"]]
for tid,name,eid,graphic,other in O["rows"]:
    p=P[tid];h=H[tid]
    assert (p["name"],p["graphic"],p["role"])==(name,graphic,"SAVED_GUARDIAN_ENCOUNTER")
    assert p["reverse_gap"] and not p["official_identity_verified"]
    assert [x["template_id"] for x in p["other_master_candidates"]]==[other]
    assert [x["floor"] for x in p["encounter"]["areas"]]==floors
    assert h["positive_reference_count"]==4 and h["lv1_positive_reference_count"]==0
    er=[r for r in e if n(r[3])==eid]
    assert len(er)==1
    assert list(map(n,er[0][4:7]))==[tid,50,50] and n(er[0][13])==1
for f,ordinal,index,hexid,b in O["floors"]:
    assert int(hexid,16)==f
    m=M[f]; assert m["status"]=="UNIQUE_HEADER" and len(m["candidates"])==1
    m=m["candidates"][0]
    assert [m["width"],m["height"]]==geo["dimensions"] and m["blob"]==b
    rs=[(i,r) for i,r in enumerate(a,1) if n(r[1])==f]
    assert len(rs)==1 and rs[0][0]==ordinal
    r=rs[0][1]
    assert n(r[0])==index and list(map(n,r[2:6]))==geo["rectangle"] and n(r[9])==1
    assert n(r[14])==754 and n(r[24])==1
    assert (int(r[4])-int(r[2])+1)*(int(r[5])-int(r[3])+1)==3600
src=D["gmsv/src/npc/npc_transmigration.c"].splitlines()
check=b"\n".join(src[567:699])
main=b"\n".join(src[700:789])
helper=b"\n".join(src[1192:1237])
delete=b"\n".join(src[1241:1332])
for token in [b"int ch_no[4] = {39,40,42,46}",b"int petid[4] = {693, 694, 695, 696}",b"int petidfinal[4] = {693, 694, 695, 696}",b"CHAR_LV) < 80",b"if(num  < 4 )",b"CHAR_PETID) != petid[num]",b"CHAR_PETID) != petidfinal[j]",b"if(k < 4) return -1"]:
    assert token in check,token
assert all(l.lstrip().startswith(b"//") for l in check.splitlines() if b"PETLEVEL" in l)
assert b"PETLEVEL" in check
assert main.index(b"CHAR_setInt(toindex ,CHAR_TRANSMIGRATION")<main.index(b"NPC_TransmigrationDelPet(meindex, toindex)")
for token in [b"num--;",b"int petid[4] = {693, 694, 695, 696}",b"int petidfinal[4] = {693, 694, 695, 696}",b"NPC_TransmigrationDelPetDel(meindex, talker, petsel)",b"if(petwork[k] == -1) return FALSE",b"NPC_TransmigrationDelPetDel(meindex, talker, petwork[k])"]:
    assert token in delete,token
assert delete.index(b"if(petwork[k] == -1) return FALSE")<delete.index(b"NPC_TransmigrationDelPetDel(meindex, talker, petwork[k])")
assert helper.index(b"CHAR_setCharPet( talker, petsel, -1)")<helper.index(b"CHAR_endCharOneArray( petindex )")
assert O["summary"]==dict(templates=4,positive_routes=16,same_carrier_unique_headers=4,total_distinct_floor_coordinates=14400,reverse_identity_gaps_remaining=42,official_closures=0)
print("R124_FOUR_GUARDIAN_TRANSMIGRATION_PASS")
