"""Exact-byte verification of same-commit Mare reward candidate. No raw assets emitted."""
import hashlib
import json
import re
import urllib.request
from pathlib import Path

R = json.loads((Path(__file__).resolve().parents[1]/"evidence/source-screen/descendant-mare-reward-instance.json").read_text())
src = R["source"]
data = {}
for f in src["files"]:
    url = f"https://raw.githubusercontent.com/{src['repo']}/{src['commit']}/{f['path']}"
    with urllib.request.urlopen(url, timeout=20) as response:
        raw = response.read(f["size"]+1)
    digest = hashlib.sha1(f"blob {len(raw)}\0".encode()+raw).hexdigest()
    if len(raw)!=f["size"] or digest!=f["blob"]:
        raise SystemExit(f"FINGERPRINT_MISMATCH {f['path']} {len(raw)} {digest}")
    print("SOURCE_PASS", f["path"], len(raw), digest)
    data[f["path"]]=raw

def unique(raw, column, value):
    hits=[(i, row.split(b",")) for i,row in enumerate(raw.splitlines(),1)
          if len(row.split(b","))>column and row.split(b",")[column]==str(value).encode()]
    assert len(hits)==1, (column,value,len(hits))
    return hits[0]

l=R["lead"]
i,e=unique(data["gmsv/data/enemy.txt"],2,1479)
j,t=unique(data["gmsv/data/enemybase.txt"],6,718)
assert (i,j)==(l["instance_line"],l["template_line"])
assert int(e[3])==int(t[6])==718
assert list(map(int,e[4:6]))==l["level_range"]
assert e[0]==t[0]
name=t[0].decode("gbk")
assert name.encode("gbk")==t[0] and name==l["name"]
assert int(t[7])==l["init"] and t[8].decode("ascii")==l["growth_literal"]
assert int(re.match(rb"[+-]?\d+",t[8]).group())==l["growth_atoi"]
assert list(map(int,t[9:13]))==l["base_vstd"]
assert list(map(int,t[15:19]))==l["elements_ewfw"]
assert list(map(int,t[25:32]))==l["skill_ids"]
assert int(t[35])==l["skill_slots"] and int(t[36])==l["graphic"]
assert int(t[54])==l["limit_level"]
handler=data["gmsv/src/npc/npc_exchangeman.c"]
assert handler.count(b'"GetPet"')>=2
start=handler.index(b"BOOL NPC_EventAddPet(int meindex, int talker, char *buff2,int mode)",handler.index(b"BOOL NPC_EventAddPet(int meindex, int talker, char *buff2,int mode)")+1)
body=handler[start:start+6000]
for token in [b"enemyid = atoi( buff2)", b"ENEMY_getInt( i, ENEMY_ID) == enemyid", b"ENEMY_createPetFromEnemyIndex( talker, i)", b"if(i == CHAR_MAXPETHAVE) return FALSE", b"if( i == enemynum ) return FALSE"]:
    assert token in body, token
enemy=data["gmsv/src/char/enemy.c"]
for token in [b"atoi( token)",b"ENEMYTEMP_getEnemyTempArray( array)",b"RAND( 0, 4 ) - 2",b"i < 10",b"CHAR_PETID"]:
    assert token in enemy, token
print("MARE_PROJECTION",json.dumps(l,ensure_ascii=True,sort_keys=True))
print("MARE_RAW_SOURCE_PASS")
