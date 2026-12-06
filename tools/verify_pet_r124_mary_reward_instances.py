"""Verify three configured later-PC reward instances and saved source boundaries."""
import hashlib,json,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
O=json.loads((ROOT/"evidence/asset-comparison/R124-mary-reward-instances-r1.json").read_bytes())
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
C={r["template_id"]:r for r in V["research/pets/PET-HIGH-FIRST-15-TW75-MASTER-FIELD-CATALOG-R1.json"]["pet_flag_1_field_projections"]}
H={r["template_id"]:r for r in V["research/pets/PET-HIGH-FIRST-17-COMPARISON-SKILL-ENCOUNTER-R1.json"]["rows"]}
R={r["template_id"]:r for r in V["research/pets/PET-HIGH-FIRST-42-REWARD-INSTANCE-INDEX-R1.json"]["rows"]}
S=O["comparison"]
D={p:pin(ROOT/"comparison",S["commit"],p,s) for p,s in S["pins"].items()}
cfg=D["gmsv/setup.cf"].splitlines()
assert [x for x in cfg if x.startswith(b"enemyfile=") or x.startswith(b"enemybasefile=")]==[b"enemyfile=./data/enemy1.txt",b"enemybasefile=./data/enemybase1.txt"]
def row(path,col,value):
    hits=[(i,x.split(b",")) for i,x in enumerate(D[path].splitlines(),1) if len(x.split(b","))>col and x.split(b",")[col].strip()==str(value).encode()]
    assert len(hits)==1,(path,value,len(hits))
    return hits[0]
def number(x):return int(x) if x else None
for q in O["rows"]:
    t=q["id"];i=q["instance"]
    c=C[t];h=H[t];r=R[t];p=P[t]
    assert c["name"]==q["name"] and c["row_sha256"]==r["template_row_fields_sha256"]==p["row_sha256"]
    assert h["comparison_status"]=="EXACT_NONNAME_50_FIELD_TAIL" and h["positive_reference_count"]==0
    assert p["reverse_gap"] and not p["official_identity_verified"]
    assert r["award_instance_id"]==i and r["instance_level"] is None and r["instance_pet_flag"] is None and not r["actual_award_verified"]
    ref=r["script_refs"][0]
    assert (ref["path"],ref["floor"],ref["script_sha256"])==(q["script"],q["floor_saved"],q["saved_script_sha256"])
    il,e=row("gmsv/data/enemy1.txt",3,i)
    ol,oe=row("gmsv/data/enemy.txt",2,i)
    tl,b=row("gmsv/data/enemybase1.txt",6,t)
    al,ab=row("gmsv/data/enemybase.txt",6,t)
    assert il==ol==q["instance_line"] and tl==q["selected_template_line"] and al==q["alternate_template_line"]
    assert int(e[4])==int(oe[3])==t
    assert list(map(int,e[5:7]))==list(map(int,oe[4:6]))==q["level"]
    assert int(e[13])==q["selected_instance_petflag"]
    assert int(b[37])==q["selected_template_petflag"] and int(ab[37])==q["alternate_template_petflag"]
    assert int(b[7])==q["init"]==c["initnum"] and b[8].decode()==q["growth"]==c["lvup_literal"]
    assert list(map(int,b[9:13]))==q["base"]==c["base"]
    assert list(map(int,b[15:19]))==q["elements"]==c["elements"]
    assert list(map(number,b[25:32]))==q["skill_slots"]==c["skill_slots"]
    assert int(b[35])==q["capacity"]==c["skill_slot_capacity"] and int(b[36])==q["graphic"]==c["graphic"]
    assert int(b[54])==q["raw_limit_field"]
    lines=D["gmsv/data/npc/"+q["script"]].splitlines()
    assert lines[q["condition_line"]-1]==("EVENT:"+q["condition"]).encode()
    j=q["getpet_line"]-1
    assert lines[j]==f"GetPet:{i}".encode()
    assert lines[j+1]==f"EndSetFlg:{q['end_flag']}".encode()
    block=lines[j-6:j+3]
    assert f"EventNo:{q['accept_event']}".encode() in block
    assert b"TYPE:ACCEPT" in block and ("EVENT:"+q["accept_condition"]).encode() in block
_,ordinary=row("gmsv/data/enemybase1.txt",6,21)
_,task=row("gmsv/data/enemybase1.txt",6,721)
assert ordinary[7:19]==task[7:19] and ordinary[25:37]==task[25:37]
assert ordinary[54]!=task[54]
assert O["summary"]["official_closures"]==0 and O["summary"]["reverse_identity_gaps_remaining"]==42
print("R124_MARY_REWARD_INSTANCES_PASS")
