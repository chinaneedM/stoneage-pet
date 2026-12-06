"""Independent exact-pin replay of all positive Lv1-including references for the remaining gated-first cohort."""
import hashlib,json,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
O=json.loads((ROOT/"evidence/asset-comparison/HF17-item-gated-lv1-cohort-r1.json").read_bytes())
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def pin(root,commit,path,sha):
    b=subprocess.check_output(["git","-C",str(root),"show",commit+":"+path])
    assert blob(b)==sha,path
    return b
P=(ROOT/O["parent"]["path"]).read_bytes()
assert blob(P)==O["parent"]["blob"]
G=O["governance"]
V={p:json.loads(pin(ROOT/"governance",G["commit"],p,s)) for p,s in G["pins"].items()}
H={r["template_id"]:r for r in V["research/pets/PET-HIGH-FIRST-17-COMPARISON-SKILL-ENCOUNTER-R1.json"]["rows"]}
C={r["template_id"]:r for r in V["research/pets/PET-HIGH-FIRST-15-TW75-MASTER-FIELD-CATALOG-R1.json"]["pet_flag_1_field_projections"]}
ids={r["id"] for r in O["rows"]}
assert {k for k,r in H.items() if r.get("first_lv1_route") and any(i>=0 for i in r["first_lv1_route"]["group_item_gates"])}==ids|{716,717}
S=O["comparison"]
D={p:pin(ROOT/"comparison",S["commit"],p,s) for p,s in S["pins"].items()}
cfg=D["gmsv/setup.cf"].splitlines()
for token in (b"enemyfile=./data/enemy1.txt",b"groupfile=./data/group1.txt",b"encountfile=./data/encount.txt",b"itemset6file=data/itemset6.txt"):
    assert token in cfg
def n(x):return int(x) if x else -1
def rows(name,w):
    a=[[x.strip() for x in l.strip().split(b",")] for l in D["gmsv/data/"+name+".txt"].splitlines() if l.strip() and not l.lstrip().startswith(b"#")]
    assert all(len(x)==w for x in a)
    return a
e,g,a=rows("enemy1",34),rows("group1",24),rows("encount",33)
assert [len(e),len(g),len(a)]==[2958,1392,1197]
em={n(r[3]):r for r in e};gm={n(r[1]):r for r in g}
assert len(em)==len(e) and len(gm)==len(g)
out={i:[] for i in ids}
for ordinal,r in enumerate(a,1):
    for gid,gw in zip(map(n,r[10:20]),map(n,r[20:30])):
        if gw<=0 or gid not in gm:continue
        gr=gm[gid]
        resolved=[i for i in map(n,gr[4:14]) if i>=0 and i in em]
        if not resolved or len(set(resolved))!=len(resolved):continue
        for eid,ew in zip(map(n,gr[4:14]),map(n,gr[14:24])):
            if eid not in em or ew<=0:continue
            er=em[eid];tid=n(er[4])
            if tid not in ids or n(er[13])!=1:continue
            lo,hi=n(er[5]),n(er[6])
            if lo==0:lo=hi
            if min(lo,hi)<=1<=max(lo,hi):
                out[tid].append([ordinal,n(r[1]),gid,eid,n(gr[2]),n(gr[3]),gw,ew])
gated=ungated=mixed=all_gated=0;items=set()
for q in O["rows"]:
    t=q["id"];r=q["refs"]
    assert q["name"]==C[t]["name"] and out[t]==r
    assert len(r)==H[t]["lv1_positive_reference_count"]
    f=H[t]["first_lv1_route"]
    assert r[0][:6]==[f["encounter_row_ordinal"],f["floor"],f["group_id"],f["enemy_id"],*f["group_item_gates"]]
    k=sum(x[4]>=0 or x[5]>=0 for x in r)
    gated+=k;ungated+=len(r)-k;mixed+=0<k<len(r);all_gated+=k==len(r)
    items.update(i for x in r for i in x[4:6] if i>=0)
assert items=={x[0] for x in O["items"]}
raw=D["gmsv/data/itemset6.txt"].splitlines()
for iid,line,h,name in O["items"]:
    matches=[(i,r) for i,l in enumerate(raw,1) if len(r:=l.split(b","))>16 and r[16]==str(iid).encode()]
    assert len(matches)==1
    i,r=matches[0]
    assert i==line and len(r)==94 and r[0]==r[1]==bytes.fromhex(h)
    assert r[0].decode("gbk")==name
old=V["research/recovered/STONEAGE-STAGE-A-WORLD37-R2B-COMPILED-CAPTURE-REQUIRED-ITEMS-R1.json"]
for r in O["older_mixed25_crosswalk"]:
    j=next(x for x in old["original_item_id_crosswalk"] if x["item_id"]==r["id"])
    k=next(x for x in old["original_condition_table"]["rows"] if x["char_int_key_53_value"]==r["template"])
    assert j["presence"]==r["presence"] and j["alternate_0710"]["name_cp950"]==r["alternate_name"]
    assert k["required_item_id_candidates"]==r["compiled_candidates"]
assert next(x[3] for x in O["items"] if x[0]==20259)=="会员捕宠结晶石"
assert O["summary"]==dict(templates=7,references=gated+ungated,item_gated=gated,without_group_item_gate=ungated,mixed_gate_templates=mixed,all_refs_gated_templates=all_gated,distinct_items=len(items),official_closures=0)
print("HF17_ITEM_GATED_LV1_COHORT_PASS",gated,ungated)
