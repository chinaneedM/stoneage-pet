"""Replay source-scoped red tiger identity and compiled item relation; no native execution."""
import hashlib,json,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
O=json.loads((ROOT/"evidence/source-screen/R124-katelinu-task-condition-crosswalk-r1.json").read_bytes())
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def load(path,sha,commit=None):
    raw=(ROOT/path).read_bytes() if commit is None else subprocess.check_output(["git","-C",str(ROOT/"governance"),"show",commit+":"+path])
    assert blob(raw)==sha,path
    return json.loads(raw)
P=load(O["parent"]["path"],O["parent"]["blob"])
R=next(r for r in P["rows"] if r["template_id"]==524)
C=O["governance"]
G={p:load(p,s,C["commit"]) for p,s in C["pins"].items()}
T=O["template"]; K=T["condition"]; E=T["encounter"]
M=G["research/recovered/STONEAGE-STAGE-A-WORLD37-R2B-COMPILED-CAPTURE-REQUIRED-ITEMS-R1.json"]
assert M["qualification"]==K["qualification"]
assert M["exe_original_full_sha256_verified"] is False
condition=next(r for r in M["original_condition_table"]["rows"] if r["char_int_key_53_value"]==524)
assert condition["required_item_id_candidates"]==[K["item_id"]]==[2456]
assert condition["record_sha256"]==K["record_sha256"] and condition["source_record_index"]==K["source_record_index"]
item=next(r for r in M["original_item_id_crosswalk"] if r["item_id"]==2456)
assert item["presence"]=="IN_BOTH"
assert item["selected"]["name_cp950"]==K["item_name"]
assert item["selected"]["original_row_sha256"]==item["alternate_0710"]["original_row_sha256"]==K["selected_item_row_sha256"]
j=next(r for r in M["enemybase_field6_numeric_join_candidates"] if r["char_int_key_53_value"]==524)
assert j["configured_enemybase_field6_same_numeric_candidate"]["name_cp950"]==T["name"]
assert j["semantic_join_runtime_verified"] is False
catalog={r["template_id"]:r for r in G["research/pets/PET-HIGH-FIRST-15-TW75-MASTER-FIELD-CATALOG-R1.json"]["pet_flag_1_field_projections"]}
for q in [T]+O["same_graphic_distinct"]:
    r=catalog[q["id"]]
    for key in ("name","graphic","base","initnum","row_sha256"):assert r[key]==q[key]
assert len({tuple(catalog[i]["base"]) for i in (163,193,524)})==3
assert T["elements"]==catalog[524]["elements"]==R["elements"]
assert R["row_sha256"]==T["row_sha256"] and R["reverse_gap"]
assert not R["official_identity_verified"] and not R["field_transfer_allowed"]
assert [r["template_id"] for r in R["other_master_candidates"]]==[163,193]
assert R["encounter"]["routes"]==[[143,8,394,0,539,10,1]]
i=R["encounter"]["instances"][0]; a=R["encounter"]["areas"][0]
assert i["id"]==E["instance"] and i["level"]==E["level"] and i["pet_flag"]==1
assert a["floor"]==E["floor"] and a["id"]==E["area"] and a["raw_rectangle"]==E["rectangle"]
assert [s["access"] for s in O["sources"]]==["DIRECT_RENDERED_TEXT","DIRECT_RENDERED_TEXT","SEARCH_INDEX_ONLY_DIRECT_OPEN_FAILED"]
x,y=O["sources"][2]["claims"]["approximate_coordinate"]; x1,y1,x2,y2=E["rectangle"]
assert x1<=x<=x2 and y1<=y<=y2
assert O["summary"]["official_closures"]==0 and O["summary"]["reverse_identity_gaps_remaining"]==42
print("R124_KATELINU_TASK_CONDITION_PASS")
