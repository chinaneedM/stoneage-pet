"""Bounded source audit of the 718 reward's event prerequisites.

Reopen the pinned archive. Index numeric flag references and potential
setter blocks separately; preserve path, hash, line and numeric conditions.
A static setter is not evidence of reachability or actual event execution.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re

from tools.pet_recovered25_rebirth_binary_screen import ARCHIVE_SHA
from tools.pet_recovered25_helper_npc_source_audit import (
    FIELD, file_sha, QUEST_PATH, QUEST_SHA, GRANT_LINE_SHA,
)

ROOT=Path(__file__).resolve().parents[1]
TARGETS={4,69,70}
GATE=re.compile(rb"(?<![A-Za-z0-9_])(ENDEV|NOWEV)\s*=\s*([0-9]+)(?![0-9])",re.I)
NUMERIC=re.compile(rb"^[0-9]+(?:\s*[,;|]\s*[0-9]+)*$")
SETTER_KEYS={"nowsetflg","endsetflg"}
RESET_KEYS={"nowdelflg","enddelflg","nowclrflg","endclrflg"}
CREATE_PATH="king/event69_alpha.create"
CREATE_RECEIPT=ROOT/".shared-governance/research/recovered/STONEAGE-STAGE-A-OFFLINE-WORLD-CONTENT-05-GETPET-INSTANCE-TEMPLATE-SPR-R1.json"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def fields(raw):
    for i,line in enumerate(raw.splitlines(),1):
        m=FIELD.fullmatch(line)
        if m:
            yield i,m[1].decode("ascii").lower(),m[2].strip(),sha(line)


def gate_tokens(value):
    return [{"kind":m[1].decode("ascii").upper(),"flag":int(m[2])}
            for m in GATE.finditer(value)]


def inspect_script(path,raw):
    rows=list(fields(raw))
    blocks=[]
    begins=[i for i,row in enumerate(rows) if row[1]=="eventno"]
    # Some files do not use EventNo blocks; preserve hits with no inferred scope.
    for j,start in enumerate(begins):
        end=begins[j+1] if j+1<len(begins) else len(rows)
        blocks.append(rows[start:end])
    out=[]
    for i,key,value,line_sha in rows:
        flags=[];role=None
        if key=="event":
            flags=[g["flag"] for g in gate_tokens(value) if g["flag"] in TARGETS]
            role="predicate_reference"
        elif ("flg" in key or "flag" in key) and NUMERIC.fullmatch(value):
            flags=[int(x) for x in re.findall(rb"[0-9]+",value) if int(x) in TARGETS]
            role="setter_candidate" if key in SETTER_KEYS else (
                "reset_candidate" if key in RESET_KEYS else "unclassified_flag_field")
        if not flags:
            continue
        block=next((b for b in blocks if b[0][0]<=i<=b[-1][0]),None)
        context=None
        if block:
            context=dict(first_field_line=block[0][0],last_field_line=block[-1][0],
                event_predicates=[dict(line=n,condition_sha256=d,flag_terms=gate_tokens(v))
                                  for n,k,v,d in block if k=="event"],
                numeric_effect_fields=[dict(line=n,field=k,line_sha256=d,
                    values=[int(x) for x in re.findall(rb"[0-9]+",v)])
                    for n,k,v,d in block if (k in SETTER_KEYS|RESET_KEYS|{"getpet","getitem","delitem"}
                                            and NUMERIC.fullmatch(v))])
        out.append(dict(path=path,file_sha256=sha(raw),line=i,line_sha256=line_sha,
                        field=key,flag_numbers=flags,role=role,block_context=context))
    return out


def derive(archive,data_dir):
    if file_sha(archive)!=ARCHIVE_SHA:
        raise ValueError("source archive fingerprint drift")
    npc=data_dir/"npc"
    files=sorted(p for p in npc.rglob("*") if p.is_file())
    assert len(files)==2205
    quest=(npc/QUEST_PATH).read_bytes()
    assert sha(quest)==QUEST_SHA and sha(quest.splitlines()[119])==GRANT_LINE_SHA
    q=dict((k,v) for _,k,v,_ in fields(b"\n".join(quest.splitlines()[108:123])))
    assert q["event"]==b"ENDEV=4&ENDEV=69&NOWEV=70"
    assert q["getpet"]==b"1479" and q["getitem"]==b"19624" and q["endsetflg"]==b"70"
    src=json.loads(CREATE_RECEIPT.read_bytes())
    creates=[r for r in src["CREATE_QUEST_GETPET_rows"] if r["QUEST_script_path"]==QUEST_PATH]
    assert len(creates)==1 and creates[0]["original_CREATE_file"]==CREATE_PATH
    assert creates[0]["CREATE_floor_id"]==2000
    create_raw=(npc/CREATE_PATH).read_bytes()
    # Exact file re-open and reference witness; do not treat the preserved
    # CREATE ordinal as evidence of a live NPC or reachable map.
    create_refs=[dict(line=i,line_sha256=sha(l)) for i,l in enumerate(create_raw.splitlines(),1)
                 if b"event69_7" in l]
    assert create_refs
    rows=[h for p in files for h in inspect_script(p.relative_to(npc).as_posix(),p.read_bytes())]
    assert len(rows)<=2000
    reward=[h for h in rows if h["path"]==QUEST_PATH and h["line"]==113]
    assert len(reward)==1 and set(reward[0]["flag_numbers"])==TARGETS
    summaries=[]
    for flag in sorted(TARGETS):
        subset=[r for r in rows if flag in r["flag_numbers"]]
        summaries.append(dict(flag=flag,role_counts=dict(Counter(r["role"] for r in subset)),
            setter_candidate_paths=sorted({r["path"] for r in subset if r["role"]=="setter_candidate"}),
            reset_candidate_paths=sorted({r["path"] for r in subset if r["role"]=="reset_candidate"})))
    return dict(schema="stoneage.pet.recovered25.helper718_event_prerequisites.r1",
        archive_sha256=ARCHIVE_SHA,files_scanned=len(files),reward_script=QUEST_PATH,
        reward_script_sha256=QUEST_SHA,gate_terms=gate_tokens(q["event"]),
        reward_instance=1479,reward_template=718,reward_item=19624,end_flag=70,
        create=dict(path=CREATE_PATH,sha256=sha(create_raw),floor=2000,
                    prior_ordinal=creates[0]["CREATE_ordinal"],references=create_refs),
        flag_summary=summaries,source_hits=rows,
        static_candidate_graph_only=True,flag_runtime_semantics_verified=False,
        natural_quest_prerequisites_verified=False,full_quest_execution_verified=False,
        historical_official_deployment_verified=False,original_assets_published=False,
        official_closures=0,npc_locked=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--data-dir",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.data_dir),sort_keys=True))
