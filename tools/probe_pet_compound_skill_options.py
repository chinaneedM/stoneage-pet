"""Derive bounded compound OPTION structure from authenticated mixed25 rows.

Source callbacks are later comparison code, never proof of official runtime.
Only numeric values, token fingerprints, and independently named markers leave CI.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path

import probe_pet_special_skill_options as parent

ROOT=Path(__file__).resolve().parents[1]
BASE_RECEIPT="evidence/asset-comparison/MIXED25-special-skill-option-projection.json"
BASE_BLOB="b2b0b462d60fb45ec73859b1e341727f9e3790d9"
CALLBACK_SOURCE={"repository":"pimpcapital/longzoro-sa","commit":"57b14e2bb373ba851c14db28a239273e4a8831bb",
    "path":"gmsv/src/battle/pet_skill.c","git_blob":"02e7528f765a04dd33a85ead1aa031b41ffa29e0",
    "scope":"LATER_COMPARISON_SOURCE_ONLY"}
RULES={
 210:{"callback_lines":[1409,1427],"markers":{"attack_pct":"攻%"},"reads":"fixed attack plus truncated percentage adjustment"},
 541:{"callback_lines":[898,950],"markers":{"attack_pct":"攻%","defense_pct":"防%","dodge":"避"},"reads":"fixed attack/defense plus adjustment; dodge stored in command high word"},
 542:{"callback_lines":[1208,1242],"markers":{"defense_pct":"防%"},"reads":"fixed defense plus adjustment; agility effect not established here"},
 580:{"callback_lines":[1049,1061],"markers":{},"reads":"passes skill reference to later battle handler"},
 583:{"callback_lines":[982,995],"markers":{},"reads":"passes skill reference to later battle handler"},
 600:{"callback_lines":[846,892],"markers":{"attack_pct":"攻%","agility_pct":"敏%"},"reads":"fixed attack/agility plus adjustment; sets image and turn state"},
 627:{"callback_lines":[2394,2424],"markers":{},"reads":"combined spell count and list of IDs"},
 631:{"callback_lines":[2289,2295],"markers":{},"reads":"passes skill reference to later battle handler"},
 632:{"callback_lines":[2394,2424],"markers":{},"reads":"combined spell count and list of IDs"},
 635:{"callback_lines":[2289,2295],"markers":{},"reads":"passes skill reference to later battle handler"},
 636:{"callback_lines":[1851,1897],"markers":{"attack_remaining_pct":"-攻%","attack_bonus_pct":"+攻%","defense_remaining_pct":"-防%","defense_bonus_pct":"+防%","agility_remaining_pct":"-敏%","agility_bonus_pct":"+敏%"},"reads":"minus marker uses remaining fraction, plus marker adds fraction"},
 637:{"callback_lines":[2394,2424],"markers":{},"reads":"combined spell count and list of IDs"},
 638:{"callback_lines":[2320,2378],"markers":{},"reads":"pipe fields 1/2 type/count, field 6 indexed attribute modifications; later handler remains open"},
 640:{"callback_lines":[2083,2110],"markers":{"attack_pct":"攻%","defense_pct":"防%"},"reads":"fixed attack/defense plus adjustment; passes skill reference"}
}
DECIMAL=re.compile(r"[+-]?\d{1,8}(?:\.\d{1,6})?",re.ASCII)
INTEGER=re.compile(r"[+-]?\d{1,8}",re.ASCII)


def load_prior():
    raw=(ROOT/BASE_RECEIPT).read_bytes()
    assert hashlib.sha1(f"blob {len(raw)}\0".encode()+raw).hexdigest()==BASE_BLOB
    p=json.loads(raw)
    rows={r["skill_id"]:r for r in p["rows"] if r["option"]["grammar"]=="UNRESOLVED_NONNUMERIC"}
    assert set(rows)==set(RULES)
    return rows


def decode_agreement(raw):
    try:
        a=raw.decode("cp950","strict")
        b=raw.decode("big5","strict")
        return a if a==b else None
    except UnicodeError:
        return None


def number(s):
    return float(s) if "." in s else int(s)


def project(raw,sid):
    rule=RULES[sid]
    out={"option_sha256":parent.sha(raw),"bytes":len(raw),"strict_cp950_big5_agree":False,
         "pipe_fields":[],"marker_values":{},"comparison_grammar":rule,"combined":None,
         "battle_model":None,"official_runtime_verified":False}
    text=decode_agreement(raw)
    if text is None:
        return out
    out["strict_cp950_big5_agree"]=True
    fields=text.split("|")
    # Preserve field positions even when a token's semantic meaning is unknown.
    for i,field in enumerate(fields):
        v=field.strip()
        rec={"index":i+1,"sha256_utf8":parent.sha(field.encode("utf-8")),
             "characters":len(field),"numeric":number(v) if DECIMAL.fullmatch(v) else None}
        out["pipe_fields"].append(rec)
    for key,marker in rule["markers"].items():
        match=re.search(re.escape(marker)+r"\s*([+-]?\d{1,8}(?:\.\d{1,6})?)",text,re.ASCII)
        if match:
            out["marker_values"][key]=number(match.group(1))
    if sid in (627,632,637):
        # Traditional and simplified keyword are only normalized for comparison.
        keyword=fields[0] in ("綜合法","综合法")
        count=int(fields[1]) if len(fields)>1 and INTEGER.fullmatch(fields[1].strip()) else None
        valid=bool(keyword and count is not None and 1<=count<=10 and len(fields)==count+2
                   and all(INTEGER.fullmatch(x.strip()) for x in fields[2:]))
        out["combined"]={"comparison_keyword_match":keyword,"declared_count":count,
                         "exact_extent_valid":valid,"candidate_spell_ids":[int(x) for x in fields[2:]] if valid else None}
    if sid==638:
        n=[x["numeric"] for x in out["pipe_fields"]]
        valid=len(n)>=2 and type(n[0]) is int and type(n[1]) is int
        field6=[]
        if len(fields)>=6:
            for i,token in enumerate(fields[5].split(" ")[:3]):
                if not token:
                    continue
                mark=("攻","防","敏")[i]
                m=re.fullmatch(re.escape(mark)+r"(%?)([+-]?\d{1,8}(?:\.\d{1,6})?)",token,re.ASCII)
                if m:
                    field6.append({"position":i+1,"attribute":("attack","defense","agility")[i],
                                   "percent":bool(m.group(1)),"value":number(m.group(2))})
        out["battle_model"]={"first_two_integer_fields":valid,"attack_type":n[0] if valid else None,
                              "object_count":n[1] if valid else None,"field6_modifiers":field6}
    return out


def verify_plan():
    old=load_prior()
    members,refs,defs=parent.plan()
    for sid,row in old.items():
        assert row["definition_row_sha256"]==defs[sid]["row_sha256"]
    assert project("防%-30 敏%30".encode("cp950"),542)["marker_values"]=={"defense_pct":-30}
    assert project("綜合法|2|3|4".encode("cp950"),627)["combined"]["candidate_spell_ids"]==[3,4]
    assert project("綜合法|3|3|4".encode("cp950"),627)["combined"]["candidate_spell_ids"] is None
    print("PET_COMPOUND_PLAN_PASS 14 IDs",flush=True)
    return old,members


def verify_receipt(old):
    path=ROOT/"evidence/asset-comparison/MIXED25-compound-skill-option-projection.json"
    raw=path.read_bytes()
    assert hashlib.sha1(f"blob {len(raw)}\0".encode()+raw).hexdigest()=="9ac5c1bba4ddbe093ebb6bc0e8b44ad3573e1bb4"
    data=json.loads(raw)
    assert data["execution"]["head"]=="a8d25852ffc80c9644363eecf9a67435a84eb65e"
    assert data["status"]=="14_EXACT_COMPOUND_OPTIONS_STRUCTURALLY_PROJECTED"
    assert data["comparison_source"]==CALLBACK_SOURCE
    assert len(data["members"])==2 and all(x["dual_decoder_equal"] for x in data["members"])
    assert len(data["requests"])==2 and sum(x["bytes"] for x in data["requests"])==32768
    rows={x["skill_id"]:x for x in data["rows"]}
    assert set(rows)==set(RULES) and len(data["rows"])==14
    for sid,row in rows.items():
        prev=old[sid]
        p=row["projection"]
        assert row["definition_row_sha256"]==prev["definition_row_sha256"]
        assert row["configured_positions"]==prev["configured_positions"]
        assert p["option_sha256"]==prev["option"]["sha256"] and p["bytes"]==prev["option"]["bytes"]
        assert p["strict_cp950_big5_agree"] and p["comparison_grammar"]==RULES[sid]
        assert p["official_runtime_verified"] is False
    assert {sid:r["projection"]["marker_values"] for sid,r in rows.items() if r["projection"]["marker_values"]}=={
        210:{"attack_pct":-30},541:{"attack_pct":95,"defense_pct":-35,"dodge":30},
        542:{"defense_pct":-30},600:{"attack_pct":30,"agility_pct":30},
        636:{"attack_remaining_pct":50,"agility_bonus_pct":30},640:{"attack_pct":30}}
    assert {sid:r["projection"]["combined"]["candidate_spell_ids"] for sid,r in rows.items() if r["projection"]["combined"] is not None}=={627:[21,139,159,169,179,189],632:[240],637:[61]}
    assert rows[638]["projection"]["battle_model"]=={"first_two_integer_fields":True,"attack_type":5,"object_count":4,
        "field6_modifiers":[{"position":1,"attribute":"attack","percent":True,"value":-30}]}
    assert data["summary"]["configured_positions"]==28 and data["summary"]["structural_only_rows"]==4
    assert data["official_closures"]==0 and data["raw_options_published"] is False
    print("PET_COMPOUND_RECEIPT_PASS 14 skill IDs; 28 configured references")
    return data


def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("--read-original",action="store_true")
    a.add_argument("--verify-receipt",action="store_true")
    a.add_argument("--template",type=int)
    args=a.parse_args()
    old,members=verify_plan()
    if args.verify_receipt or args.template is not None:
        data=verify_receipt(old)
        if args.template is not None:
            print(json.dumps([r for r in data["rows"] if any(p["template_id"]==args.template for p in r["configured_positions"])],ensure_ascii=False,indent=2))
    if not args.read_original:
        return
    from tools import stoneage_preserved_pet_skill_r45 as r45
    report={"status":"NOT_ACQUIRED","prior_blob":BASE_BLOB,"comparison_source":CALLBACK_SOURCE,
            "members":[],"official_closures":0,"raw_options_published":False}
    try:
        inputs=parent.acquire(members,report)
        r45.skill_config(inputs["setup.cf"])
        rows=r45.parse_table(inputs["data/petskill.txt"])
        assert len(rows)==147
        output=[]
        for row in rows:
            sid=row["numbers"]["ID"]
            if sid not in old:
                continue
            p=old[sid]
            assert parent.sha(row["body"])==p["definition_row_sha256"]
            assert row["callback"]==p["callback"] and row["numbers"]==p["numeric_fields"]
            raw=row["fields"][3]
            assert parent.sha(raw)==p["option"]["sha256"]
            output.append({"skill_id":sid,"callback":p["callback"],"definition_row_sha256":p["definition_row_sha256"],
                           "configured_positions":p["configured_positions"],"projection":project(raw,sid)})
        assert len(output)==14 and {r["skill_id"] for r in output}==set(old)
        report["rows"]=output
        report["status"]="14_EXACT_COMPOUND_OPTIONS_STRUCTURALLY_PROJECTED"
    except Exception as exc:
        report["error"]={"type":type(exc).__name__,"detail":str(exc)[:200]}
    print("PET_COMPOUND_REPORT="+json.dumps(report,ensure_ascii=True,separators=(",",":")),flush=True)
    if report["status"]=="NOT_ACQUIRED":
        raise SystemExit(1)


if __name__=="__main__":
    main()
