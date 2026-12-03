"""Target two previously pinned archive members; qualify special-skill OPTION data.

Preserved mixed25 comparison only: no official deployment, innate skill, or
callback execution claim. No raw names, comments, options or binaries emitted.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
import zlib

ROOT=Path(__file__).resolve().parents[1]
GOV=ROOT/"governance"
PINS={
    "research/pets/PET-HIGH-FIRST-76-SELECTED-MASTER-FIELDS-R1.json":"0005e7d7943907c01024f5dd24132b126e4bb3f3",
    "research/pets/PET-HIGH-FIRST-89-SPECIAL-SKILL-PERIOD-REFERENCES-R1.json":"6be7a836aeaa3d9ae8178c749aa487cdb65ffa4b",
    "research/pets/PET-HIGH-FIRST-15-TW75-MASTER-FIELD-CATALOG-R1.json":"fec03646d7c7e4e287f9347c306119cc626d6abf",
}
WANTED={210,503,506,540,541,542,543,580,583,600,625,627,631,632,635,636,637,638,640}
NUMERIC=re.compile(rb"[+-]?[0-9]{1,8}(?:\.[0-9]{1,6})?(?:\|[+-]?[0-9]{1,8}(?:\.[0-9]{1,6})?)*")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def load(path):
    raw=(GOV/path).read_bytes()
    assert hashlib.sha1(f"blob {len(raw)}\0".encode()+raw).hexdigest()==PINS[path]
    return json.loads(raw)


def plan():
    selected=load(next(p for p in PINS if "76-" in p))
    historical=load(next(p for p in PINS if "89-" in p))
    master=load(next(p for p in PINS if "15-" in p))["pet_flag_1_field_projections"]
    refs={r["skill_id"]:r for r in historical["rows"]}
    defs={r["skill_id"]:r for r in selected["configured_skill_definitions"]}
    assert set(refs)==WANTED and WANTED<=set(defs)
    members=selected["source_receipt"]["members"]
    assert len(members)==2 and sum(m["compressed_bytes"]+m["data_offset"]-m["header_offset"] for m in members)==9587
    for skill,ref in refs.items():
        assert ref["definition_sha256"]==defs[skill]["row_sha256"]
        assert ref["callback"]==defs[skill]["callback"]
        for p in ref["configured_positions"]:
            row=master[p["position"]]
            exact=selected["rows"][p["position"]]
            assert row["row_sha256"]==p["template_sha256"]==exact["row_sha256"]
            assert row["template_id"]==p["template_id"]==exact["template_id"]
            assert row["skill_slots"][p["slot_index"]]==skill
            assert any(x["skill_id"]==skill and x["slot_index"]==p["slot_index"] and
                       x["definition_row_sha256"]==ref["definition_sha256"] for x in exact["configured_skill_slots"])
    return members,refs,defs


def option_projection(raw):
    # Preserve numeric semantics as a sequence only when the whole field is numeric.
    # Do not publish free-text or mixed options; retain hashes and null interpretation.
    data={"bytes":len(raw),"sha256":sha(raw),"ascii":raw.isascii(),
          "numeric_tokens":None,"grammar":"EMPTY" if not raw else "UNRESOLVED_NONNUMERIC"}
    if NUMERIC.fullmatch(raw):
        tokens=raw.split(b"|")
        data["numeric_tokens"]=[float(t) if b"." in t else int(t) for t in tokens]
        data["grammar"]="ASCII_PIPE_NUMERIC" if len(tokens)>1 else "ASCII_SCALAR_NUMERIC"
    return data


def derive(raw,setup,refs,defs):
    from tools import stoneage_preserved_pet_skill_r45 as r45
    assert (len(raw),sha(raw))==r45.EXPECTED["data/petskill.txt"]
    assert (len(setup),sha(setup))==r45.EXPECTED["setup.cf"]
    config=r45.skill_config(setup)
    rows=r45.parse_table(raw)
    assert len(rows)==147
    out=[]
    for row in rows:
        sid=row["numbers"]["ID"]
        if sid not in WANTED:
            continue
        prior=defs[sid]
        assert sha(row["body"])==prior["row_sha256"] and row["line"]==prior["line"]
        assert row["numbers"]==prior["numeric_fields"] and row["callback"]==prior["callback"]
        out.append({"skill_id":sid,"definition_line":row["line"],
            "definition_row_sha256":sha(row["body"]),"callback":row["callback"],
            "numeric_fields":row["numbers"],"option":option_projection(row["fields"][3]),
            "configured_positions":refs[sid]["configured_positions"],
            "official_birth_skill_verified":False,"official_runtime_verified":False})
    assert {r["skill_id"] for r in out}==WANTED
    return config,out


def acquire(members,report):
    from tools.stoneage_native_album_source_r36 import SparseParts,fetcher_factory,isolated_rar
    import libarchive
    fetch,pages=fetcher_factory()
    # Direct offsets are previously authenticated; do not repeat full header traversal.
    reader=SparseParts(fetch,chunk=16384,max_bytes=65536,max_requests=4)
    report["requests"]=reader.receipts
    report["pages"]=pages
    out={}
    with tempfile.TemporaryDirectory(prefix="pet-skill-private-") as work:
        for i,m in enumerate(members):
            n=m["data_offset"]-m["header_offset"]
            header=reader.at(m["header_offset"],n)
            packed=reader.at(m["data_offset"],m["compressed_bytes"])
            assert sha(header)==m["header_sha256"] and sha(packed)==m["compressed_payload_sha256"]
            wrapped=isolated_rar(header,packed,m["flags"])
            with libarchive.memory_reader(wrapped) as a:
                decoded=[(e.pathname,b"".join(e.get_blocks())) for e in a]
            assert len(decoded)==1 and decoded[0][0].replace("\\","/")==m["path"]
            raw=decoded[0][1]
            assert len(raw)==m["bytes"] and sha(raw)==m["sha256"] and zlib.crc32(raw)&0xffffffff==m["crc32"]
            target=Path(work)/f"{i}.rar"
            target.write_bytes(wrapped)
            dest=Path(work)/f"out-{i}"
            proc=subprocess.run(["unar","-f","-o",str(dest),str(target)],capture_output=True,timeout=90)
            assert proc.returncode==0
            candidates=[p for p in dest.rglob("*") if p.is_file() and p.as_posix().endswith(m["path"])]
            assert len(candidates)==1 and candidates[0].read_bytes()==raw
            key="setup.cf" if m["path"].endswith("/setup.cf") else "data/petskill.txt"
            out[key]=raw
            report["members"].append({"name":key,"bytes":len(raw),"sha256":sha(raw),
                "crc32":m["crc32"],"header_sha256":sha(header),"packed_sha256":sha(packed),
                "dual_decoder_equal":True})
    return out


def verify_receipt(refs,defs):
    p=ROOT/"evidence/asset-comparison/MIXED25-special-skill-option-projection.json"
    raw=p.read_bytes()
    assert hashlib.sha1(f"blob {len(raw)}\0".encode()+raw).hexdigest()=="b2b0b462d60fb45ec73859b1e341727f9e3790d9"
    data=json.loads(raw)
    assert data["execution"]["head"]=="eb61f4ac351e4250c4f076683c934c6e15c36ea4"
    assert data["status"]=="TWO_EXACT_MEMBERS_AND_19_SPECIAL_OPTION_PROJECTIONS_VERIFIED"
    assert {r["skill_id"] for r in data["rows"]}==WANTED and len(data["rows"])==19
    assert len(data["requests"])==2 and sum(x["bytes"] for x in data["requests"])==32768
    assert len(data["members"])==2 and all(x["dual_decoder_equal"] for x in data["members"])
    for row in data["rows"]:
        sid=row["skill_id"]
        assert row["definition_row_sha256"]==defs[sid]["row_sha256"]
        assert row["numeric_fields"]==defs[sid]["numeric_fields"]
        assert row["configured_positions"]==refs[sid]["configured_positions"]
        assert row["official_birth_skill_verified"] is False and row["official_runtime_verified"] is False
    assert data["summary"]["configured_positions"]==37
    assert {r["skill_id"]:r["option"]["numeric_tokens"] for r in data["rows"] if r["option"]["numeric_tokens"] is not None}=={503:[30,50],506:[50,50]}
    assert {r["skill_id"] for r in data["rows"] if r["option"]["grammar"]=="EMPTY"}=={540,543,625}
    assert data["official_closures"]==0 and data["same_deployment_verified"] is False
    print("PET_SPECIAL_OPTION_RECEIPT_PASS 19 skill IDs; 37 references")
    return data


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--read-original",action="store_true")
    parser.add_argument("--verify-receipt",action="store_true")
    parser.add_argument("--template",type=int)
    a=parser.parse_args()
    members,refs,defs=plan()
    assert option_projection(b"50|50")["numeric_tokens"]==[50,50]
    assert option_projection(b"-30|30.5")["numeric_tokens"]==[-30,30.5]
    assert option_projection(b"50|unknown")["numeric_tokens"] is None
    print("PET_SPECIAL_OPTION_PLAN",len(refs),"skill IDs",sum(len(r["configured_positions"]) for r in refs.values()),"configured references",flush=True)
    if a.verify_receipt or a.template is not None:
        data=verify_receipt(refs,defs)
        if a.template is not None:
            print(json.dumps([r for r in data["rows"] if any(p["template_id"]==a.template for p in r["configured_positions"])],ensure_ascii=False,indent=2))
    if not a.read_original:
        return
    report={"status":"NOT_ACQUIRED","pins":PINS,"members":[],"original_payload_published":False,
            "same_deployment_verified":False,"official_closures":0}
    try:
        inputs=acquire(members,report)
        report["configured_paths"],report["rows"]=derive(inputs["data/petskill.txt"],inputs["setup.cf"],refs,defs)
        report["status"]="TWO_EXACT_MEMBERS_AND_19_SPECIAL_OPTION_PROJECTIONS_VERIFIED"
    except Exception as e:
        report["error"]={"type":type(e).__name__,"detail":str(e)[:200]}
    print("PET_SPECIAL_OPTION_REPORT="+json.dumps(report,ensure_ascii=True,separators=(",",":")),flush=True)
    if report["status"]=="NOT_ACQUIRED":
        raise SystemExit(1)


if __name__=="__main__":
    main()
