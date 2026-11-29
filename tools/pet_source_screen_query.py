"""Read-only catalogue and skill evidence lookup; no field promotion.

This adapter reads already accepted source receipts by Git blob. It never
rewrites historic evidence, joins deployments, or counts unique species.
"""
import argparse
from collections import Counter
import json
import re
from pathlib import PurePosixPath
from pet_native_evidence import read_local, git_blob, require

PREFIX = "evidence/source-screen/"
RECON = ("legacy-catalogue-coverage-reconciliation.json",
         "7c75f4681b3e5fdfe4c06b715c1c2ed5b9b4f2f7")
EXTRA = (
    ("legacy-residual-70-period-panels.json", "538a62864cd30980ba62be692ed7d2cdd4065107", "ALTERNATE_PERIOD", 4),
    ("legacy-residual-bird-field-delta.json", "b7e32904cc6039b869328e2aab49c652c1e497ef", "ALTERNATE_LATER", 2),
    ("HF89-2007-skill-training-index-delta.json", "e3aff3b40bf6fde6c101656d3d9ad918eb4ae639", "SKILL_INDEX", 9),
    ("HF89-dated-skill-operator-delta.json", "060bd2094fe23af364eb9bfe28384e7f484a2a4d", "SKILL_DATED", 5),
    ("HF89-training-fee-inheritance-delta.json", "14b860085790346b001153f65c4bcb8f56a25415", "SKILL_MIXED", 5),
)
MASTER = "fec03646d7c7e4e287f9347c306119cc626d6abf"
QUAL = "REFERENCE_ONLY_NOT_OFFICIAL_SAME_DEPLOYMENT"


def load(path, expected, read):
    p = PurePosixPath(path)
    require(str(p) == path and path.startswith(PREFIX) and len(p.parts) == 3
            and p.suffix == ".json", "unexpected receipt path")
    raw = read(path)
    require(git_blob(raw) == expected, "receipt blob mismatch: " + path)
    obj = json.loads(raw)
    require(obj.get("original_assets_published") is False, "asset boundary")
    return obj


def refs(row, kind):
    if kind.startswith("SKILL_"):
        seq = row.get("positions", row.get("configured_positions"))
    elif kind.startswith("ALTERNATE_"):
        seq = [row]
    else:
        seq = row.get("candidates", row.get("candidate_templates"))
        if seq is None:
            single = row.get("candidate", row.get("template"))
            seq = [] if single is None else [single]
    require(isinstance(seq, list), "invalid candidate array")
    output = []
    for i, c in enumerate(seq):
        tid = c.get("template_id", c.get("id"))
        name = c.get("master_name", c.get("name"))
        sha = c.get("row_sha256", c.get("master_row_sha256", c.get("template_sha256")))
        ptr = c.get("master_pointer", c.get("pointer"))
        if ptr is None and "position" in c:
            ptr = ["pet_flag_1_field_projections", c["position"]]
        require(type(tid) is int and isinstance(name, str) and name
                and isinstance(sha, str) and re.fullmatch("[0-9a-f]{64}", sha),
                "invalid source-scoped reference")
        require(isinstance(ptr, list) and len(ptr) == 2
                and ptr[0] == "pet_flag_1_field_projections"
                and type(ptr[1]) is int and 0 <= ptr[1] < 467,
                "invalid master pointer")
        role = c.get("role", "CONFIGURED_SKILL_CONTEXT" if kind.startswith("SKILL_") else "NAME_OR_SOURCE_CANDIDATE")
        output.append({"template_id":tid,"name":name,"row_sha256":sha,
                       "master_blob":MASTER,"master_pointer":ptr,"role":role})
    return output


def no_promotion(value):
    if isinstance(value, dict):
        for k, v in value.items():
            if (k.startswith("official_") and isinstance(v, bool)) or k == "same_deployment_verified":
                require(v is False, "official promotion in context receipt: " + k)
            no_promotion(v)
    elif isinstance(value, list):
        for v in value:
            no_promotion(v)


def build(read=read_local):
    recon_path = PREFIX + RECON[0]
    recon = load(recon_path, RECON[1], read)
    require(recon["master"]["blob"] == MASTER, "master changed")
    out, detail, only, seen = [], set(), set(), set()
    # Global identity is source-scoped. Distinct names on an identical graphic
    # are NOT treated as the same pet.
    keys_by_pointer = {}
    def add(path, blob, array, rows, kind):
        for i, row in enumerate(rows):
            ptr = (blob, array, i)
            require(ptr not in seen, "duplicate source position")
            seen.add(ptr)
            no_promotion(row)
            candidates = refs(row, kind)
            for c in candidates:
                key = tuple(c["master_pointer"])
                identity = (c["template_id"], c["row_sha256"])
                require(keys_by_pointer.setdefault(key, identity) == identity,
                        "conflicting source-scoped template key")
            if kind.startswith("SKILL_"):
                number = None
                skill = row.get("skill_id", row.get("id"))
                require(type(skill) is int, "missing skill ID")
                name = row.get("master_skill_name", row.get("name", row.get("source_skill_label")))
            else:
                number = row.get("number", row.get("catalogue_number"))
                require(type(number) is int and 1 <= number <= 370, "invalid catalogue number")
                skill = None
                name = row.get("index_name") or row.get("name") or row.get("source_observation", {}).get("name") or row.get("source", {}).get("name")
                if name is None:
                    # Two accepted rows deliberately reference an earlier sample;
                    # do not invent a printed catalogue name from a master name.
                    require(kind == "DETAIL" and number in (191,222) and len(candidates) == 1,
                            "unexpected missing catalogue name")
                else:
                    require(isinstance(name, str) and bool(name), "invalid catalogue name")
                if kind in ("DETAIL", "INDEX_ONLY"):
                    target = detail if kind == "DETAIL" else only
                    require(number not in detail and number not in only, "duplicate catalogue position")
                    target.add(number)
                else:
                    require(number in only, "alternate context not index-only")
            out.append({"kind":kind,"catalogue_number":number,"skill_id":skill,"name":name,
                        "qualification":QUAL,"source":{"path":path,"git_blob":blob,"pointer":[array,i]},
                        "candidates":candidates,"record":row})
    require(len(recon["accepted_receipts"]) == 16, "unexpected legacy receipt count")
    for e in recon["accepted_receipts"]:
        obj = load(e["path"], e["blob"], read)
        rows = obj["rows"]
        require(len(rows) == e["rows"] and [r.get("number", r.get("catalogue_number")) for r in rows] == e["positions"],
                "legacy receipt positions mismatch")
        add(e["path"], e["blob"], "rows", rows, "DETAIL")
    add(recon_path, RECON[1], "index_only_rows", recon["index_only_rows"], "INDEX_ONLY")
    require(len(detail) == 355 and len(only) == 11 and
            detail | only == set(range(1,371)) - {365,366,367,369},
            "legacy position reconciliation failed")
    for filename, blob, kind, count in EXTRA:
        path = PREFIX + filename
        rows = load(path, blob, read)["rows"]
        require(len(rows) == count, "supplement count mismatch")
        add(path, blob, "rows", rows, kind)
    return out


def select(rows, catalogue=None, template=None, name=None, skill=None):
    hits = []
    for r in rows:
        if catalogue is not None and r["catalogue_number"] != catalogue:
            continue
        if skill is not None and r["skill_id"] != skill:
            continue
        candidates = r["candidates"]
        if template is not None:
            candidates = [c for c in candidates if c["template_id"] == template]
            if not candidates:
                continue
        if name is not None and r["name"] != name:
            candidates = [c for c in candidates if c["name"] == name]
            if not candidates:
                continue
        # Keep complete evidence record (including conflicting candidates), but
        # expose precisely which candidate(s) satisfied the requested identity.
        hits.append({**r, "matching_candidates":candidates})
    return hits


def summary(rows):
    return {"source_positions":len(rows),"by_kind":dict(Counter(r["kind"] for r in rows)),
            "candidate_references":sum(len(r["candidates"]) for r in rows),
            "unique_claimed_template_keys":len({(c["template_id"],c["row_sha256"]) for r in rows for c in r["candidates"]}),
            "official_species_count":None,"official_closures":0}


def verify(rows):
    require(len(rows) == 391, "unexpected total evidence positions")
    require([r["kind"] for r in select(rows,catalogue=351)] == ["INDEX_ONLY","ALTERNATE_PERIOD"], "351 lookup")
    require([r["kind"] for r in select(rows,catalogue=363)] == ["INDEX_ONLY","ALTERNATE_LATER"], "363 lookup")
    require(len(select(rows,catalogue=365)) == 0, "blank catalogue position")
    require(len(select(rows,catalogue=368)) == 1 and not select(rows,catalogue=368)[0]["candidates"], "unresolved identity")
    require(len(select(rows,skill=625,template=148)) == 3, "skill reference lookup")
    require(all(r["qualification"] == QUAL for r in rows), "qualification")
    print("PET_SCREEN_QUERY_PASS " + json.dumps(summary(rows),sort_keys=True))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--verify",action="store_true")
    p.add_argument("--catalogue",type=int)
    p.add_argument("--template",type=int)
    p.add_argument("--name")
    p.add_argument("--skill",type=int)
    args = p.parse_args()
    rows = build()
    if args.verify:
        verify(rows)
    else:
        require(any(x is not None for x in (args.catalogue,args.template,args.name,args.skill)),
                "use a query filter or --verify")
        hits = select(rows,args.catalogue,args.template,args.name,args.skill)
        print(json.dumps({"summary":summary(rows),"results":hits},ensure_ascii=False,indent=2))

if __name__ == "__main__":
    main()
