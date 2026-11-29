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



# Separate Korean source namespace: no inferred join to the claimed TW master.
NOEL_PARENT = ("KR-noel-2013-2015-growth-revisions.json", "74f8196f57f2fedb10537e7ece5996dda72f05af")
NOEL_SUPPLEMENT = ("KR-noel-2013-2015-revision-supplement.json", "912373c7f5b8962f63d5c99435a8db60996b901f")
NOEL_2012 = ("KR-noel-2012-selected-observations.json", "db94a31f6ff2951b9e29b3b8599147480d8c5987")
NOEL_SEMANTICS = "CALCULATOR_REFERENCE_VALUE_NOT_RAW_MAXIMUM"


def noel_rows(read=read_local):
    parent = load(PREFIX + NOEL_PARENT[0], NOEL_PARENT[1], read)
    supplement = load(PREFIX + NOEL_SUPPLEMENT[0], NOEL_SUPPLEMENT[1], read)
    require(supplement["parent"]["blob"] == NOEL_PARENT[1], "Noel parent changed")
    early = load(PREFIX + NOEL_2012[0], NOEL_2012[1], read)
    out, keys = [], set()
    for (filename, blob), receipt, count in (
        (NOEL_PARENT, parent, 28), (NOEL_SUPPLEMENT, supplement, 78), (NOEL_2012, early, 29)
    ):
        require(len(receipt["rows"]) == count, "Noel row count")
        for i, r in enumerate(receipt["rows"]):
            no_promotion(r)
            require(r["template_join"] is None, "unproved KR identity join")
            field = r["field"].removesuffix("_GRADE_S")
            key = (r["date"], r["source_name"], field)
            require(key not in keys, "duplicate Noel revision")
            keys.add(key)
            require(type(r["before"]) in (int, float) and type(r["after"]) in (int, float),
                    "invalid reference values")
            out.append({**r, "normalized_field":field,
                        "value_semantics":NOEL_SEMANTICS,
                        "source":{"path":PREFIX+filename, "git_blob":blob, "pointer":["rows",i]}})
    return sorted(out, key=lambda r:(r["date"],r["source_name"],r["normalized_field"]))


def noel_observations(read=read_local):
    receipt = load(PREFIX + NOEL_2012[0], NOEL_2012[1], read)
    out = []
    for i, r in enumerate(receipt["observations"]):
        no_promotion(r)
        require(r["template_join"] is None, "unproved observation join")
        require(r["qualification"]=="REPORTED_INDIVIDUAL_OBSERVATION_NOT_RAW_PANEL", "observation qualification")
        out.append({**r,"source":{"path":PREFIX+NOEL_2012[0],"git_blob":NOEL_2012[1],"pointer":["observations",i]}})
    require(len(out)==3, "observation count")
    g = [r for r in out if r["source_name"]=="가루다"]
    require(len(g)==1 and g[0]["level"]==70 and g[0]["hp_growth"]==11.39 and g[0]["reported_normalized_hp_growth"]==11.37, "sample versus reference")
    return out


def verify_noel(rows):
    require(len(rows) == 135, "Noel counts")
    later = [r for r in rows if r["date"] >= "2013"]
    require(len(later)==106 and len({r["source_name"] for r in later})==68, "prior Noel scope")
    early = [r for r in rows if r["date"].startswith("2012")]
    require(len(early)==29 and len({r["source_name"] for r in early})==22, "2012 scope")
    garuda = [r for r in early if r["source_name"]=="가루다" and r["normalized_field"]=="HP_GROWTH"]
    require([r["after"] for r in garuda]==[11.24,11.33,11.37], "Garuda dated reference chain")
    require(all(r["reported_observed_max"] is None for r in garuda), "no inferred sample maximum")
    ring = [r for r in rows if r["source_name"] == "링코링"]
    require(len(ring)==1 and ring[0]["after"]==47 and ring[0]["reported_observed_max"]==49,
            "reference versus measured maximum")
    require(all(r["value_semantics"]==NOEL_SEMANTICS and r["template_join"] is None for r in rows),
            "Noel qualification")
    require(len([r for r in rows if r["source_name"]=="블루문"])==2, "dated chain")
    require(not any(r["source_name"]=="흑기린" for r in rows), "no old/new conflation")
    print("PET_KR_NOEL_QUERY_PASS", len(rows), "reference revisions;", len(noel_observations()), "reported observations; official closures=0")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--verify",action="store_true")
    p.add_argument("--kr-noel",action="store_true",help="query separate Korean calculator references")
    p.add_argument("--catalogue",type=int)
    p.add_argument("--template",type=int)
    p.add_argument("--name")
    p.add_argument("--skill",type=int)
    args = p.parse_args()
    if args.kr_noel:
        require(args.catalogue is None and args.template is None and args.skill is None,
                "KR evidence does not join TW catalogue or template keys")
        rows = noel_rows()
        if args.verify:
            verify_noel(rows)
        else:
            hits = [r for r in rows if args.name is None or r["source_name"] == args.name]
            observations = [r for r in noel_observations() if args.name is None or r["source_name"] == args.name]
            print(json.dumps({"official_closures":0,"results":hits,"reported_observations":observations},ensure_ascii=False,indent=2))
        return
    rows = build()
    if args.verify:
        verify(rows)
        verify_noel(noel_rows())
    else:
        require(any(x is not None for x in (args.catalogue,args.template,args.name,args.skill)),
                "use a query filter or --verify")
        hits = select(rows,args.catalogue,args.template,args.name,args.skill)
        print(json.dumps({"summary":summary(rows),"results":hits},ensure_ascii=False,indent=2))

if __name__ == "__main__":
    main()
