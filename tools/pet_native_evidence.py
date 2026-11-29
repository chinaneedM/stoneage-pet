"""Append-only PET contextual evidence. Separate from immutable historic lookup."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
INDEX = "evidence/index-r1.json"
SCHEMA = "stoneage.pet.native_evidence_index.r1"
SCOPE = "OFFICIAL_PC_RESEARCH_CONTEXT_ONLY"
QUAL = "SOURCE_SCOPED_CONTEXT_NOT_OFFICIAL_IDENTITY_OR_ACQUISITION"
PILOT_SCOPE = "R25_TW75_CLAIMED_TEMPLATE_ACQUISITION"

def require(condition, message):
    if not condition:
        raise ValueError(message)

def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()

def path_ok(path, operation):
    p = PurePosixPath(path)
    require(not p.is_absolute() and ".." not in p.parts and str(p) == path and p.suffix == ".json", "unsafe path")
    prefix = "evidence/sources/" if operation == "NEW_SOURCE_CONTEXT" else "research/pets/"
    require(path.startswith(prefix), "source path outside declared lane")

def validate(index, read):
    require(index["schema"] == SCHEMA and index["scope"] == SCOPE, "invalid index")
    rows, batches, sources, pointers = [], set(), {}, set()
    new_source_urls = set()
    known_templates = set()
    for e in index["entries"]:
        require(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,79}", e["id"]) and e["id"] not in batches, "duplicate or invalid batch")
        batches.add(e["id"])
        require(e["operation"] in ("INTEGRATE_EXISTING_ACCEPTED_EVIDENCE", "NEW_SOURCE_CONTEXT"), "invalid operation")
        require(e["scope"] == PILOT_SCOPE, "unsupported evidence scope; new adapter required")
        require(e["qualification"] == QUAL and e["role"] in ("CONTEXT", "GAP_SNAPSHOT"), "invalid qualification")
        s = e["source"]
        path_ok(s["path"], e["operation"])
        raw = read(s["path"])
        require(git_blob(raw) == s["git_blob"], "source blob mismatch")
        sha = hashlib.sha256(raw).hexdigest()
        obj = json.loads(raw)
        if e["operation"] == "NEW_SOURCE_CONTEXT":
            require(obj.get("schema") == "stoneage.pet.native_context_source.r1" and obj.get("pc_only") is True and obj.get("original_assets_published") is False, "new source boundary missing")
            require(bool(obj.get("provenance")) and bool(obj.get("reopen_reason")), "new source provenance or reopen reason missing")
            provenance = obj["provenance"]
            require(isinstance(provenance, dict) and provenance.get("url", "").startswith("https://") and provenance.get("publication_date") and provenance.get("source_kind"), "structured source provenance missing")
            require(provenance["url"] not in new_source_urls, "duplicate new source URL")
            new_source_urls.add(provenance["url"])
        for k in s["records_pointer"]:
            obj = obj[k]
        require(isinstance(obj, list) and len(obj) == e["record_count"] and len(obj) > 0, "record count mismatch")
        sources[s["path"]] = s["git_blob"]
        seen_rows = set()
        for i, row in enumerate(obj):
            ptr = (s["git_blob"], *s["records_pointer"], i)
            require(ptr not in pointers, "duplicate source row")
            pointers.add(ptr)
            tid, name, fp = row[s["id_field"]], row[s["name_field"]], row[s["fingerprint_field"]]
            require(type(tid) is int and tid >= 0 and isinstance(name, str) and bool(name) and re.fullmatch(r"[0-9a-f]{64}", fp), "invalid template key")
            key = (e["scope"], tid, fp)
            require(key not in seen_rows, "duplicate template key in batch")
            seen_rows.add(key)
            if e["operation"] == "NEW_SOURCE_CONTEXT":
                require((key, name) in known_templates, "new source does not match existing source-scoped template")
            elif e["role"] == "GAP_SNAPSHOT":
                known_templates.add((key, name))
            require(row.get("official_acquisition_verified") is False and row.get("retain_strict_gap") is True and row.get("same_deployment_verified", False) is False, "context lane cannot close strict gap")
            rows.append({"batch":e["id"],"scope":e["scope"],"template_id":tid,"name":name,"row_sha256":fp,
                         "role":e["role"],"qualification":QUAL,"source":{"path":s["path"],"git_blob":s["git_blob"],
                         "sha256":sha,"pointer":[*s["records_pointer"],i]},"record":row})
    return rows, sources

def read_local(path):
    p = ROOT / path
    require(p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(ROOT), "unsafe source")
    return p.read_bytes()

def git(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args])

def compare(base, current, old_read, current_read):
    require({k:v for k,v in base.items() if k!="entries"} == {k:v for k,v in current.items() if k!="entries"}, "index policy changed")
    require(current["entries"][:len(base["entries"])] == base["entries"], "existing evidence changed or reordered")
    _, old_sources = validate(base, old_read)
    for p, sha in old_sources.items():
        require(git_blob(current_read(p)) == sha, "existing source changed")
    return len(current["entries"]) - len(base["entries"])

def summary(rows):
    keys = {(r["scope"],r["template_id"],r["row_sha256"]) for r in rows}
    return {"evidence_positions":len(rows),"source_scoped_template_keys":len(keys),
            "by_role":dict(Counter(r["role"] for r in rows)),
            "official_species_count":None,"official_acquisition_closures":0}

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--base")
    ap.add_argument("--template", type=int)
    ap.add_argument("--name")
    args = ap.parse_args()
    index = json.loads(read_local(INDEX))
    rows, sources = validate(index, read_local)
    if args.base:
        # Missing base index is allowed only on the initial bootstrap.
        paths = git("ls-tree","-r","--name-only",args.base,"--",INDEX).decode().splitlines()
        if INDEX in paths:
            old_read = lambda p: git("show",args.base+":"+p)
            old = json.loads(old_read(INDEX))
            n = compare(old,index,old_read,read_local)
        else:
            require(all(e["operation"]=="INTEGRATE_EXISTING_ACCEPTED_EVIDENCE" for e in index["entries"]), "bootstrap may only integrate existing accepted evidence")
            for p, sha in sources.items():
                require(git_blob(git("show",args.base+":"+p))==sha,"bootstrap source not in accepted base")
            n = len(index["entries"])
        print("PET_NATIVE_APPEND_ONLY_PASS",n)
    if args.verify:
        pilot = [r for r in rows if r["batch"].startswith("r25-acquisition-")]
        snap = [r for r in pilot if r["role"]=="GAP_SNAPSHOT"]
        key = lambda r:(r["template_id"],r["name"],r["row_sha256"])
        require(len(pilot)==38 and len(snap)==14 and len({key(r) for r in pilot})==14, "pilot changed")
        require({key(r) for r in snap} == {key(r) for r in pilot}, "pilot reconciliation mismatch")
        require(len({r["source"]["git_blob"] for r in pilot})==3,"pilot receipts changed")
        print("PET_NATIVE_EVIDENCE_PASS "+json.dumps(summary(rows),sort_keys=True))
        return
    hits = [r for r in rows if (args.template is None or r["template_id"]==args.template) and (args.name is None or r["name"]==args.name)]
    print(json.dumps({"summary":summary(rows),"results":hits},ensure_ascii=False,indent=2))
if __name__ == "__main__":
    main()
