"""Isolated PET maintenance replay against exact historical inputs."""
import argparse
import ast
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from replay_pinned_atlas import ROOT, blob, git, stage
from replay_active_cli import query_inputs

EXT = ROOT / "imports/active-maintenance-dependencies-r1.json"

def inputs():
    m = json.loads(EXT.read_bytes())
    manifests = []
    for row in m["base_manifests"]:
        raw = (ROOT / row["path"]).read_bytes()
        if blob(raw) != row["git_blob_sha"]:
            raise ValueError("base manifest changed")
        manifests.append(json.loads(raw))
    b, c = manifests
    if any(c["archive"][key] != m["archive"][key] for key in ("repository", "commit", "tree")):
        raise ValueError("maintenance and queries must use the same PC source revision")
    rows, active = query_inputs(b, c)
    rows += m["archive"]["additional_files"]
    active += m["active_code"]
    assert len(rows) == m["expected"]["archive_files"]
    assert sum(x["bytes"] for x in rows) == m["expected"]["archive_bytes"]
    assert len({x["path"] for x in rows + active}) == len(rows + active)
    return m, rows, active

def imported(path, raw, known):
    for n in ast.walk(ast.parse(raw)):
        names = []
        if isinstance(n, ast.ImportFrom) and not n.level:
            if n.module == "tools":
                names = ["tools/" + x.name.replace(".", "/") + ".py" for x in n.names]
            elif n.module and n.module.startswith("tools."):
                names = [n.module.replace(".", "/") + ".py"]
            elif n.module and n.module.startswith("stoneage_"):
                names = ["tools/" + n.module + ".py"]
        elif isinstance(n, ast.Import):
            names = [x.name.replace(".", "/") + ".py" for x in n.names if x.name.startswith("tools.")]
            names += ["tools/" + x.name + ".py" for x in n.names if x.name.startswith("stoneage_")]
        for name in names:
            if name not in known:
                raise ValueError(f"missing local module {name} imported by {path}")
            yield name

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--paths", action="store_true")
    ap.add_argument("--archive", type=Path)
    args = ap.parse_args()
    m, rows, active = inputs()
    if args.paths:
        print("/tools/")
        print("\n".join("/" + r["path"] for r in rows if not r["path"].startswith("tools/")))
        return
    if args.archive is None:
        ap.error("--archive required")
    src = args.archive.resolve()
    a = m["archive"]
    if (git(src, "rev-parse", "HEAD"), git(src, "rev-parse", "HEAD^{tree}")) != (a["commit"], a["tree"]):
        raise ValueError("archive revision mismatch")
    print("MAINTENANCE_STAGE: read tree metadata without lazy blob size lookups", flush=True)
    tree = {}
    for line in git(src, "ls-tree", "-r", "HEAD").splitlines():
        meta, path = line.split("\t", 1)
        mode, kind, sha = meta.split()
        if kind == "blob" and mode in ("100644", "100755"):
            tree[path] = sha
    with tempfile.TemporaryDirectory(prefix="pet-maintenance-") as temp:
        work = Path(temp)
        for row in rows:
            if tree.get(row["path"]) != row["git_blob_sha"]:
                raise ValueError("archive pin mismatch")
            stage(src, work, row)
        for row in active:
            stage(ROOT, work, row)
        print(f"MAINTENANCE_STAGE: {len(rows)} pinned archive files and {len(active)} active files staged", flush=True)
        seen = {x["path"] for x in rows + active}
        queue = [x["path"] for x in active] + [x["path"] for x in rows if x["path"].endswith(".py")]
        scanned = set()
        helpers = []
        known = set(tree) | seen
        while queue:
            path = queue.pop()
            if path in scanned:
                continue
            scanned.add(path)
            for dep in imported(path, (work / path).read_bytes(), known):
                if dep not in seen:
                    helper = {"path": dep, "git_blob_sha": tree[dep], "bytes": (src / dep).stat().st_size}
                    stage(src, work, helper)
                    seen.add(dep)
                    helpers.append(helper)
                queue.append(dep)
        print(f"MAINTENANCE_STAGE: {len(helpers)} historical helper imports checked", flush=True)
        env = dict(os.environ)
        env["PYTHONPATH"] = str(work)
        def run(path, *args):
            print("MAINTENANCE_STAGE: run", path, *args, flush=True)
            return subprocess.check_output([sys.executable, "tools/stoneage_pet_" + path + ".py", *args], cwd=work, env=env, text=True, timeout=90)
        queue_output = run("gap_queue", "--current", "--verify")
        if "PET124_CURRENT_GAP_QUEUE_PASS 3563 source positions; historical 3015 retained" not in queue_output:
            raise ValueError("gap queue verification failed")
        print("PET_MAINTENANCE_QUEUE_PASS 3563 current, 3015 historical", flush=True)
        legacy = run("high_first_64_coverage")
        if "PET64_SUMMARY=" not in legacy:
            raise ValueError("historical coverage missing")
        print("PET_MAINTENANCE_LEGACY_COVERAGE_PASS", flush=True)
        current = run("high_first_64_coverage", "--current")
        c = json.loads(current)
        assert c["source_positions"] == 3015 and c["query_occurrences"] == 5924
        assert c["official_species_count"] is None and c["official_full_fields_certified"] == 0
        print("PET_MAINTENANCE_CURRENT_COVERAGE_PASS", flush=True)
        whole = run("whole_module_review")
        assert "PET_WHOLE_REVIEW_PASS" in whole
        matrix = run("final_review_matrix")
        assert "PET_FINAL_MATRIX_PASS" in matrix
        target = work / "pet-final-review-matrix.json"
        raw = target.read_bytes()
        reference = (work / m["expected"]["matrix_path"]).read_bytes()
        if raw != reference or blob(raw) != m["expected"]["matrix_git_blob"]:
            raise ValueError("final matrix byte mismatch")
        print("PET_MAINTENANCE_MATRIX_EXACT_PASS " + blob(raw), flush=True)
        print("PET_MAINTENANCE_MIGRATION_PASS " + json.dumps({"archive_files": len(rows), "active_code": len(active), "historical_helper_files": len(helpers), "helpers": sorted(helpers, key=lambda x: x["path"]), "matrix_bytes": len(raw), "matrix_git_blob": blob(raw), "official_closures": 0}, sort_keys=True), flush=True)

if __name__ == "__main__":
    main()
