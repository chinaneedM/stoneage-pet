"""Run the existing PET query CLI from exact pinned dependencies without copying history permanently."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from replay_pinned_atlas import ROOT, LOCK, blob, git, stage

EXT = ROOT / "imports/active-cli-dependencies-r1.json"

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--paths", action="store_true")
    ap.add_argument("--archive", type=Path)
    ap.add_argument("--acceptance", action="store_true")
    ap.add_argument("query_args", nargs=argparse.REMAINDER)
    args = ap.parse_args()
    base_raw = LOCK.read_bytes()
    b = json.loads(base_raw)
    e = json.loads(EXT.read_bytes())
    if blob(base_raw) != e["base_manifest"]["git_blob_sha"]:
        raise ValueError("base dependency manifest changed")
    rows = b["archive"]["files"] + e["archive"]["additional_files"]
    # Stage only actual active query code; the R23 test remains in its own gate.
    active = [x for x in b["active_code"] if x["path"].startswith("tools/")] + e["active_code"]
    assert len(rows) == e["expected"]["archive_files"]
    assert sum(x["bytes"] for x in rows) == e["expected"]["archive_bytes"]
    assert len({r["path"] for r in rows + active}) == len(rows + active)
    if args.paths:
        print("\n".join("/" + r["path"] for r in rows))
        return
    if args.archive is None:
        ap.error("--archive required")
    src = args.archive.resolve()
    a = e["archive"]
    if (git(src, "rev-parse", "HEAD"), git(src, "rev-parse", "HEAD^{tree}")) != (a["commit"], a["tree"]):
        raise ValueError("archive revision mismatch")
    with tempfile.TemporaryDirectory(prefix="pet-active-cli-") as temp:
        work = Path(temp)
        for row in rows:
            stage(src, work, row)
        for row in active:
            stage(ROOT, work, row)
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        def run(cmd):
            return subprocess.check_output([sys.executable, "tools/stoneage_pet_source_lookup.py", *cmd], cwd=work, env=env, text=True)
        if args.acceptance:
            tests = [
                (["--verify"], None),
                (["--legacy-pet16", "--verify"], "PET16_LEGACY_ACCESS_PASS"),
                (["--documentary", "--verify"], "PET_DOCUMENTARY_LOOKUP_PASS"),
                (["--history", "--verify"], "PET_HISTORY_ACCESS_PASS"),
                (["--annual-names", "--verify"], "PET_ANNUAL_NAMES_PASS"),
                (["--kr-archive", "--verify"], "PET_KR_ARCHIVE_ACCESS_PASS"),
            ]
            for cmd, marker in tests:
                result = run(cmd)
                if marker and marker not in result:
                    raise ValueError("missing acceptance marker: " + marker)
                print("PASS", " ".join(cmd), result.strip()[:1000], flush=True)
            queries = [
                ["--query", "PET-000001", "--source", "tw10", "--exact", "--full"],
                ["--legacy-pet16", "--source", "jp_official_web", "--query", "\u30a6\u30fc\u30ea", "--exact", "--full"],
                ["--documentary", "--source", "cn20_commission", "--query", "\u4e4c\u529b", "--exact", "--full"],
                ["--history", "--year", "2003", "--region", "CN", "--full"],
                ["--annual-names", "--year", "2003", "--region", "CN", "--query", "\u6ce2\u6bd4", "--exact", "--full"],
                ["--kr-archive", "--query", "4_024.gif", "--exact", "--full"],
                ["--visual-graphic", "100250", "--full"],
            ]
            for cmd in queries:
                value = json.loads(run(cmd))
                if "official_species_count" in value:
                    assert value["official_species_count"] is None
                if "results" in value:
                    assert value["results"], cmd
                if "--annual-names" in cmd:
                    assert value["pet_label_evidence"], cmd
                if "--history" in cmd:
                    assert value["years"], cmd
                print("PASS query", " ".join(cmd), flush=True)
            print("PET_ACTIVE_CLI_MIGRATION_PASS 6 verify + 7 queries; no new official closure", flush=True)
        else:
            query = args.query_args
            if query and query[0] == "--":
                query = query[1:]
            print(run(query), end="")

if __name__ == "__main__":
    main()
