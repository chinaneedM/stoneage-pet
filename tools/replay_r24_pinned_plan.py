"""Verify R24's imported code and plan in a minimal isolated archive workspace."""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "candidates/R24-CN85-remaining-501/manifest.json"

def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()

def blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()

def verify(raw, expected, path):
    if blob(raw) != expected:
        raise ValueError(f"blob mismatch: {path}")

def dependencies(raw):
    for node in ast.walk(ast.parse(raw)):
        if isinstance(node, ast.ImportFrom) and node.level == 0:
            if node.module == "tools":
                for alias in node.names:
                    if alias.name == "*":
                        raise ValueError("unbounded tools import")
                    yield "tools/" + alias.name.replace(".", "/") + ".py"
            elif node.module and node.module.startswith("tools."):
                yield node.module.replace(".", "/") + ".py"
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith("tools."):
                    yield alias.name.replace(".", "/") + ".py"

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--archive", required=True, type=Path)
    args = ap.parse_args()
    m = json.loads(MANIFEST.read_text(encoding="utf-8"))
    p = m["plan_replay"]
    archive = args.archive.resolve()
    if (git(archive, "rev-parse", "HEAD"), git(archive, "rev-parse", "HEAD^{tree}")) != (p["archive_commit"], p["archive_tree"]):
        raise ValueError("archive revision mismatch")
    tree = {}
    for row in git(archive, "ls-tree", "-r", "HEAD").splitlines():
        meta, path = row.split("\t", 1)
        mode, kind, sha = meta.split()
        if kind == "blob" and mode in ("100644", "100755"):
            tree[path] = sha
    entry = p["entry_path"]
    local = ROOT / m["tool"]["target_path"]
    raw = local.read_bytes()
    verify(raw, m["tool"]["source_blob_sha"], entry)
    verify(raw, tree[entry], entry)
    for row in m["dependency_pins"]:
        if tree[row["path"]] != row["blob_sha"]:
            raise ValueError("direct dependency mismatch")
    with tempfile.TemporaryDirectory(prefix="r24-plan-") as temp:
        work = Path(temp)
        seen = {}
        def stage(path, data=None):
            rel = Path(path)
            if rel.is_absolute() or ".." in rel.parts:
                raise ValueError("unsafe path")
            if data is None:
                src = archive / rel
                if not src.is_file() or src.is_symlink() or not src.resolve().is_relative_to(archive):
                    raise ValueError(f"missing dependency: {path}")
                data = src.read_bytes()
            verify(data, tree[path], path)
            target = work / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            seen[path] = {"git_blob_sha": tree[path], "bytes": len(data)}
            return data
        queue = [entry]
        while queue:
            path = queue.pop()
            if path in seen:
                continue
            data = stage(path, raw if path == entry else None)
            queue.extend(dependencies(data))
        code_count = len(seen)
        for row in p["data"]:
            if tree[row["path"]] != row["git_blob_sha"]:
                raise ValueError("plan data pin mismatch")
            stage(row["path"])
        # No archive path inherited: only the staged closure is importable.
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        result = subprocess.run([sys.executable, "-m", "tools.stoneage_pet_atlas_r24_cn85_remaining", "--plan-only"], cwd=work, env=env, capture_output=True, text=True)
        print(result.stdout, end="")
        print(result.stderr, end="", file=sys.stderr)
        result.check_returncode()
        lines = [s for s in result.stdout.splitlines() if s.startswith("R24_PLAN=")]
        if len(lines) != 1 or json.loads(lines[0].split("=", 1)[1]) != p["expected"]:
            raise ValueError("plan replay differs")
        if "R13_SELFTEST_PASS" not in result.stdout or "R24_TRANSPORT_SELFTEST_PASS" not in result.stdout:
            raise ValueError("missing existing selftest receipts")
        print("R24_MIGRATION=" + json.dumps({"code_files": code_count, "data_files": len(p["data"]), "verified_files": seen, "source_extraction_performed": False}, sort_keys=True))
if __name__ == "__main__":
    main()
