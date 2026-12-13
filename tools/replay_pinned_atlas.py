"""Replay existing PET atlas metadata tests using exact immutable archive inputs."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "imports/active-atlas-dependencies-r1.json"

def blob(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()

def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()

def stage(source, destination, row):
    path = Path(row["path"])
    if path.is_absolute() or ".." in path.parts:
        raise ValueError("unsafe dependency path")
    file = source / path
    if not file.is_file() or file.is_symlink() or not file.resolve().is_relative_to(source.resolve()):
        raise ValueError("missing or unsafe dependency: " + str(path))
    raw = file.read_bytes()
    if len(raw) != row["bytes"] or blob(raw) != row["git_blob_sha"]:
        raise ValueError("dependency fingerprint mismatch: " + str(path))
    target = destination / path
    if target.exists():
        raise ValueError("duplicate dependency: " + str(path))
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(raw)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--paths", action="store_true")
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--export-preview-runtime", type=Path, help="Export public-only controlled preview code and qualified metadata")
    args = parser.parse_args()
    lock = json.loads(LOCK.read_text(encoding="utf-8"))
    archive = lock["archive"]
    rows = archive["files"]
    active = lock["active_code"]
    assert len(rows) == lock["expected"]["pinned_archive_files"]
    assert len(active) == lock["expected"]["active_code_files"]
    assert len({r["path"] for r in rows + active}) == len(rows + active)
    if args.paths:
        print("\n".join("/" + r["path"] for r in rows))
        return
    if args.archive is None:
        parser.error("--archive required")
    src = args.archive.resolve()
    if git(src, "rev-parse", "HEAD") != archive["commit"] or git(src, "rev-parse", "HEAD^{tree}") != archive["tree"]:
        raise ValueError("archive commit/tree mismatch")
    with tempfile.TemporaryDirectory(prefix="pet-atlas-migration-") as tmp:
        work = Path(tmp)
        for row in rows:
            stage(src, work, row)
        for row in active:
            stage(ROOT, work, row)
        subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", "test_stoneage_pet_offline_atlas.py", "-v"], cwd=work, check=True)
        if args.export_preview_runtime is not None:
            dest=args.export_preview_runtime.resolve()
            dest.mkdir(parents=True, exist_ok=False)
            for row in rows+active:
                if row["path"].startswith("tools/") and row["path"].endswith(".py"):
                    stage(work,dest,row)
            subprocess.run([sys.executable,"-c",
                "import json,sys;from pathlib import Path;sys.path.insert(0,'tools');from stoneage_pet_roster_session import fixture_inputs;Path(sys.argv[1]).write_text(json.dumps(fixture_inputs(),ensure_ascii=False,sort_keys=True)+'\\n',encoding='utf-8')",
                str(dest/"roster-preview-input.json")],cwd=work,check=True)
            entries=[]
            for path in sorted(dest.rglob("*")):
                if path.is_file():
                    raw=path.read_bytes()
                    entries.append({"path":path.relative_to(dest).as_posix(),
                                    "bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob_sha":blob(raw)})
            (dest/"bundle-manifest.json").write_text(json.dumps({"archive_commit":archive["commit"],
                "archive_tree":archive["tree"],"scope":"PUBLIC_CODE_AND_TWO_GRAPHIC_METADATA_ONLY",
                "files":entries},indent=2)+"\n",encoding="utf-8")
            print("PET_PUBLIC_PREVIEW_BUNDLE_PASS",len(entries),"files; no private assets")
    print("PASS: pinned PET metadata dependency replay; no browser/private assets/authority cutover")

if __name__ == "__main__":
    main()
