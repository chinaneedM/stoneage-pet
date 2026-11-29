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
    print("PASS: pinned PET metadata dependency replay; no browser/private assets/authority cutover")

if __name__ == "__main__":
    main()
