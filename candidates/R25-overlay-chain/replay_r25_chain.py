"""Rebuild the three exact private R25 index ZIPs from the pinned R24 base.

No source downloads, browser execution, or uploads. Original builders remain intact.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent


def sha(data):
    return hashlib.sha256(data).hexdigest()


def verify_file(path, expected, size=None):
    raw = path.read_bytes()
    if sha(raw) != expected or (size is not None and len(raw) != size):
        raise ValueError(f"archive mismatch: {path.name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    manifest = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
    replay = manifest["deterministic_replay"]
    base = args.base.resolve()
    verify_file(base, manifest["base"]["sha256"], replay["base_bytes"])
    with zipfile.ZipFile(base) as z:
        if z.testzip() is not None:
            raise ValueError("R24 base CRC failure")
    output = args.output.resolve()
    if output.exists():
        raise FileExistsError(output)
    scripts = {Path(r["target_path"]).name: r for r in manifest["source_files"]}
    with tempfile.TemporaryDirectory(prefix="r25-exact-chain-") as temp:
        work = Path(temp)
        recipe = work / "recipes"
        recipe.mkdir()
        old_base = work / "r24-recheck"
        old_base.mkdir()
        shutil.copyfile(base, old_base / replay["base_name"])
        previous = manifest["base"]["sha256"]
        completed = []
        for spec, snap in zip(replay["stages"], manifest["snapshots"], strict=True):
            if spec["version"] != snap["version"] or snap["base_sha256"] != previous:
                raise ValueError("chain pin mismatch")
            name = spec["script"]
            row = scripts[name]
            src = ROOT / name
            raw = src.read_bytes()
            blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
            if len(raw) != row["source_bytes"] or blob != row["target_git_blob_sha"]:
                raise ValueError(f"recipe byte mismatch: {name}")
            script = recipe / name
            script.write_bytes(raw)
            subprocess.run([sys.executable, str(script)], cwd=recipe, check=True)
            archive = recipe / snap["name"]
            normalized = recipe / (snap["name"] + ".pinned")
            with zipfile.ZipFile(archive) as original, zipfile.ZipFile(normalized, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as fixed:
                if original.testzip() is not None or original.namelist() != [m["name"] for m in spec["members"]]:
                    raise ValueError("rebuilt ZIP layout or CRC mismatch")
                for member in spec["members"]:
                    data = original.read(member["name"])
                    if len(data) != member["bytes"] or sha(data) != member["sha256"]:
                        raise ValueError(f"member mismatch: {member['name']}")
                    info = zipfile.ZipInfo(member["name"], tuple(member["date_time"]))
                    info.create_system = 3
                    fixed.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=6)
            verify_file(normalized, snap["sha256"], snap["bytes"])
            normalized.replace(archive)
            previous = snap["sha256"]
            completed.append(archive)
            print(f"EXACT {snap['version']} {previous}", flush=True)
        output.mkdir(parents=True, exist_ok=False)
        for archive in completed:
            shutil.copyfile(archive, output / archive.name)
        print("PASS: R24 base-only R25 exact chain; no browser or historical field acceptance", flush=True)


if __name__ == "__main__":
    main()
