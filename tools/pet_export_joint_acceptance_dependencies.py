"""Export only exact public Git dependencies actually read by the joint test.

This is a transport for owner-local acceptance, not a private asset bundle.
No original archives, executables, temp saves, credentials or screenshots.
The same synthetic control is executed without replacing its implementation.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args])


def blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def tracked(root):
    rows = {}
    for row in git(root, "ls-tree", "-rz", "HEAD").split(b"\0"):
        if not row:
            continue
        header, name = row.split(b"\t", 1)
        mode, kind, sha = header.decode().split()
        if kind == "blob" and mode in ("100644", "100755"):
            rows[os.fsdecode(name)] = (mode, sha)
    return rows


def normalize(path):
    path = Path(path)
    if path.suffix == ".pyc":
        try:
            return Path(importlib.util.source_from_cache(str(path)))
        except ValueError:
            pass
    return path


def export(dest, roots, opened):
    dest.mkdir(parents=True, exist_ok=False)
    maps = {label: tracked(root) for label, root in roots.items()}
    chosen = {label: set() for label in roots}
    # Nested sparse checkouts must be classified before their parent.
    ordered = sorted(roots.items(), key=lambda row: len(row[1].parts), reverse=True)
    for name in opened:
        path = normalize(name)
        for label, root in ordered:
            if path.is_relative_to(root):
                rel = path.relative_to(root).as_posix()
                if rel in maps[label]:
                    chosen[label].add(rel)
                break
    # Explicitly require private-mode reader and all three nonempty scopes.
    chosen["pet"].add("tools/stoneage_pet_private_assets.py")
    if any(not paths for paths in chosen.values()):
        raise ValueError("empty observed dependency scope")
    entries, identities = [], {}
    allowed = {"tools", "tests", "imports", "evidence", "research", "specs", "game"}
    for label, root in roots.items():
        commit = git(root, "rev-parse", "HEAD").decode().strip()
        tree = git(root, "rev-parse", "HEAD^{tree}").decode().strip()
        identities[label] = dict(commit=commit, tree=tree)
        for rel in sorted(chosen[label]):
            if rel.split("/")[0] not in allowed:
                raise ValueError("unexpected public dependency " + rel)
            mode, sha = maps[label][rel]
            src = root / rel
            if src.is_symlink() or not src.resolve().is_relative_to(root):
                raise ValueError("unsafe dependency " + rel)
            raw = src.read_bytes()
            if blob(raw) != sha:
                raise ValueError("working file differs from Git " + rel)
            target = dest / label / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            entries.append(dict(path=label+"/"+rel, git_blob_sha=sha, mode=mode,
                                bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest()))
        # Actual raw Git objects, not a fabricated .git directory. Owner-local
        # restore can verify them with hash-object and create a partial object
        # view for the existing rev-parse checks. No full checkout is claimed.
        for kind, sha in (("commit",commit),("tree",tree)):
            raw = git(root,"cat-file",kind,sha)
            calculated = hashlib.sha1(kind.encode()+b" "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
            if calculated != sha:
                raise ValueError("Git object mismatch")
            target = dest / "git-identity" / label / kind
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            entries.append(dict(path=target.relative_to(dest).as_posix(),git_object_type=kind,
                                git_object_sha=sha,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()))
    manifest=dict(schema="stoneage.pet.joint-acceptance.public-dependencies.r1",
                  scopes=identities,files=entries,observed_synthetic_run=True,
                  private_assets_included=False,full_checkout=False)
    (dest/"manifest.json").write_text(json.dumps(manifest,sort_keys=True,indent=2)+"\n")
    print("PET_PUBLIC_JOINT_DEPENDENCIES", {k:len(v) for k,v in chosen.items()},
          sum(x["bytes"] for x in entries), file=sys.stderr)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--export",type=Path,required=True)
    p.add_argument("--pet-root",type=Path,required=True)
    p.add_argument("--shared-root",type=Path,required=True)
    p.add_argument("--atlas-root",type=Path,required=True)
    p.add_argument("args",nargs=argparse.REMAINDER)
    a=p.parse_args()
    roots={"pet":a.pet_root.resolve(),"shared":a.shared_root.resolve(),
           "atlas":a.atlas_root.resolve()}
    opened=set()
    def audit(event, args):
        if event=="open" and isinstance(args[0],(str,bytes,os.PathLike)):
            opened.add(os.path.abspath(os.fsdecode(args[0])))
    sys.addaudithook(audit)
    argv=a.args[1:] if a.args[:1]==["--"] else a.args
    if "--synthetic" not in argv or "--r123" in argv:
        raise ValueError("public export requires existing synthetic test")
    sys.argv=["tools.pet_saved_battle_compatible_acceptance",*argv]
    runpy.run_module("tools.pet_saved_battle_compatible_acceptance",run_name="__main__")
    for mod in tuple(sys.modules.values()):
        path=getattr(mod,"__file__",None)
        if isinstance(path,str):
            opened.add(os.path.abspath(path))
    export(a.export.resolve(),roots,tuple(opened))


if __name__=="__main__":
    main()
