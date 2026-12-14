"""Read-only lifecycle binding to immutable, public atlas metadata.

No raw art, automatic source selection, native action inference or persistence
of resource candidates. Reuse the pinned atlas resolver and receipt contract.
"""
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import sys

from tools.replay_pinned_atlas import ROOT, LOCK, git, stage
from tools.stoneage_singleplayer_persistence import encode_persistent_state


def load_atlas(archive_dir):
    lock=json.loads(LOCK.read_text(encoding="utf-8"))
    archive=lock["archive"]
    source=Path(archive_dir).resolve()
    if git(source,"rev-parse","HEAD")!=archive["commit"] or git(source,"rev-parse","HEAD^{tree}")!=archive["tree"]:
        raise ValueError("atlas archive commit/tree mismatch")
    rows,active=archive["files"],lock["active_code"]
    assert len(rows)==lock["expected"]["pinned_archive_files"]
    assert len(active)==lock["expected"]["active_code_files"]
    assert len({r["path"] for r in rows+active})==len(rows+active)
    with TemporaryDirectory(prefix="pet-visual-atlas-") as directory:
        work=Path(directory)
        for row in rows:
            stage(source,work,row)
        for row in active:
            stage(ROOT,work,row)
        # The existing atlas imports its lookup as a top-level sibling.
        sys.path.insert(0,str(ROOT/"tools"))
        try:
            import stoneage_pet_offline_atlas as atlas
        finally:
            sys.path.pop(0)
        old_root=atlas.lookup.ROOT
        atlas.lookup.ROOT=work
        try:
            data=atlas.payload()
        finally:
            atlas.lookup.ROOT=old_root
    assert len(data["rows"])==lock["expected"]["atlas_source_positions"]
    assert data["official_species_count"] is None
    assert data["original_pixels_included"] is False
    return atlas,data


def visual_roster(atlas,data,player,templates):
    before=encode_persistent_state(player)
    rows=atlas.runtime_roster_visual_references(data,source_version="recovered25",
        player=player,templates=templates)
    assert encode_persistent_state(player)==before
    for row in rows:
        ref=row["reference"]
        assert ref["selected_resource"] is None
        assert ref["original_runtime_verified"] is False
        assert ref["official_identity_verified"] is False
        assert all(c["same_deployment_identity_verified"] is False for c in ref["candidates"])
    return rows
