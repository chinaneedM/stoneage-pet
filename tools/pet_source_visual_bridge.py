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
            import stoneage_pet_r4_motion_acceptance
            import stoneage_pet_roster_preview_assets
        finally:
            sys.path.pop(0)
        old_root=atlas.lookup.ROOT
        atlas.lookup.ROOT=work
        try:
            data=atlas.payload()
            from stoneage_pet_r4_motion_acceptance import _roster_projection, roster_cases
            projection,tables=_roster_projection(work)
            cases,_,refs=roster_cases(projection,tables)
        finally:
            atlas.lookup.ROOT=old_root
    assert len(data["rows"])==lock["expected"]["atlas_source_positions"]
    assert data["official_species_count"] is None
    assert data["original_pixels_included"] is False
    return atlas,data,(frozenset(cases),dict(refs))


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

def motion_options(reference, motion_index):
    """Expose exact existing strict sample choices; never choose a default."""
    cases,refs=motion_index
    graphic=reference["graphic_id"]
    identity=(reference["template_id"],reference["variant_id"],graphic)
    if identity not in cases:
        raise ValueError("runtime pet not in pinned capture motion census")
    candidates={c["spr_sha256"] for c in reference["candidates"]
                if c["graphic"]==graphic}
    options=[]
    for source,key,spr,index in refs[graphic]:
        if spr not in candidates:
            raise ValueError("motion sample not an exact atlas candidate")
        options.append(dict(source=source,source_id=key,spr_sha256=spr,
                            sequence_index=index))
    if not options:
        raise ValueError("no qualified motion sample")
    return tuple(options)


def owner_local_motion_check(atlas_data,player,templates,options,private_dir):
    """Opt-in only: verify actual first-frame bytes via existing private readers.

    No pixels or frame digests emitted. These are strict sample previews, not
    mappings from battle commands to original SPR actions.
    """
    from contextlib import ExitStack
    from stoneage_pet_private_assets import R123Assets
    from stoneage_pet_late_motion_assets import LateMotionAssets
    from stoneage_pet_roster_preview_assets import RuntimeRosterAssets
    before=encode_persistent_state(player)
    with ExitStack() as stack:
        providers={}
        for source in {o["source"] for o in options}:
            provider=(R123Assets(private_dir/"StoneAge-PET-R123-WAYI-Events.zip")
                      if source=="tw10" else LateMotionAssets(private_dir,color_preview=True))
            providers[source]=stack.enter_context(provider)
        assets=RuntimeRosterAssets(atlas_data,source_version="recovered25",player=player,
                                    templates=templates,providers=providers)
        plans=[]
        for option in options:
            plan=assets.sequence_for_slot(slot=0,**option)
            assert assets.read_frame(plan,0)
            assert not plan["original_timing_verified"] and not plan["original_palette_verified"]
            plans.append(plan)
        assets.replace_roster(player,templates)
        for plan in plans:
            try:
                assets.read_frame(plan,0)
            except ValueError as exc:
                assert "stale" in str(exc)
            else:
                raise AssertionError("stale preview plan accepted")
    assert before==encode_persistent_state(player)
