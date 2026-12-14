"""Exact absent-graphic resource route inventory and optional private replay.

One controlled representative identity per distinct missing graphic. Each
explicit strict sample option is exercised, not chosen as a gameplay default.
Package candidates from static route tables may not enumerate all reused
frame archives; only the authenticated provider can resolve actual reads.
"""
from collections import Counter
from pathlib import Path
from types import MappingProxyType

from tools.pet_compatible_playback import CompatiblePlayback
from tools.pet_indexed_framebuffer_preview import PreviewPolicy,grayscale_table


def inventory_missing(routes,cases,groups,package_routes):
    by_graphic={}
    for tid,vid,g in sorted(cases):
        by_graphic.setdefault(g,(tid,vid))
    result=[]
    for graphic,r in sorted(routes.items()):
        if r["coverage"]!="absent":
            continue
        if r["selected_resource"] is not None or not r["compatible_options"]:
            raise ValueError("missing graphic lacks explicit unselected choices")
        tid,vid=by_graphic[graphic]
        for source,key,spr,index in r["compatible_options"]:
            if source!="hf74" or not key.isascii() or not key.isdecimal():
                raise ValueError("unexpected missing graphic source")
            gid=int(key)
            route,g,digest=groups[gid]
            if (g,digest)!=(graphic,spr) or str(gid)!=key:
                raise ValueError("missing graphic group identity mismatch")
            receipt,_,archives,_=package_routes[route]
            if isinstance(archives,str):
                archives=(archives,)
            result.append({"graphic":graphic,"template_id":tid,"variant_id":vid,
                "option":dict(source=source,source_id=key,spr_sha256=spr,sequence_index=index),
                "route":route,"receipt_package":receipt,
                "declared_frame_packages":tuple(archives)})
    return tuple(result)


def _frames(playback,policy):
    """Compare every generated framebuffer, not only the PNG signature."""
    from hashlib import sha256
    from io import BytesIO
    from PIL import Image

    def witness(view,index):
        assert view["index"]==index
        assert not view["native_render_verified"] and not view["native_timing_verified"]
        with Image.open(BytesIO(view["png"])) as image:
            assert image.format=="PNG" and image.size==(policy.width,policy.height)
            assert image.convert("RGBA").tobytes()==view["rgba"]
            assert image.convert("RGBA").getbbox() is not None
        return (sha256(view["rgba"]).hexdigest(),sha256(view["png"]).hexdigest())

    result=[witness(playback.play(),0)]
    for i in range(1,len(playback.plan.frames)):
        frame,=playback.advance(policy.interval_ms)
        result.append(witness(frame,i))
    wrap,=playback.advance(policy.interval_ms)
    assert witness(wrap,0)==result[0]
    playback.pause()
    assert playback.advance(policy.interval_ms)==()
    return tuple(result)


def replay_saved_rows(rows,atlas,templates,provider,save_root):
    """Controlled source-derived identities, real persistent domain and disk.

    The caller supplies the provider explicitly. Public smoke uses marked test
    pixels; private_replay supplies only the existing authenticated provider.
    These are not captures from an original live game or native action mappings.
    """
    from stoneage_pet_roster_preview_assets import RuntimeRosterAssets
    from tools.stoneage_singleplayer_domain import (
        PetActor,PetSlot,PetTemplateId,EnemyVariantId,PersistentPlayerState)
    from tools.stoneage_singleplayer_persistence import encode_persistent_state,decode_persistent_state
    from tools.stoneage_local_filesystem_persistence import LocalFilesystemPersistenceStore
    save_root=Path(save_root)
    if not save_root.is_dir() or any(save_root.iterdir()):
        raise ValueError("empty dedicated replay save directory required")
    counts=Counter()
    graphics=set()
    policy=PreviewPolicy(384,384,grayscale_table(),0,False,100)
    store=LocalFilesystemPersistenceStore(save_root)
    for row in rows:
        tid,vid,g=row["template_id"],row["variant_id"],row["graphic"]
        # Same graphic and source identity, separate owned instances and names.
        def actor(slot,name,level):
            return PetActor(PetSlot(slot),EnemyVariantId(vid),PetTemplateId(tid),None,
                MappingProxyType({"graphic_id":g,"level":level,"free_name":name}),())
        initial=PersistentPlayerState(pets={PetSlot(0):actor(0,"fixture-A",1),
            PetSlot(3):actor(3,"fixture-B",2)},default_pet_slot=PetSlot(3))
        before=encode_persistent_state(initial)
        assets=RuntimeRosterAssets(atlas,source_version="recovered25",player=initial,
            templates=templates,providers={"hf74":provider})
        playback=CompatiblePlayback(assets,slot=3,option=row["option"],policy=policy)
        binding=playback.binding
        assert (binding["roster"]["template_id"],binding["roster"]["variant_id"],
                binding["graphic"],binding["roster"]["slot"])==(tid,vid,g,3)
        assert binding["roster"]["name"]=="fixture-B" and binding["roster"]["default"]
        first=_frames(playback,policy)
        assert encode_persistent_state(initial)==before
        store.save("controlled-missing-roster",before)
        files=tuple(save_root.iterdir())
        assert len(files)==1 and files[0].is_file() and files[0].name.endswith(".save.json")
        disk=files[0].read_bytes()
        assert disk==before.encode("utf-8")
        fresh_store=LocalFilesystemPersistenceStore(save_root)
        raw=fresh_store.load("controlled-missing-roster")
        assert raw==before
        player=decode_persistent_state(raw)
        assert player is not initial and encode_persistent_state(player)==before
        assert player.default_pet_slot==PetSlot(3) and set(player.pets)=={PetSlot(0),PetSlot(3)}
        assert player.pets[PetSlot(0)].state["free_name"]=="fixture-A"
        assert player.pets[PetSlot(3)].state["free_name"]=="fixture-B"
        # Refresh the old view to invalidate previous plans, then create an
        # independent adapter over the newly deserialized player.
        assets.replace_roster(player,templates)
        try:
            playback.current()
        except ValueError as exc:
            assert "stale" in str(exc)
        else:
            raise AssertionError("old compatible roster plan accepted")
        fresh=RuntimeRosterAssets(atlas,source_version="recovered25",player=player,
            templates=templates,providers={"hf74":provider})
        other=CompatiblePlayback(fresh,slot=0,option=row["option"],policy=policy)
        assert not other.binding["roster"]["default"] and other.binding["roster"]["name"]=="fixture-A"
        assert other.binding["roster"]["slot"]==0 and other.current()["rgba"]
        for slot in (1,5):
            try:
                CompatiblePlayback(fresh,slot=slot,option=row["option"],policy=policy)
            except ValueError:
                pass
            else:
                raise AssertionError("unowned slot accepted")
        resumed=CompatiblePlayback(fresh,slot=3,option=row["option"],policy=policy)
        assert resumed.binding==binding
        assert _frames(resumed,policy)==first
        assert encode_persistent_state(player)==before
        assert tuple(save_root.iterdir())==files and files[0].read_bytes()==disk
        counts["options"]+=1
        counts["frames"]+=len(first)
        counts["disk_reload"]+=1
        counts["framebuffer_equal"]+=1
        counts["stale_refused"]+=1
        counts["independent_slots"]+=1
        counts["save_unchanged"]+=1
        graphics.add(g)
    counts["graphics"]=len(graphics)
    return dict(counts)


def private_replay(rows,atlas,templates,directory):
    from tempfile import TemporaryDirectory
    from stoneage_pet_late_motion_assets import LateMotionAssets
    directory=Path(directory)
    if not directory.is_dir():
        raise ValueError("existing owner-private package directory required")
    # The public smoke provider is never a fallback for unavailable assets.
    with LateMotionAssets(directory,color_preview=True) as provider, TemporaryDirectory(
            prefix="pet-private-disk-replay-") as save_root:
        return replay_saved_rows(rows,atlas,templates,provider,save_root)
