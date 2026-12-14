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


def private_replay(rows,atlas,templates,directory):
    from stoneage_pet_late_motion_assets import LateMotionAssets
    from stoneage_pet_roster_preview_assets import RuntimeRosterAssets
    from tools.stoneage_singleplayer_domain import (
        PetActor,PetSlot,PetTemplateId,EnemyVariantId,PersistentPlayerState)
    from tools.stoneage_singleplayer_persistence import encode_persistent_state,decode_persistent_state
    directory=Path(directory)
    if not directory.is_dir():
        raise ValueError("existing owner-private package directory required")
    counts=Counter()
    graphics=set()
    policy=PreviewPolicy(384,384,grayscale_table(),0,False,100)
    # Use existing strict provider. No test fixtures substitute for absent packages.
    with LateMotionAssets(directory,color_preview=True) as provider:
        for row in rows:
            tid,vid,g=row["template_id"],row["variant_id"],row["graphic"]
            actor=PetActor(PetSlot(0),EnemyVariantId(vid),PetTemplateId(tid),None,
                MappingProxyType({"graphic_id":g,"level":1}),())
            before=encode_persistent_state(PersistentPlayerState(
                pets={PetSlot(0):actor},default_pet_slot=PetSlot(0)))
            player=decode_persistent_state(before)
            assets=RuntimeRosterAssets(atlas,source_version="recovered25",player=player,
                templates=templates,providers={"hf74":provider})
            playback=CompatiblePlayback(assets,slot=0,option=row["option"],policy=policy)
            binding=playback.binding
            assert (binding["roster"]["template_id"],binding["roster"]["variant_id"],
                    binding["graphic"])==(tid,vid,g)
            view=playback.play()
            assert view["index"]==0
            for i in range(1,len(playback.plan.frames)):
                frame,=playback.advance(policy.interval_ms)
                assert frame["index"]==i and frame["png"][:8]==b"\x89PNG\r\n\x1a\n"
                assert not frame["native_render_verified"]
            playback.pause()
            assert playback.advance(policy.interval_ms)==()
            assets.replace_roster(player,templates)
            try:
                playback.current()
            except ValueError as exc:
                assert "stale" in str(exc)
            else:
                raise AssertionError("old compatible roster plan accepted")
            assert encode_persistent_state(player)==before
            counts["options"]+=1
            counts["frames"]+=len(playback.plan.frames)
            graphics.add(g)
    counts["graphics"]=len(graphics)
    return dict(counts)
