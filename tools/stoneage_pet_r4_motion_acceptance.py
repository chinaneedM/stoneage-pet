"""Owner-local named motion audit across pinned private deliveries.

No image bytes or screenshots are written. Independent R28 source fields
are checked even when the gray and color providers agree with each other.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path

from stoneage_pet_late_motion_assets import (
    LateMotionAssets, R4_NAMED_GROUPS, R6_NAMED_GROUPS, R7_NAMED_GROUPS,
    R7_EXTRA_NAMED_GROUPS, R7_PRIOR_NAMED_GROUPS, R8_NAMED_GROUPS,
    R8_EXTRA_NAMED_GROUPS, R9_NAMED_GROUPS, R6_SENTINEL_GROUPS,
    R10_SENTINEL_GROUPS, SENTINEL_INDICES, SENTINEL_ONLY, BOUNDED,
)


# Computed from the immutable R28 group, animation and frame TSVs, outside
# the private providers. Source blobs and field order are in the atlas receipt.
R28_SHA256 = {
    "r4": "dc934e2121131f39c1f9cabf07a6354ad88a76875d0941a78dfe5bb42b1b9752",
    "r6": "885788b528a8a8705cfb20119ac4639f3f1783af124e5bf13a6965d78ea757a3",
    "r7": "c260605fc326fb3c21891bcb685813056c5a4764a131b712d8ff5c2da924816f",
    "r7-extra": "6d816dcd64d2430cc8ebb96b7d8b491d024d4342c0ba850ef869b9a1fe360938",
    "r7-prior": "c8d86c59280fd1a5c1299d07b4cbe2aa06cb869d4171ad2d423e21ecf5f257a7",
    "r8": "7c40b8a92205abdf7f2b62a3ed7af616ffee54d5d665ef0aa3a5fa3b67e8c01f",
    "r8-extra": "5012ef96ecbb541969605c9b2a54a60c3875321c81b0a591aa47eff62ae1e564",
    "r9": "31b2ed30c780f5d3e34243ff6dceebdab3ffd0f07ecc0623a2b3a2f97fefed55",
    "r6-sentinel": "5e99ca65347bdd9c034a6f268b35ae9a7aff368c18771ec78714b5f66133328c",
    "r10-sentinel": "5a832240a8c446da1015dc652627e1e6da89d605bff88b69c0f1f214c0767533",
}


def source_line(plan):
    frames = [[bitmap, *fields] for bitmap, fields in
              zip(plan["bitmaps"], plan["source_fields"], strict=True)]
    row = [int(plan["source_id"]), plan["graphic"], plan["spr_sha256"],
           plan["sequence_index"], plan["action"], plan["direction"],
           plan["duration_raw"], frames]
    return (json.dumps(row, separators=(",", ":")) + "\n").encode("ascii")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def replay(directory, *, native=False, batch="r4", allow_bounded=False):
    if batch == "r10-sentinel" and not allow_bounded:
        raise ValueError("R10 includes three bounded sequences; pass --allow-bounded explicitly")
    selected, expected_groups, expected_sequences, expected_frames, expected_png = {
        "r4": (R4_NAMED_GROUPS, 27, 2451, 17370, 7413),
        "r6": (R6_NAMED_GROUPS, 179, 14927, 92292, 54746),
        "r6-sentinel": (R6_SENTINEL_GROUPS, 13, 1352, 7472, 3808),
        "r10-sentinel": (R10_SENTINEL_GROUPS, 3, 312, 1208, 888),
        "r7": (R7_NAMED_GROUPS, 7, 392, 2264, 1936),
        "r7-extra": (R7_EXTRA_NAMED_GROUPS, 113, 6212, 27878, 14916),
        "r7-prior": (R7_PRIOR_NAMED_GROUPS, 72, 7488, 31608, 27216),
        "r8": (R8_NAMED_GROUPS, 86, 2066, 12982, 10062),
        "r8-extra": (R8_EXTRA_NAMED_GROUPS, 106, 4286, 23549, 19876),
        "r9": (R9_NAMED_GROUPS, 1, 56, 576, 480),
    }[batch]
    from PIL import Image, ImageOps
    groups=[]
    seen=set()
    screens=[]
    digest = hashlib.sha256()
    sentinel_count = sentinel_positions = bounded_count = blank_screens = 0
    sparse = batch in ("r6-sentinel", "r10-sentinel")
    with LateMotionAssets(directory, allow_bounded=allow_bounded) as gray, \
            LateMotionAssets(directory, color_preview=True, allow_bounded=allow_bounded) as color:
        root=None
        try:
            if native:
                import tkinter as tk
                from PIL import ImageGrab, ImageChops
                from stoneage_pet_desktop_preview import DesktopPreview
                root=tk.Tk()
                root.geometry("+10+10")
                preview=DesktopPreview(root,color,preview_ms=50,zoom=1)
            for gid,(graphic,spr,n,total) in sorted(selected.items()):
                occurrences=0
                own=set()
                for seq in range(n):
                    args=dict(source="hf74",source_id=str(gid),graphic=graphic,
                              spr_sha256=spr,sequence_index=seq)
                    a,b=gray.sequence(**args),color.sequence(**args)
                    require(a["bitmaps"]==b["bitmaps"] and a["source_fields"]==b["source_fields"]
                            and a["action"]==b["action"] and a["direction"]==b["direction"]
                            and a["duration_raw"]==b["duration_raw"],"paired plan mismatch")
                    require(not a["original_palette_verified"] and not b["original_palette_verified"],
                            "candidate palette promoted")
                    digest.update(source_line(a))
                    empty = a["scope"] == SENTINEL_ONLY
                    require(empty == (sparse and seq in SENTINEL_INDICES),
                            "unexpected sentinel position")
                    if empty:
                        require(a == b and not a["paths"] and not a["frame_grades"]
                                and a["bitmaps"] and all(v is None for v in a["bitmaps"]),
                                "sentinel acquired a drawable frame")
                        sentinel_count += 1
                        sentinel_positions += len(a["bitmaps"])
                    else:
                        require(len(a["paths"]) == len(b["paths"]) == len(a["bitmaps"]) > 0
                                and a["frame_grades"] == b["frame_grades"],
                                "drawable frame inventory mismatch")
                        bounded_count += int(BOUNDED in a["frame_grades"])
                    occurrences+=len(a["paths"])
                    for i,path in enumerate(a["paths"]):
                        own.add(path)
                        if path in seen:
                            continue
                        raw=gray.read_frame(a,i)
                        painted=color.read_frame(b,i)
                        with Image.open(io.BytesIO(raw)) as g, Image.open(io.BytesIO(painted)) as c:
                            g.load();c.load()
                            require(g.mode=="L" and c.mode=="P" and g.size==c.size,
                                    "paired image geometry or mode mismatch")
                            require(ImageOps.flip(g).tobytes()==c.tobytes() and c.info.get("transparency")==0,
                                    "candidate color index transform mismatch")
                        seen.add(path)
                    before = sparse and seq + 1 in SENTINEL_INDICES
                    after = sparse and seq - 1 in SENTINEL_INDICES
                    if native and (seq == 0 or before or empty or after):
                        if empty or after:
                            if empty:
                                preview.play()
                                require(preview._pending is not None, "no timer before sentinel")
                            preview.sequence_text.set(str(seq))
                            preview.select_sequence()
                            require(preview.plan == b, "source index changed while switching")
                        else:
                            preview.load(b)
                        if empty:
                            preview.play()
                            preview.step(1)
                            require(preview._pending is None and preview.timing is None
                                    and preview._photo is None, "sentinel playback was armed")
                            blank_screens += 1
                        samples = (None,) if empty else ((0, len(b["paths"])-1) if seq == 0 else (0,))
                        for i in samples:
                            if i:
                                preview.step(-1)
                            root.update()
                            x,y=preview.canvas.winfo_rootx(),preview.canvas.winfo_rooty()
                            shot=ImageGrab.grab(bbox=(x,y,x+640,y+480)).convert("RGB")
                            expected=Image.new("RGBA",(640,480),"#243648")
                            if i is not None:
                                with Image.open(io.BytesIO(color.read_frame(b,i))) as im:
                                    rgba=im.convert("RGBA")
                                expected.alpha_composite(rgba,(320-rgba.width//2,240-rgba.height//2))
                            require(ImageChops.difference(shot,expected.convert("RGB")).getbbox() is None,
                                    "native candidate framebuffer mismatch")
                            screens.append({"group_id":gid,"sequence_index":seq,"frame_index":i,
                                            "screen_sha256":hashlib.sha256(shot.tobytes()).hexdigest()})
                require(occurrences==total,"named group frame census changed")
                groups.append({"group_id":gid,"graphic":graphic,"spr_sha256":spr,"sequences":n,
                               "frame_occurrences":total,"distinct_png_paths":len(own)})
        finally:
            if root is not None:
                preview.pause()
                root.destroy()
    require(digest.hexdigest() == R28_SHA256[batch], "R28 source sequence or frame fields differ")
    require(bounded_count == (3 if batch == "r10-sentinel" else 0), "bounded sequence census changed")
    require(len(groups)==expected_groups and len(seen)==expected_png,"named private group or image census changed")
    require(sum(g["sequences"] for g in groups)==expected_sequences and
            sum(g["frame_occurrences"] for g in groups)==expected_frames,"named sequence census changed")
    return {"schema":f"stoneage.pet.named-{batch}-private-motion-replay.r1",
            "groups":groups,"group_count":len(groups),"sequences":expected_sequences,"frame_occurrences":expected_frames,
            "r28_source_plan_sha256":digest.hexdigest(),
            "sentinel_only_sequences":sentinel_count,"sentinel_positions":sentinel_positions,
            "drawable_sequences":expected_sequences-sentinel_count,
            "bounded_sequences":bounded_count,"native_blank_comparisons":blank_screens,
            "distinct_gray_png":len(seen),"distinct_candidate_color_png":len(seen),
            "paired_index_transform_verified":True,"native_comparisons":len(screens),
            "native_exact_matches":len(screens),"screens":screens,
            "original_palette_verified":False,"original_timing_verified":False,
            "original_identity_verified":False,"private_pixels_written":False}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--splits",type=Path,required=True)
    p.add_argument("--native",action="store_true")
    p.add_argument("--allow-bounded",action="store_true")
    p.add_argument("--batch",choices=tuple(R28_SHA256),default="r4")
    p.add_argument("--output",type=Path)
    args=p.parse_args()
    data=replay(args.splits,native=args.native,batch=args.batch,allow_bounded=args.allow_bounded)
    if args.output:
        with args.output.open("x",encoding="utf-8") as f:
            json.dump(data,f,sort_keys=True,indent=2)
            f.write("\n")
    print(f"PET_{args.batch.upper()}_NAMED_ACTUAL_PASS",json.dumps({k:v for k,v in data.items()
          if k not in ("groups","screens")},sort_keys=True))


if __name__=="__main__":
    main()
