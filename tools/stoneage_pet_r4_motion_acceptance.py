"""Owner-local verification of all 27 named R4 motion groups.

This uses pinned private R5 splits; no image bytes or screenshots are written.
The exported public code bundle can run it with Pillow and optional Tk display.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path

from stoneage_pet_late_motion_assets import LateMotionAssets, R4_NAMED_GROUPS, R6_NAMED_GROUPS, R7_NAMED_GROUPS, R7_EXTRA_NAMED_GROUPS, R7_PRIOR_NAMED_GROUPS, R8_NAMED_GROUPS, R8_EXTRA_NAMED_GROUPS, R9_NAMED_GROUPS


def require(condition, message):
    if not condition:
        raise ValueError(message)


def replay(directory, *, native=False, batch="r4"):
    selected, expected_groups, expected_sequences, expected_frames, expected_png = {
        "r4": (R4_NAMED_GROUPS, 27, 2451, 17370, 7413),
        "r6": (R6_NAMED_GROUPS, 179, 14927, 92292, 54746),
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
    with LateMotionAssets(directory) as gray, LateMotionAssets(directory,color_preview=True) as color:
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
                    if native and seq==0:
                        preview.load(b)
                        for i in (0,len(b["paths"])-1):
                            if i:
                                preview.step(-1)
                            root.update()
                            x,y=preview.canvas.winfo_rootx(),preview.canvas.winfo_rooty()
                            shot=ImageGrab.grab(bbox=(x,y,x+640,y+480)).convert("RGB")
                            with Image.open(io.BytesIO(color.read_frame(b,i))) as im:
                                rgba=im.convert("RGBA")
                            expected=Image.new("RGBA",(640,480),"#243648")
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
    require(len(groups)==expected_groups and len(seen)==expected_png,"named R4 private group or image census changed")
    require(sum(g["sequences"] for g in groups)==expected_sequences and
            sum(g["frame_occurrences"] for g in groups)==expected_frames,"named R4 sequence census changed")
    return {"schema":f"stoneage.pet.named-{batch}-private-motion-replay.r1",
            "groups":groups,"group_count":len(groups),"sequences":expected_sequences,"frame_occurrences":expected_frames,
            "distinct_gray_png":len(seen),"distinct_candidate_color_png":len(seen),
            "paired_index_transform_verified":True,"native_comparisons":len(screens),
            "native_exact_matches":len(screens),"screens":screens,
            "original_palette_verified":False,"original_timing_verified":False,
            "original_identity_verified":False,"private_pixels_written":False}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--splits",type=Path,required=True)
    p.add_argument("--native",action="store_true")
    p.add_argument("--batch",choices=("r4","r6","r7","r7-extra","r7-prior","r8","r8-extra","r9"),default="r4")
    p.add_argument("--output",type=Path)
    args=p.parse_args()
    data=replay(args.splits,native=args.native,batch=args.batch)
    if args.output:
        with args.output.open("x",encoding="utf-8") as f:
            json.dump(data,f,sort_keys=True,indent=2)
            f.write("\n")
    print(f"PET_{args.batch.upper()}_NAMED_ACTUAL_PASS",json.dumps({k:v for k,v in data.items()
          if k not in ("groups","screens")},sort_keys=True))


if __name__=="__main__":
    main()
