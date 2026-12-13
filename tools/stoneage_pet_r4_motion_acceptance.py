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
    LateMotionAssets, GROUPS, ROUTES, R10_BOUNDED_INDICES, R4_NAMED_GROUPS, R6_NAMED_GROUPS, R7_NAMED_GROUPS,
    R7_EXTRA_NAMED_GROUPS, R7_PRIOR_NAMED_GROUPS, R8_NAMED_GROUPS,
    R8_EXTRA_NAMED_GROUPS, R9_NAMED_GROUPS, R6_SENTINEL_GROUPS,
    R5_ROSTER_GROUPS, R9_ROSTER_GROUPS, R10_ROSTER_GROUPS,
    R10_SENTINEL_GROUPS, SENTINEL_INDICES, SENTINEL_ONLY, BOUNDED,
)


# Computed from the immutable R28 group, animation and frame TSVs, outside
# the private providers. Source blobs and field order are in the atlas receipt.
R28_SHA256 = {
    "r5-roster": "cb4724997e60d140e51dcd3d370ee7fdf6d0d20e44351e1355dfdac4117317e0",
    "r9-roster": "e774e981c3410c2e13253651b798444433ebb497aa0f50db065a45021b344b77",
    "r10-roster": "98c4a8ef9635a0928d752290e31111aa0a20fea903299b67a6865165dd18d1e5",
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
    expected_bounded = {"r10-sentinel": 3, "r10-roster": 59}.get(batch, 0)
    if expected_bounded and not allow_bounded:
        raise ValueError("R10 includes bounded sequences, pass --allow-bounded explicitly")
    selected, expected_groups, expected_sequences, expected_frames, expected_png = {
        "r5-roster": (R5_ROSTER_GROUPS, 96, 5376, 55249, 22765),
        "r9-roster": (R9_ROSTER_GROUPS, 36, 2016, 13384, 10792),
        "r10-roster": (R10_ROSTER_GROUPS, 30, 1680, 16488, 11584),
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
    require(bounded_count == expected_bounded, "bounded sequence census changed")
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


# Small read-only projection for the local roster check. These files come from
# stoneage-rebuild at 7bf545da9fc0c82253682c1f542c49ffe6e71ca3. The complete
# atlas is independently used in CI, without any private picture files.
def _roster_projection(archive):
    from stoneage_pet_offline_atlas import model_resource_index, runtime_residual_resources
    from stoneage_pet_source_lookup import blob

    def read(path, expected):
        raw = (archive / path).read_bytes()
        require(blob(raw) == expected, f"roster input fingerprint mismatch: {path}")
        return json.loads(raw)

    tables = read("research/recovered/STONEAGE-PET-MODULE-10-ORIGINAL-MIXED25-SERVER-TABLES-R1.json",
                  "25a37aeb134fb180e322e7dc335029b7374452d8")["source_rows"]
    album = read("research/recovered/STONEAGE-PET39-TW10-RETAIL-CLIENT-ALBUM-R1.json",
                 "1aada81d7314769bf683b816cc5a8762c3bd9400")
    sources = {
        "tw10": "research/pets/PET-DETAIL-EVIDENCE31-TW10-FIELD-COVERAGE-R1.json",
        "tw85_grid": "research/pets/PET-HIGH-FIRST-TW85-ORIGINAL-PE-ALBUM-GRID-R1.json",
        "hf74": "research/pets/PET-HIGH-FIRST-74-UNIFIED-VISUAL-R1.json",
    }
    early = read(sources["tw10"], "2a7fd05d70cb6679634fdbbb16a5ee0437ca4aaf")
    grid = read(sources["tw85_grid"], "7fb8eceba23dea6dc90ebb18e404d6e837210eaf")
    motion = read(sources["hf74"], "8c69875806d9dff353c60bc3834ec98197d1059d")
    positions = {r["graphic_number"]: i for i, r in enumerate(album["records"])}
    rows = []
    for i, row in enumerate(early["records"]):
        graphic = row["client_graphic"]
        rows.append(dict(source="tw10", pointer=["records", i], labels=[row["client_name_original"]],
                         detail=dict(pet_id=row["pet_id"], graphic=graphic), linked_records=[
                             dict(source="tw10_album", pointer=["records", positions[graphic]])]))
    for program, table in grid["programs"].items():
        for i, row in enumerate(table["source_records"]):
            slot = row["slot"]
            rec = motion["positions"][f"{program}:{slot}"]
            require((row["original_row_sha256"], row["original_name_cp950"], row["source_portrait_alias"])
                    == (rec["row_sha256"], rec["name"], rec["portrait_alias"]), "album reference changed")
            groups = [dict(group_index=int(g), **motion["groups"][g]) for g in rec["group_ids"]]
            rows.append(dict(source="tw85_grid", pointer=["programs", program, "source_records", i],
                             labels=[rec["name"]], detail=dict(program=program, slot=slot,
                             visual_reference=dict(motion_groups=groups))))
    resources = model_resource_index(rows, {"tw10_album": album}, {"tw75_to_tw85": {}})
    require(all(not motion["groups"][str(i)]["geometry_indices"] for i in GROUPS),
            "motion candidates include unresolved geometry")
    return dict(rows=rows, sources=sources, model_resource_index=resources,
                resource_inheritance={"nonpositive_geometry_by_hash": {}},
                runtime_residual_resources=runtime_residual_resources({"hf74": motion})), tables


def roster_cases(view, tables):
    """Enumerate source references, never select an official identity or default binding."""
    from collections import defaultdict
    refs = defaultdict(list)
    segments = view["model_resource_index"]["record_segments"]
    for i, row in enumerate(view["rows"]):
        if row["source"] == "tw10":
            edge, = segments[str(i)]
            refs[edge["graphic"]].append(("tw10", row["detail"]["pet_id"], edge["sha256"], 0))
    for gid, (_, graphic, spr) in GROUPS.items():
        # First strict sample for the test only. Group 364 has a bounded header at zero.
        blocked = (0,) if gid == 364 else R10_BOUNDED_INDICES.get(gid, ())
        index = next(i for i in range(len(blocked) + 1) if i not in blocked)
        refs[graphic].append(("hf74", str(gid), spr, index))
    pets = {r[1]: r for r in tables["enemybase.txt"] if r[3] == 1}
    cases = [(tid, vid, pets[tid][2]) for _, vid, tid, ok, _ in tables["enemy.txt"] if ok and tid in pets]
    require(len(cases) == len({r[1] for r in cases}) == 1466 and len({r[0] for r in cases}) == 450,
            "mixed25 template or variant census changed")
    require(all(len(refs[g]) == (3 if g == 101866 else 1) for _, _, g in cases),
            "missing or unexpected candidate group")
    return cases, pets, refs


def replay_roster(archive, directory):
    """Controlled in-memory save round trips using real identifiers and private first frames."""
    from itertools import groupby
    from types import MappingProxyType
    from stoneage_pet_private_assets import R123Assets
    from stoneage_pet_roster_preview_assets import RuntimeRosterAssets
    from stoneage_pet_roster_session import (
        PetActor, PetSlot, PetTemplateId, EnemyVariantId, PetTemplateBridge, PersistentPlayerState,
        encode_persistent_state, decode_persistent_state,
    )

    view, tables = _roster_projection(archive)
    cases, pets, refs = roster_cases(view, tables)

    def package(case):
        source, key, _, _ = refs[case[2]][0]
        return "tw10" if source == "tw10" else ROUTES[GROUPS[int(key)][0]][0]

    digest = hashlib.sha256()
    batches = samples = 0
    options = set()
    # Keep only one delivery family open at a time.
    for lane, records in groupby(sorted(cases, key=lambda c: (package(c), c[2], c[0], c[1])), package):
        source = "tw10" if lane == "tw10" else "hf74"
        owned = list(records)
        with (R123Assets(directory / "StoneAge-PET-R123-WAYI-Events.zip") if source == "tw10"
              else LateMotionAssets(directory, color_preview=True)) as provider:
            for offset in range(0, len(owned), 5):
                batch = owned[offset:offset + 5]
                actors, templates = {}, {}
                for i, (tid, vid, graphic) in enumerate(batch):
                    r = pets[tid]
                    # Level, name and AI are fixture context, not original observations.
                    templates[tid] = PetTemplateBridge(
                        tempno=tid, graphic_id=graphic, name=None, ai=0, earth=int(r[10]),
                        water=int(r[11]), fire=int(r[12]), wind=int(r[13]), skill_slots=r[14],
                        skill_ids=tuple(x for x in r[15] if x and x > 0))
                    actors[PetSlot(i)] = PetActor(PetSlot(i), EnemyVariantId(vid), PetTemplateId(tid),
                        None, MappingProxyType({"graphic_id": graphic, "level": 1}), ())
                raw = encode_persistent_state(PersistentPlayerState(pets=actors, default_pet_slot=PetSlot(0)))
                restored = decode_persistent_state(raw)
                assets = RuntimeRosterAssets(view, source_version="recovered25", player=restored,
                                             templates=templates, providers={source: provider})
                require(len(assets.roster()) == len(batch), "shared appearance collapsed owned slots")
                for slot, (tid, vid, graphic) in enumerate(batch):
                    for src, key, spr, index in sorted(refs[graphic]):
                        plan = assets.sequence_for_slot(slot=slot, source=src, source_id=key,
                            spr_sha256=spr, sequence_index=index)
                        row = plan["roster"]
                        require((row["template_id"], row["variant_id"], row["slot"]) == (tid, vid, slot)
                                and plan["graphic"] == graphic and not plan["original_timing_verified"]
                                and not plan["original_palette_verified"] and plan["scope"] in
                                ("FULL_TW10_SOURCE_SEQUENCE", "TW85_STRICT_CANDIDATE_COLOR_SEQUENCE"),
                                "unexpected slot, binding or evidence grade")
                        frame = hashlib.sha256(assets.read_frame(plan, 0)).hexdigest()
                        data = [tid, vid, graphic, src, key, spr, index, frame]
                        digest.update((json.dumps(data, separators=(",", ":")) + "\n").encode("ascii"))
                        samples += 1
                        options.add((tid, src, key))
                require(encode_persistent_state(restored) == raw, "preview changed the saved state")
                assets.replace_roster(restored, templates)
                try:
                    assets.read_frame(plan, 0)
                except ValueError as exc:
                    require("stale" in str(exc), "unexpected stale-plan failure")
                else:
                    raise ValueError("stale roster plan accepted")
                batches += 1
    require(len(options) == 452 and samples == 1468 and batches == 297, "incomplete roster traversal")
    require(digest.hexdigest() == "9f2cb6c50a2ad1343385262aa7b8b85158666a13c12781033b63ad44ec7141bc",
            "source IDs, chosen strict samples or verified frame bytes changed")
    return dict(schema="stoneage.pet.controlled-roster-motion.r1", templates=len({t for t,_,_ in cases}),
                variants=len(cases), graphics=len({g for _,_,g in cases}), rosters=batches,
                template_group_options=len(options), frame_reads=samples, stale_refused=batches,
                sha256=digest.hexdigest(), official_identity_verified=False,
                original_runtime_verified=False, private_pixels_written=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--splits",type=Path,required=True)
    p.add_argument("--native",action="store_true")
    p.add_argument("--allow-bounded",action="store_true")
    p.add_argument("--batch",choices=(*R28_SHA256, "roster"),default="r4")
    p.add_argument("--output",type=Path)
    p.add_argument("--archive",type=Path,help="Pinned stoneage-rebuild checkout for --batch roster")
    args=p.parse_args()
    if args.batch == "roster":
        if args.archive is None or args.native or args.allow_bounded:
            p.error("roster requires --archive and uses strict reads without native display")
        data = replay_roster(args.archive,args.splits)
    else:
        if args.archive:
            p.error("--archive is only used for roster")
        data=replay(args.splits,native=args.native,batch=args.batch,allow_bounded=args.allow_bounded)
    if args.output:
        with args.output.open("x",encoding="utf-8") as f:
            json.dump(data,f,sort_keys=True,indent=2)
            f.write("\n")
    print(f"PET_{args.batch.upper()}_NAMED_ACTUAL_PASS",json.dumps({k:v for k,v in data.items()
          if k not in ("groups","screens")},sort_keys=True))


if __name__=="__main__":
    main()
