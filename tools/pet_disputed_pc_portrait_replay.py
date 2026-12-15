"""Recheck disputed PC album names against exact archived portrait and motion receipts.

Read-only metadata replay. No official release, native rendering, runtime timing,
species identity, or screenshot authentication is inferred.
"""
import argparse
import ast
import copy
import hashlib
import json
from pathlib import Path

ROOT = "research/pets/"
PINS = {
    "portrait": (ROOT+"PET-HIGH-FIRST-73-PORTRAIT-RESIDUAL-R1.json", "cc1548a2292b782e071e7e1109d67cee1fb3209c"),
    "visual": (ROOT+"PET-HIGH-FIRST-74-UNIFIED-VISUAL-R1.json", "8c69875806d9dff353c60bc3834ec98197d1059d"),
    "route": (ROOT+"PET-HIGH-FIRST-TW85-NATIVE-SPR-ALBUM-R1.json", "e7cff0d53585964c9d755ef1fbd2bc5531d883d6"),
    "cn": (ROOT+"PET-HIGH-FIRST-124-CN85-NATIVE-ALBUM-R1.json", "17a42f4de1d9e508b580c88de70bb012d7e03c9b"),
    "grid": (ROOT+"PET-HIGH-FIRST-TW85-ORIGINAL-PE-ALBUM-GRID-R1.json", "7fb8eceba23dea6dc90ebb18e404d6e837210eaf"),
    "early": ("tools/stoneage_pet_high_first_69_full_native_routes.py", "831aff1c2ce35a46d9167dd8e0284a9d0d4514e3"),
}
PROGRAMS = ("sa.exe", "sb.exe", "sc.exe", "sd.exe")
TARGETS = (
    (448, "變色龍1", "变色龙1", 28516, 331419),
    (449, "變色龍2", "变色龙2", 28517, 331420),
    (455, "烏力王", "乌力王", 28523, 334407),
)

def require(condition, label):
    if not condition:
        raise ValueError(label)

def one(rows, label):
    rows = list(rows)
    require(len(rows) == 1, label)
    return rows[0]

def read_inputs(root):
    result = {}
    for key, (path, expected) in PINS.items():
        raw = (root / path).read_bytes()
        actual = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        require(actual == expected, "source blob: " + key)
        if key == "early":
            # Parse the previously accepted interval table; never execute imported code.
            node = one((n for n in ast.parse(raw).body if isinstance(n, ast.Assign)
                        and any(isinstance(t, ast.Name) and t.id == "EARLY" for t in n.targets)), "early interval table")
            result[key] = ast.literal_eval(node.value)
        else:
            result[key] = json.loads(raw)
    return result

def replay(d):
    por, vis, route, cn, grid = (d[k] for k in ("portrait", "visual", "route", "cn", "grid"))
    require(vis["official_identity_verified"] is False and vis["original_runtime_verified"] is False
            and vis["official_species_count"] is None and por["official_identity_verified"] is False
            and por["original_runtime_verified"] is False, "historical boundary")
    require(set(grid["programs"]) == set(PROGRAMS), "TW program set")
    require({p["program"] for p in cn["analysis"]["programs"]} == {"sa_85_free.exe", "sa_25_payment.exe"}
            and len(cn["analysis"]["programs"]) == 2, "CN program set")
    require(vis["source_pins"][PINS["portrait"][0]] == PINS["portrait"][1], "portrait input link")
    result = []
    for slot, name, cnname, alias, bitmap in TARGETS:
        row = vis["positions"][f"sa.exe:{slot}"]
        obs = por["observations"][str(bitmap)]
        require(por["aliases"][str(alias)] == [[bitmap, bitmap]], "unique TW alias")
        require((obs["alias"], obs["bitmap"], obs["index"], obs["grade"], obs["width"], obs["height"])
                == (alias, bitmap, bitmap, "STRICT_PIXEL_RECEIPT", 96, 104), "TW portrait identity")
        require(len(obs["pixel_sha256"]) == 64 and len(obs["rd_sha256"]) == 64, "portrait receipt hashes")
        cr = one((r for r in cn["analysis"]["resource_links"]["rows"] if r["ordinal"] == slot), "CN resource ordinal")
        require((cr["compiled_label"], cr["face"]) == (cnname, alias) and cr["native_selector_proven"] is False,
                "CN resource identity")
        c = one(cr["face_map_number_candidates"], "unique CN alias")
        require(c["rd_magic"] and c["rd_dimensions_match"] and c["size"] == c["rd_size_field"], "CN RD header")
        require((c["adrn_index"], c["bitmapno"]) == (bitmap, bitmap)
                and all(c[k] == obs[k] for k in ("offset", "width", "height", "size", "rd_sha256")), "cross-carrier RD identity")
        for pr in cn["analysis"]["programs"]:
            q = one((x for x in pr["entries"] if x["ordinal"] == slot), "CN album ordinal")
            require((q["compiled_label"], q["face"], q["slot"]) == (cnname, alias, cr["slot"]), "CN name/alias")
        group_ids = row["group_ids"]
        require(len(group_ids) == len(set(group_ids)) and row["portrait_rows"] == [bitmap]
                and row["portrait_status"] == "ALL_STRICT", "visual portrait binding")
        require(sorted(vis["groups"][i]["graphic"] for i in group_ids) == sorted(row["graphics"]), "visual group binding")
        early_count = late_count = 0
        for pr in PROGRAMS:
            pos = vis["positions"][f"{pr}:{slot}"]
            rec = one((r for r in grid["programs"][pr]["source_records"] if r["slot"] == slot), "TW album slot")
            require((pos["program"], pos["slot"], pos["name"], pos["portrait_alias"], pos["portrait_rows"])
                    == (pr, slot, name, alias, [bitmap]), "TW position identity")
            require((rec["original_name_cp950"], rec["source_portrait_alias"], rec["original_row_sha256"])
                    == (name, alias, pos["row_sha256"]), "TW album row")
            require(pos["group_ids"] == group_ids and pos["graphics"] == row["graphics"], "TW program group set")
            for gid in group_ids:
                g = vis["groups"][gid]
                graphic = g["graphic"]
                if graphic <= 101500:
                    selected = one((graphic + delta for lo, hi, delta in d["early"] if lo <= graphic <= hi), "early interval")
                    require(selected == slot, "early static slot")
                    early_count += 1
                else:
                    q = one((r for r in route["records"] if r["tw85_original_spr_number"] == graphic), "late graphic")
                    rr = q["program_routes"][pr]
                    require((rr["local_album_slot"], rr["original_name_cp950"], rr["original_portrait_alias_u32"],
                             rr["original_album_row_sha256"], rr["record_source_status"])
                            == (slot, name, alias, pos["row_sha256"], "SOURCE_LOCAL_NAMED_ROUTE"), "late static slot")
                    one((s for s in q["source_spr_occurrences"]
                         if str(s["source_occurrence_index"]) == gid and s["original_spr_segment_sha256"] == g["spr_sha256"]
                         and s["original_animation_header_count"] == g["animation_headers"]), "late physical group")
                    late_count += 1
        strict = bounded = frames = strict_frames = bounded_frames = 0
        for gid in group_ids:
            g = vis["groups"][gid]
            require(g["scope"] == "PET71_NAMED_FULL_MOTION" and g["missing_frames"] == g["sentinel_frames"] == 0,
                    "motion source boundary")
            s, b = (g["sequence_status"].get(k, 0) for k in ("STRICT_COMPLETE", "BOUNDED_COMPLETE"))
            sf, bf = (g["frame_grades"].get(k, 0) for k in ("STRICT_PIXEL_RECEIPT", "BOUNDED_CANVAS_RECEIPT"))
            require(s+b == g["animation_headers"] and sf+bf == g["frame_occurrences"] == g["mapped_frames"], "motion conservation")
            strict += s
            bounded += b
            frames += g["frame_occurrences"]
            strict_frames += sf
            bounded_frames += bf
        result.append(dict(name=name, slot=slot, alias=alias, bitmap=bitmap, rd_sha256=obs["rd_sha256"],
                           groups=len(group_ids), strict_sequences=strict, bounded_sequences=bounded,
                           frame_occurrences=frames, strict_frames=strict_frames, bounded_frames=bounded_frames,
                           early_static_routes=early_count, late_physical_routes=late_count))
    return dict(rows=result, original_pixels_reopened=False, official_release_verified=False,
                original_runtime_verified=False, screenshot_authenticated=False, canonical_pet_merges=0)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive", type=Path)
    args = p.parse_args()
    d = read_inputs(args.archive)
    report = replay(d)
    # Material negative controls; alter exactly one trusted association at a time.
    for key, mutate in (
        ("portrait", lambda x: x["observations"]["331419"].update(rd_sha256="0"*64)),
        ("visual", lambda x: x["positions"]["sb.exe:448"].update(portrait_rows=[331420])),
        ("early", lambda x: x.clear()),
        ("route", lambda x: x["records"].clear()),
        ("cn", lambda x: x["analysis"]["resource_links"]["rows"].clear()),
        ("grid", lambda x: x["programs"]["sa.exe"]["source_records"].clear()),
    ):
        altered = dict(d)
        altered[key] = copy.deepcopy(d[key])
        mutate(altered[key])
        try:
            replay(altered)
        except ValueError:
            continue
        raise ValueError("negative control accepted: " + key)
    print(json.dumps(report, ensure_ascii=False, sort_keys=True))
    print("PET_PC_DISPUTED_SOURCE_REPLAY_PASS 6 negative controls; metadata only")

if __name__ == "__main__":
    main()
