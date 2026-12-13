"""Verified on-demand TW85 residual motion provider from existing private splits.

R4/R7/R9/R10 derived grayscale indices and optional existing candidate color previews.
Neither establishes original runtime palette or timing.
Admits six residual groups and 35 verified named R4/R7/R9 groups.
Bounded canvases require opt-in; a source with one sequence stays one sequence.
"""
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import struct

from stoneage_pet_private_assets import R123Assets, MAX_FRAME_BYTES, MAX_INDEX_BYTES

PINS = {
    "StoneAge-PET-R5-Part-1.zip": (124378895, "3468c2e3f7ab9225a4328245a1e9881e713b20e81a2b54b9a40b538d4cd4eee8"),
    "StoneAge-PET-R5-Part-4.zip": (124383558, "18906ef13ccf1864246202e2719133310bf93a186d67b37577765890d246385f"),
    "StoneAge-PET-R7-Index.zip": (14307842, "3633250eb0f30d1a3859edb3370a19979591901362b1f760e02d4455dd0b8cf7"),
    "StoneAge-PET-R7-Assets-2.zip": (17188641, "4a9eb097c78f956d84b47b70181a31f73982ed64965f5abf05e5200523c88986"),
    "StoneAge-PET-R9-Index.zip": (15849385, "44e9a0ba65a2fa9f960e48d20f92e8d34f55a37873ec4cdacd12e6dbf57671fa"),
    "StoneAge-PET-R9-Assets-4.zip": (7006929, "1d0792f12419426943bf4944a640e9dcc3931205cfdf40c7e1f9bd9c57a5e285"),
    "StoneAge-PET-R10-Index.zip": (12893342, "4055cd5e245fe1fb0286c79a1e69889aa243a66d6314b7f753b5026485fc4bd8"),
    "StoneAge-PET-R10-Assets-1.zip": (108139271, "1e1b6de96d2d85ac9076d483100f2eb3974b9d8f35270c0a16f93a49701cd6ee"),
}
ROUTES = {
    "r4": ("StoneAge-PET-R5-Part-1.zip", "r4-private-source-receipt.json",
           "StoneAge-PET-R5-Part-4.zip", "tw85-r4"),
    "r7": ("StoneAge-PET-R7-Index.zip", "r7-source-batch-4-receipt.json",
           "StoneAge-PET-R7-Assets-2.zip", "tw85-r7"),
    "r9": ("StoneAge-PET-R9-Index.zip", "r9-source-batch-7-receipt.json",
           "StoneAge-PET-R9-Assets-4.zip", "tw85-r9"),
    "r10": ("StoneAge-PET-R10-Index.zip", "r10-source-batch-1-receipt.json",
            "StoneAge-PET-R10-Assets-1.zip", "tw85-r10"),
}
GROUPS = {15: ("r4", 100015, "5c0ee051075500b27707f13b3d57326b8719acf2b21a7b4cc654a05cb4236233"),
          18: ("r4", 100018, "450072691294679e510c0e58c764e8606a73bc35e7424e7edcee9492efd641af"),
          364: ("r10", 100401, "0284af96efdff07da2b5b73ccc3f8a84a2a4158e9c653e3a4f3977293f3ec2a4"),
          395: ("r4", 100432, "d5e4f229a3f71457d000c8d07e7406423d97b321be00d587c671836d656690d1"),
          414: ("r4", 100451, "01b99009142ed6ddecdc467a324ee89b4ea5b28dfe7a8b488b8dee8a3c0d6df6"),
          417: ("r4", 100454, "13d1f6017a55d85d57af7b5a14b577ec30c50c9e48625c8b565e71d09325119a")}
# Verified against exact hf74 unified visual index (8c69875806d9dff353c60bc3834ec98197d1059d).
# (graphic, full SPR digest, source sequence count, frame occurrences)
R4_NAMED_GROUPS = {
    1185: (101501, "bec9cabbc4555eb49804d7047f07ae8033522d854420586c2eff951a84058956", 56, 448),
    461: (100650, "8e4cf461956756ec70e5808d96494eabb7838e7f72b0c6d9539189f3ecb3f359", 1, 3),
    462: (100651, "65b3c84395929eb320277c87257e368da82c3a3815c3cbe769364c1fe33fcf1a", 1, 9),
    463: (100652, "ca831a82199e1cf6677631687b21aeebdbdc6b2487ea5e623c90dbe25071f6e3", 1, 6),
    472: (100708, "8535c6af88004a70bfb3dda75fdeeb145c51c74d8af3c81262a7cf97a809fe93", 104, 488),
    473: (100709, "1b2eff18ff82663d5e19f46a01789f9eee30dd4fb62197203bee68319733ccbc", 104, 504),
    474: (100710, "c70a7f3f661114a686772cea53dafb447ca4e0a0eee0d4153afcdbede96c2806", 104, 800),
    475: (100711, "921922d7b55c107bc8e94997738d56f3fb2137953c28f15d55f1aeb39b4602f5", 104, 800),
    476: (100712, "69fe8fd1df08af8913719cabcc311a5f4da9b5bf6aaac94b8633daa03279da3e", 104, 800),
    477: (100713, "62ae20f1b257d0b34f13177f24e85becb4278cc6dee98af62367b6be4260d636", 104, 960),
    478: (100714, "b864ad36a6aa42911196c5e5fd66ac8b21f1f4da7d4c25ded038c2537809c54a", 104, 880),
    479: (100715, "49bf74e025128ae977c0ca88aeb8bcdca99c700ce4917ae5873721b0b4313bc0", 104, 800),
    480: (100716, "430af3c2ca7dd4d3c5417cd6b9c2c9317c5b626941750f17d0536466852ae57e", 104, 800),
    481: (100717, "11d3940bdef2abe299cc1189ac4575f7c829bda5e406921ecefa7c0d08d9982c", 104, 800),
    482: (100718, "d359a34f640a38aefa732de71916e2de6674644e55e474265fcb6ef4cc2160d9", 104, 960),
    483: (100719, "3c39b7e86e79328597bf6645fc3ce504f1634f3ffe300407a1ad1a37ac795a34", 104, 880),
    488: (100724, "4ed83b71e3a702a3129f143660ff3000f9eccaf3a0032cf6fa3282f410e900cd", 104, 784),
    489: (100725, "be1b1cbc6aac07076243dc0d9b219deb0e26b297a9f4b8c3b3f1273270d8babd", 104, 712),
    490: (100726, "39a03880b60c89a1ef0cae1f55f8470a4467ff9d6a5f1abf83f0486c9d1d923d", 104, 712),
    491: (100727, "0af36bc5114ab750eb61995bb0b9a45add8aad3225d526ceb0479c1bec774c2f", 104, 712),
    492: (100728, "c058f2835500a117ecd97f18fd73738d9f0903b4b56d648e3986b83f9146494b", 104, 696),
    493: (100729, "534e1cbe5809cc43124226a46632e382902a454ca4bfb3a0d532f7b2198025e0", 104, 784),
    494: (100730, "da60a55418acb416a5d9395320557c81b06af5c631820b5c528258380b0e82ae", 104, 560),
    495: (100731, "4b174e0350dccc84473e1de2b602fcc7e4e45d34e310f87d98ccc05560bc2cc8", 104, 600),
    496: (100732, "1c1b71e9e7d5eaf01f585f7a4ee66b09fc944dcfb01637b234fb89c4d7cbb4ab", 104, 600),
    497: (100733, "3771ae7cbcd45a6a963688512e70a4d3f193e6981509cb966b36624578b03fef", 104, 624),
    498: (100734, "4e6399859a65b40ebd9e8b41bb94e3e30e499cb89620e4f166a28d10712b977b", 104, 648),
}
# R7 batch 4: exact HF74 named scope; both PNG variants present in Assets-2.
R7_NAMED_GROUPS = {
    1127: (101443, "231e121a633d371571c2cf12390c65c98f6f93e34c69d67358d2a62acdb9a545", 56, 280),
    1128: (101444, "341ef6a1feba296230a1c05a7ad02550987d6eb0aaa92221f2032a526d5c8626", 56, 336),
    1129: (101445, "0830367875f84b32e4c6e060f0de755f456c5fbfe2d5e0d3f5c9289e63d0e995", 56, 336),
    1130: (101446, "6d525faf8b1cb9076badcd360a84098be2541d5360816b1e3ad6c52adad72fbf", 56, 336),
    1131: (101447, "e4c678fd3fb5c676b2c8205829a7bd059245e1d4a1d91b2ddf8bf330fb95a21a", 56, 336),
    1132: (101448, "f3dc13dc0824b3cd704448cb19420c7d622cc44e8909e9c90d532ed314a5fea8", 56, 320),
    1133: (101449, "71dacb08acc558ead7b79f1d0f5f8e53d6d1d30299a6f04df3a24e88783bc876", 56, 320),
}
R9_NAMED_GROUPS = {
    1712: (102024, "60d0757df30d1f5666aaabb67cb04e5bedc4dae797a7429af22b33450ee90990", 56, 576),
}
NAMED_GROUPS = {**R4_NAMED_GROUPS, **R7_NAMED_GROUPS, **R9_NAMED_GROUPS}
RESIDUAL_GROUP_IDS = frozenset(GROUPS)
GROUPS.update({gid: ("r4", row[0], row[1]) for gid, row in R4_NAMED_GROUPS.items()})
GROUPS.update({gid: ("r7", row[0], row[1]) for gid, row in R7_NAMED_GROUPS.items()})
GROUPS.update({gid: ("r9", row[0], row[1]) for gid, row in R9_NAMED_GROUPS.items()})
STRICT = "STRICT_PIXEL_RECEIPT"
BOUNDED = "BOUNDED_CANVAS_RECEIPT"
SOURCE_PALETTE_SHA256 = "32870080c47537a59beaf770b6df7bd79820fd52a23825058460900494f0b4b0"
PREVIEW_PALETTE_SHA256 = "653d6fbb16ac7c48a25c8200fdb766ab7c65881182b76811a225ca928c6dc530"


def _verify_preview_palette(raw):
    """Check the historical candidate's PNG palette and index-zero transparency."""
    pos, palette, transparency = 8, [], []
    while pos + 12 <= len(raw):
        size, kind = struct.unpack_from(">I4s", raw, pos)
        end = pos + 12 + size
        if end > len(raw):
            raise ValueError("truncated candidate PNG chunk")
        data = raw[pos+8:pos+8+size]
        if kind == b"PLTE":
            palette.append(data)
        elif kind == b"tRNS":
            transparency.append(data)
        pos = end
        if kind == b"IEND":
            break
    if (pos != len(raw) or len(palette) != 1 or len(palette[0]) != 768
            or sha256(palette[0]).hexdigest() != PREVIEW_PALETTE_SHA256
            or transparency != [b"\x00"]):
        raise ValueError("candidate palette or transparency mismatch")


class LateMotionAssets:
    def __init__(self, directory, *, allow_bounded=False, color_preview=False, pins=None):
        if type(allow_bounded) is not bool or type(color_preview) is not bool:
            raise ValueError("bounded and color preview policies must be boolean")
        self.directory = Path(directory)
        self.allow_bounded = allow_bounded
        self.color_preview = color_preview
        self.pins = dict(PINS if pins is None else pins)
        if set(self.pins) != set(PINS):
            raise ValueError("incomplete late motion package pins")
        self._stack = ExitStack()
        self._archives = {}
        self._receipts = {}
        self._color_receipts = {}

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def close(self):
        self._stack.close()
        self._archives.clear()
        self._receipts.clear()
        self._color_receipts.clear()

    def _archive(self, filename):
        if filename not in self._archives:
            length, digest = self.pins[filename]
            self._archives[filename] = self._stack.enter_context(
                R123Assets(self.directory / filename, expected_bytes=length,
                           expected_sha256=digest))
        return self._archives[filename]

    def _receipt(self, route):
        if route not in self._receipts:
            filename, member, _, _ = ROUTES[route]
            raw = self._archive(filename)._read(member, MAX_INDEX_BYTES)
            self._receipts[route] = json.loads(raw)
        return self._receipts[route]

    def _color_receipt(self, route):
        if route not in self._color_receipts:
            filename = ROUTES[route][0]
            member = f"{route}-color-preview-receipt.json"
            doc = json.loads(self._archive(filename)._read(member, MAX_INDEX_BYTES))
            if route == "r4":
                meta = doc["palette"]
                valid = (meta["source_palette_sha256"] == SOURCE_PALETTE_SHA256
                         and meta["native_runtime_palette_verified"] is False
                         and meta["raw_index_pngs_retained"] is True)
            else:
                valid = (doc["palette_sha256"] == SOURCE_PALETTE_SHA256
                         and doc["native_runtime_palette_verified"] is False)
            if not valid:
                raise ValueError("candidate palette receipt mismatch")
            self._color_receipts[route] = doc["images"]
        return self._color_receipts[route]

    def sequence(self, *, source, source_id, graphic, spr_sha256, sequence_index):
        if source != "hf74" or not isinstance(source_id, str) or not source_id.isascii() or not source_id.isdecimal():
            raise ValueError("late motion requires explicit hf74 group ID")
        gid = int(source_id)
        if str(gid) != source_id or gid not in GROUPS:
            raise ValueError("unaccepted late motion group")
        route, expected_graphic, expected_spr = GROUPS[gid]
        if type(graphic) is not int or (graphic, spr_sha256) != (expected_graphic, expected_spr):
            raise ValueError("late motion graphic or SPR identity mismatch")
        if type(sequence_index) is not int or sequence_index < 0:
            raise ValueError("invalid source sequence index")
        data = self._receipt(route)
        group = data["motion_groups"][source_id]
        if (group["graphic"], group["spr_sha256"]) != (graphic, spr_sha256):
            raise ValueError("private receipt group identity mismatch")
        strict = group["sequences"]
        bounded = group.get("bounded_sequences", [])
        if any(group.get(k) for k in ("mixed_sequences", "sentinel_sequences", "unresolved_sequences")):
            raise ValueError("unaccepted incomplete source sequences")
        sequences = {s["index"]: (s, False) for s in strict}
        for s in bounded:
            if s["index"] in sequences:
                raise ValueError("duplicate bounded sequence")
            sequences[s["index"]] = s, True
        if len(sequences) != len(strict) + len(bounded) or set(sequences) != set(range(group["all_source_sequences"])):
            raise ValueError("late motion source sequence inventory mismatch")
        if gid in NAMED_GROUPS:
            _, _, expected_count, expected_frames = NAMED_GROUPS[gid]
            if (bounded or len(sequences) != expected_count
                    or sum(len(item[0]["frames"]) for item in sequences.values()) != expected_frames):
                raise ValueError("named source inventory differs from verified atlas")
        if sequence_index not in sequences:
            raise ValueError("late motion source sequence missing")
        seq, is_bounded = sequences[sequence_index]
        if is_bounded and not self.allow_bounded:
            raise ValueError("bounded late motion sequence requires explicit opt-in")
        _, _, archive, prefix = ROUTES[route]
        paths, grades, bitmaps = [], [], []
        for frame in seq["frames"]:
            if len(frame) != 4 or any(type(v) is not int for v in frame) or frame[0] < 0:
                raise ValueError("invalid late motion frame")
            bitmap = frame[0]
            meta = data["motion_bitmaps"][str(bitmap)]
            grade = meta.get("grade", STRICT)
            if meta["bitmap"] != bitmap or meta["path"] != f"motion-{bitmap}.png":
                raise ValueError("late motion bitmap identity mismatch")
            if grade == BOUNDED:
                boundary = meta["boundary"]
                if (not is_bounded or not self.allow_bounded or not boundary["excess_all_zero"]
                        or boundary["canvas_prefix_sha256"] != meta["indexed_pixel_sha256"]
                        or meta["strict"]["status"] != "STRICT_DECODE_REJECTED"):
                    raise ValueError("unqualified bounded late motion bitmap")
            elif grade != STRICT:
                raise ValueError("unaccepted late motion bitmap grade")
            path = prefix + "/" + meta["path"]
            if path not in self._archive(archive)._members:
                raise ValueError("private late motion frame missing")
            if self.color_preview:
                color = self._color_receipt(route).get(path)
                expected = prefix + "-color/" + meta["path"]
                if (color is None or color["path"] != expected
                        or color.get("grade", STRICT) != grade
                        or expected not in self._archive(archive)._members):
                    raise ValueError("unqualified candidate color frame")
                path = expected
            paths.append(path)
            grades.append(grade)
            bitmaps.append(bitmap)
        if not paths or len(paths) != seq["count"] or is_bounded != (BOUNDED in grades):
            raise ValueError("late motion frame count or grade mismatch")
        result = {"source": source, "source_id": source_id, "graphic": graphic,
                "spr_sha256": spr_sha256, "sequence_index": sequence_index,
                "scope": "TW85_BOUNDED_GRAYSCALE_SEQUENCE" if is_bounded else "TW85_STRICT_GRAYSCALE_SEQUENCE",
                "action": seq["action"], "direction": seq["direction"], "duration_raw": seq["duration"],
                "paths": paths, "bitmaps": bitmaps, "frame_grades": grades,
                "source_fields": [f[1:] for f in seq["frames"]],
                "original_timing_verified": False, "original_palette_verified": False}
        if self.color_preview:
            result["scope"] = ("TW85_BOUNDED_CANDIDATE_COLOR_SEQUENCE" if is_bounded
                               else "TW85_STRICT_CANDIDATE_COLOR_SEQUENCE")
            result["preview_palette_sha256"] = PREVIEW_PALETTE_SHA256
            result["source_palette_sha256"] = SOURCE_PALETTE_SHA256
        return result

    def runtime_sequence(self, atlas, reference, *, source, source_id, spr_sha256, sequence_index):
        if source != "hf74" or not isinstance(source_id, str) or not source_id.isdecimal():
            raise ValueError("invalid runtime late motion provider")
        gid = int(source_id)
        graphic = reference["graphic_id"]
        matches = [c for c in reference["candidates"] if c["graphic"] == graphic
                   and c["spr_sha256"] == spr_sha256]
        if len(matches) != 1:
            raise ValueError("runtime late motion provider not an exact candidate")
        if gid in RESIDUAL_GROUP_IDS:
            refs = [r for r in matches[0]["references"] if r["source"] == "hf74"
                    and r["pointer"] == ["groups", source_id]]
            rows = [r for r in atlas["runtime_residual_resources"].get(str(graphic), [])
                    if r["group_id"] == source_id and r["spr_sha256"] == spr_sha256]
            qualified = len(refs) == 1 and len(rows) == 1
        elif gid in NAMED_GROUPS:
            # Require the candidate's actual named source row to carry the
            # exact hf74 group number + digest, not only a graphic or name.
            pointers = {(r["source"], tuple(r["pointer"])) for r in matches[0]["references"]
                        if r["source"] in ("tw85_grid", "tw85_spr")}
            qualified = any(
                (row["source"], tuple(row["pointer"])) in pointers and any(
                    g["group_index"] == gid and g["graphic"] == graphic
                    and g["spr_sha256"] == spr_sha256 and g["status"] == "STRICT_COMPLETE"
                    for g in row.get("detail", {}).get("visual_reference", {}).get("motion_groups", []))
                for row in atlas["rows"])
        else:
            qualified = False
        if not qualified:
            raise ValueError("runtime late motion provider lacks exact source group reference")
        return self.sequence(source=source, source_id=source_id, graphic=graphic,
                             spr_sha256=spr_sha256, sequence_index=sequence_index)

    def read_frame(self, sequence, index):
        if type(index) is not int or not 0 <= index < len(sequence["paths"]):
            raise ValueError("late motion frame index outside sequence")
        plan = self.sequence(**{k: sequence[k] for k in
            ("source", "source_id", "graphic", "spr_sha256", "sequence_index")})
        if plan != sequence:
            raise ValueError("late motion sequence plan changed")
        route = GROUPS[int(plan["source_id"])][0]
        meta = self._receipt(route)["motion_bitmaps"][str(plan["bitmaps"][index])]
        archive = self._archive(ROUTES[route][2])
        gray_path = ROUTES[route][3] + "/" + meta["path"]
        gray = archive._read(gray_path, MAX_FRAME_BYTES)
        if sha256(gray).hexdigest() != meta["png_sha256"]:
            raise ValueError("late motion PNG digest mismatch")
        if (len(gray) < 33 or gray[:16] != b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
                or struct.unpack(">II", gray[16:24]) != (meta["width"], meta["height"])
                or gray[24:26] != b"\x08\x00"):
            raise ValueError("late motion grayscale PNG header mismatch")
        if not self.color_preview:
            return gray
        color = self._color_receipt(route)[gray_path]
        raw = archive._read(plan["paths"][index], MAX_FRAME_BYTES)
        if (sha256(raw).hexdigest() != color["sha256"] or len(raw) < 33
                or raw[:24] != gray[:24] or raw[24:26] != b"\x08\x03"):
            raise ValueError("late motion candidate color PNG mismatch")
        _verify_preview_palette(raw)
        return raw
