"""Verified on-demand TW85 residual motion provider from existing private splits.

R4/R10 derived grayscale indices and optional existing candidate color previews.
Neither establishes original runtime palette or timing.
Only six accepted residual groups are admitted. Bounded canvases require opt-in.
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
    "StoneAge-PET-R10-Index.zip": (12893342, "4055cd5e245fe1fb0286c79a1e69889aa243a66d6314b7f753b5026485fc4bd8"),
    "StoneAge-PET-R10-Assets-1.zip": (108139271, "1e1b6de96d2d85ac9076d483100f2eb3974b9d8f35270c0a16f93a49701cd6ee"),
}
ROUTES = {
    "r4": ("StoneAge-PET-R5-Part-1.zip", "r4-private-source-receipt.json",
           "StoneAge-PET-R5-Part-4.zip", "tw85-r4"),
    "r10": ("StoneAge-PET-R10-Index.zip", "r10-source-batch-1-receipt.json",
            "StoneAge-PET-R10-Assets-1.zip", "tw85-r10"),
}
GROUPS = {15: ("r4", 100015, "5c0ee051075500b27707f13b3d57326b8719acf2b21a7b4cc654a05cb4236233"),
          18: ("r4", 100018, "450072691294679e510c0e58c764e8606a73bc35e7424e7edcee9492efd641af"),
          364: ("r10", 100401, "0284af96efdff07da2b5b73ccc3f8a84a2a4158e9c653e3a4f3977293f3ec2a4"),
          395: ("r4", 100432, "d5e4f229a3f71457d000c8d07e7406423d97b321be00d587c671836d656690d1"),
          414: ("r4", 100451, "01b99009142ed6ddecdc467a324ee89b4ea5b28dfe7a8b488b8dee8a3c0d6df6"),
          417: ("r4", 100454, "13d1f6017a55d85d57af7b5a14b577ec30c50c9e48625c8b565e71d09325119a")}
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
            member = "r4-color-preview-receipt.json" if route == "r4" else "r10-color-preview-receipt.json"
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
                   and c["spr_sha256"] == spr_sha256 and any(
                       r["source"] == "hf74" and r["pointer"] == ["groups", source_id]
                       for r in c["references"])]
        rows = [r for r in atlas["runtime_residual_resources"].get(str(graphic), [])
                if r["group_id"] == source_id and r["spr_sha256"] == spr_sha256]
        if len(matches) != 1 or len(rows) != 1:
            raise ValueError("runtime late motion provider not an exact candidate")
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
