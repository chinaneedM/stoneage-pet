"""Read verified private R123 frame bytes on demand, without extracting the archive.

Only explicit source position + graphic + SPR digest may select a sequence.
No automatic cross-carrier substitution, native playback or palette claims.
"""
from hashlib import sha256, file_digest
from pathlib import PurePosixPath
import json
import re
import stat
import struct
import zipfile

R123_SHA256 = "0ef83c9b85ca009aa7624492060c26ef33c948d1858cb8dd839a2929e84ea7d5"
R123_BYTES = 194908192
INDEX = {"tw10": "R66-tw10-all-actions-fields.json", "tw85_grid": "R67-tw85-gallery.json"}
MAX_FRAME_BYTES = 4 * 1024 * 1024
MAX_INDEX_BYTES = 32 * 1024 * 1024


def _digest(value):
    if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value):
        raise ValueError("invalid SHA-256")
    return value


class R123Assets:
    def __init__(self, path, *, expected_sha256=R123_SHA256, expected_bytes=R123_BYTES):
        self._file = open(path, "rb")
        self._zip = None
        try:
            if self._file.seek(0, 2) != expected_bytes:
                raise ValueError("private package size mismatch")
            self._file.seek(0)
            if file_digest(self._file, "sha256").hexdigest() != _digest(expected_sha256):
                raise ValueError("private package SHA-256 mismatch")
            self._file.seek(0)
            self._zip = zipfile.ZipFile(self._file)
            self._members = {}
            self._indexes = {}
            for info in self._zip.infolist():
                path = PurePosixPath(info.filename)
                if (path.is_absolute() or ".." in path.parts or "\\" in info.filename
                        or str(path) != info.filename or info.is_dir()
                        or stat.S_ISLNK(info.external_attr >> 16)
                        or info.filename in self._members):
                    raise ValueError("unsafe or duplicate private package member")
                self._members[info.filename] = info
        except BaseException:
            self.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def close(self):
        if self._zip is not None:
            self._zip.close()
        self._file.close()

    def _read(self, path, limit):
        if path not in self._members:
            raise ValueError("private package member missing")
        info = self._members[path]
        if info.file_size > limit:
            raise ValueError("private package member exceeds read budget")
        return self._zip.read(info)

    def _index(self, source):
        if source not in INDEX:
            raise ValueError("unsupported private visual source")
        if source not in self._indexes:
            data = json.loads(self._read(INDEX[source], MAX_INDEX_BYTES))
            rows = {r["id"]: r for r in data["rows"]}
            if len(rows) != len(data["rows"]):
                raise ValueError("duplicate private source position")
            assets = data["assets"]
            if source == "tw85_grid":
                outputs = {}
                for asset in assets.values():
                    output = asset["output"]
                    if output in outputs and any(outputs[output][k] != asset[k]
                            for k in ("sha256", "size", "pixel_sha256", "mode")):
                        raise ValueError("conflicting private output metadata")
                    outputs[output] = asset
                assets = outputs
            self._indexes[source] = rows, assets
        return self._indexes[source]

    def sequence(self, *, source, source_id, graphic, spr_sha256, sequence_index):
        """Return the original ordered frame references; retain repeated frames."""
        if type(graphic) is not int or graphic <= 0 or type(sequence_index) is not int or sequence_index < 0:
            raise ValueError("invalid graphic or sequence index")
        digest = _digest(spr_sha256)
        rows, assets = self._index(source)
        if source_id not in rows:
            raise ValueError("private source position missing")
        row = rows[source_id]
        if source == "tw10":
            if sequence_index >= len(row["sequences"]):
                raise ValueError("private source sequence missing")
            seq = row["sequences"][sequence_index]
            identity = row["graphic"], row["spr_sha256"]
            paths = [f"images/{n}.png" for n in seq["frames"]]
            scope = "FULL_TW10_SOURCE_SEQUENCE"
        else:
            if sequence_index != 0 or not row.get("preview"):
                raise ValueError("only the stored TW85 preview sequence is available")
            preview = row["preview"]
            seq = preview["sequence"]
            identity = preview["graphic"], preview["spr_sha256"]
            paths = seq["output_paths"]
            scope = "TW85_STORED_PREVIEW_ONLY"
        if identity != (graphic, digest):
            raise ValueError("private source graphic or SPR identity mismatch")
        if not paths or len(paths) != len(seq["frames"]):
            raise ValueError("private sequence frame count mismatch")
        if any(p not in assets or p not in self._members for p in paths):
            raise ValueError("private sequence has unavailable frame")
        return {"source": source, "source_id": source_id, "graphic": graphic,
                "spr_sha256": digest, "sequence_index": sequence_index, "scope": scope,
                "action": seq["action"], "direction": seq["direction"],
                "duration_raw": seq["duration_raw"], "paths": list(paths),
                "original_timing_verified": False, "original_palette_verified": False}

    def runtime_sequence(self, atlas, reference, *, source, source_id, spr_sha256, sequence_index):
        """Require an explicit provider backed by the runtime candidate references."""
        candidates = [c for c in reference["candidates"] if c["spr_sha256"] == spr_sha256
                      and c["graphic"] == reference["graphic_id"]]
        if len(candidates) != 1:
            raise ValueError("runtime candidate unavailable or ambiguous")
        refs = {tuple(r["pointer"]) for r in candidates[0]["references"] if r["source"] == source}
        matches = []
        for row in atlas["rows"]:
            if row["source"] != source or tuple(row["pointer"]) not in refs:
                continue
            d = row["detail"]
            position = d["pet_id"] if source == "tw10" else f"{d['program']}:{d['slot']}" if source == "tw85_grid" else None
            if position == source_id:
                matches.append(row)
        if len(matches) != 1:
            raise ValueError("runtime provider is not an exact candidate source position")
        return self.sequence(source=source, source_id=source_id, graphic=reference["graphic_id"],
                             spr_sha256=spr_sha256, sequence_index=sequence_index)

    def read_frame(self, sequence, index):
        """Read one verified PNG, not the full decoded atlas."""
        if type(index) is not int or not 0 <= index < len(sequence["paths"]):
            raise ValueError("frame index outside sequence")
        # Re-derive the plan instead of trusting caller-supplied arbitrary paths.
        verified = self.sequence(**{k: sequence[k] for k in
            ("source", "source_id", "graphic", "spr_sha256", "sequence_index")})
        if verified != sequence:
            raise ValueError("private sequence plan changed")
        path = verified["paths"][index]
        _, assets = self._index(verified["source"])
        meta = assets[path]
        raw = self._read(path, MAX_FRAME_BYTES)
        if sha256(raw).hexdigest() != _digest(meta["sha256"]):
            raise ValueError("private PNG SHA-256 mismatch")
        if (len(raw) < 33 or raw[:8] != b"\x89PNG\r\n\x1a\n"
                or raw[8:16] != b"\x00\x00\x00\rIHDR"
                or list(struct.unpack(">II", raw[16:24])) != meta["size"]):
            raise ValueError("private PNG header or dimensions mismatch")
        return raw
