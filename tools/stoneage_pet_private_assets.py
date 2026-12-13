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
            self._archive_sha256 = expected_sha256
            self._file.seek(0)
            self._zip = zipfile.ZipFile(self._file)
            self._members = {}
            self._indexes = {}
            self._index_sha256 = {}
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
            raw = self._read(INDEX[source], MAX_INDEX_BYTES)
            data = json.loads(raw)
            self._index_sha256[source] = sha256(raw).hexdigest()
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

    def event_frames(self, plan):
        """Original-qualified 100297 attack frames only, not a recovered25 mapping."""
        verified = self.sequence(**{k: plan[k] for k in
            ("source", "source_id", "graphic", "spr_sha256", "sequence_index")})
        if verified != plan:
            raise ValueError("private sequence plan changed")
        if (self._archive_sha256 != R123_SHA256
                or plan["source"] != "tw10" or plan["source_id"] != "PET-000048"
                or plan["graphic"] != 100297
                or plan["spr_sha256"] != "0be2deee9bc390903efc8e6f5f600b4aaf3cac2f0ee140cdd4d590e2300d3ec9"
                or self._index_sha256["tw10"] != "26456efa5980dcb677b50b14ff0926a776c9b31783d395d72f77cd4274425436"
                or plan["action"] != 0 or not 0 <= plan["direction"] < 8
                or plan["sequence_index"] != 7*plan["direction"]):
            raise ValueError("no original-qualified TW10 attack event binding")
        rows, _ = self._index("tw10")
        seq = rows[plan["source_id"]]["sequences"][plan["sequence_index"]]
        if len(seq["frames"]) != len(seq["source_fields"]) or len(seq["frames"]) != 8:
            raise ValueError("invalid original frame positions")
        frames = tuple((b, *f) for b, f in zip(seq["frames"], seq["source_fields"]))
        if any(len(f) != 4 for f in frames):
            raise ValueError("invalid original frame fields")
        raw = struct.pack("<HHII", plan["direction"], plan["action"], plan["duration_raw"], len(frames))
        raw += b"".join(struct.pack("<IhhH", *f) for f in frames)
        digests = (
            "eb89d40c8bb5b0ba8816c5207853be3806e5a7a9d78445ae0c785da247aa7e21",
            "42572b0d8ea5f2385c6c057bb247406d536df9ce6939022a1b073c7f1778ab58",
            "9c27510e2ed1aae3959f70d317c0b6516902756eaf09425025fc4949cb2f360d",
            "a853876d6ea6fa8a3309e4552a68138826de9d85ec6447282a44ddc17eb004ea",
            "665c42491cd6a4cdc5d4eb6a5b33d40532f594e0bd37238eb79a0d6a8475d73b",
            "79aab4d1c2ae84d30d1524833b62154d2e41410b1dd271daa4cad300f2aedb2a",
            "05a0dc978cc842fbc768caad87bb3301a3590c739bbde2e924583e8f514beef1",
            "676660c6eec29d95d58c4fd81cb3de07f0710fd0d22e131c2c8aaa83cfbab52f",
        )
        if sha256(raw).hexdigest() != digests[plan["direction"]]:
            raise ValueError("original attack segment hash mismatch")
        return frames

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
