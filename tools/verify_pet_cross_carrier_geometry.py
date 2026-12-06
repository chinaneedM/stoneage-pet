"""Verify the bounded cross-carrier action geometry receipt; optionally replay the private index."""
import argparse
from collections import Counter
from hashlib import sha1, sha256
import json
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
RECEIPT = ROOT / "evidence/asset-comparison/R124-cross-carrier-geometry-exceptions-r1.json"
EXPECTED_BLOB = "7eba4d67b31b42b2fdd1b7e977078ae3f1cb2644"


def require(ok, label):
    if not ok:
        raise ValueError(label)


def load():
    raw = RECEIPT.read_bytes()
    require(sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == EXPECTED_BLOB,
            "receipt fingerprint")
    obj = json.loads(raw)
    rows = obj["rows"]
    require(obj["schema"] == "stoneage.pet.r124_cross_carrier_geometry_exceptions.r1"
            and not obj["original_assets_published"]
            and obj["summary"]["new_pixels_recovered"] == 0
            and obj["summary"]["official_identity_closures"] == 0
            and not obj["summary"]["original_runtime_verified"], "evidence boundary")
    require([r["group_id"] for r in rows] == [1369, 1541, 1565, 1607]
            and len({p["key"] for r in rows for p in r["positions"]}) == 6,
            "source positions")
    for r in rows:
        t, c, d = r["tw85"], r["cn85_source_spr"], r["cn85_private_index"]
        require(r["group_id"] == c["index"] == d["id"]
                and r["graphic"] == c["graphic"] == d["graphic"]
                and t["spr_sha256"] == c["segment_sha256"] == d["source_spr_sha256"]
                and len(r["positions"]) == 3
                and not r["same_original_rd_bytes_verified"] and not r["substitute_frame_allowed"]
                and not r["original_runtime_verified"], "source-local SPR only")
        require(sum(d["sequences"].values()) == c["animation_headers"]
                and sum(d["frame_grades"].values()) == t["frame_occurrences"], "sequence and frame counts")
        ge = t["geometry"]
        if ge:
            u, = d["unresolved"]
            f, = ge["frame_references"]
            require(r["disposition"] == "SAME_FRAME_UNRESOLVED_IN_BOTH_DERIVED_INDEXES"
                    and ge["height"] < 0 and ge["size"] == 16
                    and ge["bitmap"] == u["bitmap"] == u["physical_index"]
                    and f["frame"] == u["frame"] and f["frame_count"] == u["sequence_frames"]
                    and f["action"] == u["action"] and f["direction"] == u["direction"]
                    and f["duration"] == u["duration"]
                    and u["frame_values"] == [ge["bitmap"], f["x"], f["y"], f["sound_word"]]
                    and not u["has_path"] and u["grade"] == "NONPOSITIVE_OR_OVERSIZE_GEOMETRY"
                    and d["sequences"] == {"UNRESOLVED": 1}
                    and d["frame_grades"]["NONPOSITIVE_OR_OVERSIZE_GEOMETRY"] == 1,
                    "unresolved original frame reference")
        else:
            require(r["disposition"] == "SEPARATE_COMPLETE_COMPATIBLE_ACTION_GROUP"
                    and not d["unresolved"] and sum(d["sequences"].values()) == 56
                    and set(d["sequences"]) <= {"STRICT_COMPLETE", "BOUNDED_COMPLETE"},
                    "separate complete group only")
    missing = [r for r in rows if r["tw85"]["geometry"]]
    require([r["cn85_private_index"]["unresolved"][0]["bitmap"] for r in missing] == [322863, 344133]
            and sum(r["tw85"]["frame_occurrences"] for r in missing) == 48
            and sum(r["cn85_private_index"]["frame_grades"]["STRICT_PIXEL_RECEIPT"] for r in missing) == 46,
            "two unresolved frames")
    return obj


def replay_index(obj, path):
    pin = obj["private_index"]
    require(path.stat().st_size == pin["bytes"] and sha256(path.read_bytes()).hexdigest() == pin["sha256"],
            "private index SHA-256")
    with ZipFile(path) as z:
        require(len(z.namelist()) == len(set(z.namelist())) == pin["members"]
                and z.testzip() is None, "private index members and CRC")
        for row in obj["rows"]:
            d = row["cn85_private_index"]
            raw = z.read(d["member"])
            require(len(raw) == d["member_bytes"] and sha256(raw).hexdigest() == d["member_sha256"],
                    "private index member fingerprint")
            prefix = 'window.__cn85MotionCache=window.__cn85MotionCache||{};window.__cn85MotionCache["' + str(d["id"]) + '"]='
            text = raw.decode("utf-8")
            require(text.startswith(prefix), "source-local index wrapper")
            x = json.loads(text[len(prefix):].rstrip(";\r\n"))
            require(str(x["id"]) == str(d["id"]) and x["graphic"] == d["graphic"]
                    and x["sha256"] == d["source_spr_sha256"], "private group identity")
            grades = Counter()
            missing = []
            for seq in x["sequences"]:
                require(seq["count"] == len(seq["frames"]), "sequence frame count")
                for offset, frame in enumerate(seq["frames"]):
                    b = x["bitmaps"].get(str(frame[0]))
                    require(b is not None, "expected bitmap entry")
                    grades[b[1]] += 1
                    if b[0] is None:
                        missing.append(dict(sequence=seq["index"], frame=offset, bitmap=frame[0],
                                            action=seq["action"], direction=seq["direction"],
                                            duration=seq["duration"], sequence_frames=seq["count"],
                                            frame_values=frame, grade=b[1], has_path=False, physical_index=b[-1]))
            require(Counter(s["receipt_grade"] for s in x["sequences"]) == d["sequences"]
                    and grades == d["frame_grades"] and missing == d["unresolved"],
                    "actual private index frame replay")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--index", type=Path, help="optional recovered R24 integrated index ZIP")
    p.add_argument("--name", help="exact preserved Taiwan name")
    a = p.parse_args()
    obj = load()
    if a.index:
        replay_index(obj, a.index)
    if a.name:
        print(json.dumps([r for r in obj["rows"] if any(p["name"] == a.name for p in r["positions"])],
                         ensure_ascii=False, indent=2))
    else:
        print("PET_CROSS_CARRIER_GEOMETRY_PASS 4 exact SPR groups; 2 shared unresolved frames;"
              " 0 new pixels; private index " + ("replayed" if a.index else "not reaccessed in this run"))


if __name__ == "__main__":
    main()
