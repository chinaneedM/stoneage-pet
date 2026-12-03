"""Read a bounded archive window and compare authenticated shop text to pinned names."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import json
import re
import struct
import sys
import unicodedata
import zlib

import probe_cn85_pet_members as archive
import probe_cn85_pet_table_reader as reader

ROOT = Path(__file__).resolve().parents[1]
JANUARY = "https://web.archive.org/web/20120113130058id_/http://download1.cinsgame.com/StoneAge.zip"
WINDOWS = ((archive.CAPTURE, 1341925000, 1342580359), (JANUARY, 1341952000, 1342443519))
SHOP = "shopsellitems.bin"
NUMERIC = (1, 2, 4, 5, 6, 7, 8)
SUFFIXES = ("蛋", "宠", "幼崽", "兑换券", "兑换卡", "召唤券", "召唤卡", "礼包", "套装礼包")


def locate_members(cabinet, members):
    offsets = [member["offset"] - members[0]["offset"] for member in members]
    stored_markers = [struct.pack("<H", member["compressed_bytes"] - 2) for member in members[:3]]
    start = cabinet.find(stored_markers[0])
    end = offsets[-1] + members[-1]["compressed_bytes"]
    while start >= 0 and start + end <= len(cabinet):
        if all(cabinet.startswith(marker, start + offset)
               for marker, offset in zip(stored_markers[1:], offsets[1:])):
            candidate = {}
            for member, offset in zip(members, offsets):
                begin = start + offset
                packed = cabinet[begin:begin + member["compressed_bytes"]]
                if archive.digest(packed) != member["compressed_member_sha256"]:
                    break
                candidate[member["name"]] = packed
            if len(candidate) == len(members):
                return candidate
        start = cabinet.find(stored_markers[0], start + 1)
    return None


def locate_window(raw, members):
    direct = locate_members(raw, members)
    if direct:
        return direct, {"method": "DIRECT_STORED_PAYLOAD"}
    limit = min(len(raw) * 3, 2 * 1024 * 1024)
    restarts = 0
    for position in range(len(raw) - 4):
        lo, hi, inverse_lo, inverse_hi = raw[position:position + 4]
        if hi < 16 or lo ^ inverse_lo != 255 or hi ^ inverse_hi != 255:
            continue
        decoder = zlib.decompressobj(-15, zdict=bytes(32768))
        decoder.decompress(b"\0")
        try:
            cabinet = decoder.decompress(memoryview(raw)[position:], limit)
        except zlib.error:
            continue
        restarts += 1
        packed = locate_members(cabinet, members)
        if packed:
            return packed, {"method": "STORED_BLOCK_RESTART", "restart_offset_in_range": position}
    return None, {"usable_restart_candidates": restarts}


def read_window(args):
    url, start, end = args
    receipt, raw = archive.zip_index.read_range(url, start, end)
    receipt["capture_url"] = url
    return receipt, raw


def normalize(label):
    return unicodedata.normalize("NFKC", label).strip()


def summarize(payload, vip, album_programs):
    labels_by_program = []
    for program in album_programs:
        name = program["program"]
        if name not in reader.PROGRAMS:
            continue
        assert program["source_sha256"] == reader.PROGRAMS[name][1]
        labels = {}
        for entry in program["entries"]:
            if entry.get("compiled_label"):
                labels.setdefault(entry["compiled_label"], []).append(
                    {field: entry[field] for field in ("ordinal", "slot", "face")}
                )
        labels_by_program.append(labels)
    assert len(labels_by_program) == 2 and labels_by_program[0] == labels_by_program[1]
    album = labels_by_program[0]
    vip_list = {normalize(row["title"]): row for row in vip["transcribed_shop_listings"]}
    vip_names = {normalize(name): name for name in vip["compiled_matches"]}
    matches = {"vip_listed_title": [], "vip_exact_name_or_stem": [],
               "album_exact_title_or_stem": []}
    markers = Counter()
    keys = Counter()
    qualified = 0
    for number, line in enumerate(payload.split(b"\n"), 1):
        active = line.rstrip(b"\r")
        if not active.strip():
            continue
        cells = active.split(b",")
        assert len(cells) == 9
        numeric = {field: int(cells[field - 1].strip())
                   for field in NUMERIC if re.fullmatch(rb"[+-]?\d+", cells[field - 1].strip())}
        assert 1 in numeric
        key = numeric[1]
        keys[key] += 1
        title = normalize(cells[2].decode("gb18030"))
        tokens = [normalize(token.decode("gb18030")) for token in cells[8].split(b"|", 2)]
        qualified += 1
        for term in ("宠物", "宠蛋", "宠物蛋", "兑换", "坐骑", "礼包"):
            markers[term] += term in title

        if title in vip_list:
            row = vip_list[title]
            matches["vip_listed_title"].append({"line": number, "local_key": key,
                "listing_title": row["title"], "image_id": row["image_id"], "line_sha256": archive.digest(active),
                "numeric_fields_equal_to_printed_points": [field for field, value in numeric.items() if value == row["points"]]})

        stems = {"title": title, **{"title_minus_" + suffix: title[:-len(suffix)]
                 for suffix in SUFFIXES if title.endswith(suffix)}}
        source_values = {**stems, **{f"column_9_part_{i}": token for i, token in enumerate(tokens, 1)}}
        for source, value in source_values.items():
            if value in vip_names:
                matches["vip_exact_name_or_stem"].append({"line": number, "local_key": key,
                    "name": vip_names[value], "matched_field": source, "line_sha256": archive.digest(active)})
        for source, value in stems.items():
            if value in album:
                matches["album_exact_title_or_stem"].append({"line": number, "local_key": key,
                    "name": value, "matched_field": source, "line_sha256": archive.digest(active),
                    "album_candidates": album[value]})

    return {"records": qualified, "distinct_first_field_keys": len(keys),
            "repeated_key_count": sum(count > 1 for count in keys.values()),
            "album_label_count": len(album), "vip_listing_count": len(vip_list),
            "vip_pet_name_count": len(vip_names), "title_marker_counts": markers, "matches": matches}


def run():
    evidence = ROOT / "evidence"
    compare = evidence / "asset-comparison"
    installer = archive.load_pin(compare / "CN85-authenticated-installer-member-replay.json",
                                 "7f53caa8dc1463e797d4fe768d737a7c8094d3d5")
    native = archive.load_pin(compare / "CN85-petlifetype-native-labels.json",
                              "38b97556cd88d6b4577095dcbe056766fc23a991")
    shop = archive.load_pin(compare / "CN85-native-shop-and-auxiliary-tables.json",
                            "085d1ccb00f20e2287b796e4d6809a4610e94d04")
    directory = archive.load_pin("research/pets/PET-HIGH-FIRST-117-CN85-ZIP-DIRECTORY-R1.json",
                                 archive.ZIP_INDEX_BLOB)["results"][0]
    assert directory["replay_url"] == archive.CAPTURE
    cabinet = next(entry for entry in directory["entries"] if entry["name"] == "data2.cab")
    members = sorted(installer["members"], key=lambda row: row["offset"])
    assert {member["name"] for member in members} == set(archive.TARGETS)
    assert len(members) == 4 and all(member["length_prefixed_frames"] == 1 for member in members[:3])
    assert all(a["offset"] + a["compressed_bytes"] == b["offset"] for a, b in zip(members, members[1:]))
    report = {"windows": [], "status": "SHOP_SPAN_UNAVAILABLE"}
    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(read_window, WINDOWS))
    for receipt, raw in results:
        report["windows"].append(receipt)
        if raw is None:
            continue
        packed, receipt["scan"] = locate_window(raw, members)
        if packed:
            report["accepted_window"] = receipt["capture_url"]
            break
    else:
        return report
    decoded = {}
    report["members"] = {}
    for row in members:
        data, frames = reader.extract(row, packed[row["name"]])
        assert archive.digest(data) == row["decoded_sha256"]
        decoded[row["name"]] = data
        report["members"][row["name"]] = {"sha256": archive.digest(data), "frames": frames}

    report["status"] = "PROGRAM_PREFIX_UNAVAILABLE"
    report["requests"] = []
    programs = [reader.physical_program(native["archive_recovery"]["executable_descriptors"], name)
                for name in reader.PROGRAMS]
    archive.CAPTURE = JANUARY
    prefix = archive.cab_prefix(cabinet, max(map(reader.member_end, programs)), report)
    if prefix is None:
        return report
    assert report["requests"][0]["response_sha256"] == "da1cdc71a658188b4e82258fc571bb79c074cb5d7d18d3b45a12006189af3047"
    keys = []
    for row in programs:
        exe, _ = reader.extract(row, prefix[row["offset"]:reader.member_end(row)])
        keys.append(reader.key_from_client(row["name"], exe))
    assert keys[0] == keys[1]
    payload = reader.decode_lines(decoded[SHOP], keys[0])
    shape = shop["first_read"]["plaintext_schemas"][SHOP]
    assert archive.digest(payload) == shape["decoded_sha256"]
    vip = archive.load_pin(evidence / "source-screen" / "CN85-2011-vip-points-shop-panels.json",
                           "ed4cad533dabd11face900f012d2f3154c0554be")
    album = archive.load_pin("research/pets/PET-HIGH-FIRST-124-CN85-NATIVE-ALBUM-R1.json",
                             "17a42f4de1d9e508b580c88de70bb012d7e03c9b")
    report["comparison"] = summarize(payload, vip, album["analysis"]["programs"])
    assert report["comparison"]["records"] == shape["records"]
    report["status"] = "AUTHENTICATED_SHOP_COMPARISON"
    return report


def self_test():
    blocks = [struct.pack("<H", i) + bytes([i]) * i for i in (25, 26, 27, 28)]
    members = []
    offset = 40000
    for index, packed in enumerate(blocks):
        members.append({"name": str(index), "offset": offset, "compressed_bytes": len(packed),
                        "compressed_member_sha256": archive.digest(packed)})
        offset += len(packed)
    fixture = b"".join(blocks)
    wrong = bytearray(fixture)
    wrong[-1] ^= 255
    assert locate_members(b"noise" + wrong, members) is None
    first = b"a" * 5000 + fixture[:50]
    second = fixture[50:] + b"c" * 4000
    def block(header, data):
        return bytes([header]) + struct.pack("<HH", len(data), len(data) ^ 65535) + data
    found, scan = locate_window(b"removed-prefix" + block(0, first) + block(1, second), members)
    assert list(found.values()) == blocks and scan["method"] == "STORED_BLOCK_RESTART"
    print("CN85_TARGETED_SHOP_SELF_TEST=passed")


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        self_test()
    else:
        print("CN85_TARGETED_SHOP=" + json.dumps(run(), ensure_ascii=False, separators=(",", ":")), flush=True)
