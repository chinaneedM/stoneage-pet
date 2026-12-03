"""Read only bounded ranges from the previously authenticated CN85 capture."""
import hashlib
import json
import struct
import subprocess
import tempfile
import zlib
from pathlib import Path

from tools import stoneage_pet_high_first_117_cn85_zip_directory as zip_index
from tools import stoneage_pet_high_first_118_cn85_installshield_index as zip_member

CAPTURE = "https://web.archive.org/web/20120508023725id_/http://download1.cinsgame.com/StoneAge.zip"
ZIP_INDEX_BLOB = "7449e7397e4fe6c1386b8c69008ee1eb46b83c8c"
CAB_PAIR_BLOB = "1f07c9ad89d4506abf31ca8c8927b747a56c253a"
ZIP_PREFIX_LIMIT = 16 * 1024 * 1024
ZIP_SUFFIX_BYTES = 12 * 1024 * 1024
TARGETS = {
    "petlifetype.bin": 303,
    "activities.bin": 1613,
    "quest.bin": 1091,
    "shopsellitems.bin": 38025,
}
TABLE_SHA = "1439771b03afbaefa06b08d87586b3fca260a37f021bb483909201fd9cc15bad"
CAB_HASH = {
    "data1.cab": "af4900c3a7829093a267c2c216a917ae951143d06ca401a7650075695029dec5",
    "data1.hdr": "5b6bbfc648ae86c15314bae2b0529094c8278d5bd1842ee27b54bf11e295fb32",
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def load_pin(path, expected):
    raw = Path(path).read_bytes()
    header = f"blob {len(raw)}\0".encode()
    assert hashlib.sha1(header + raw).hexdigest() == expected
    return json.loads(raw)


def cabinet_rows(header):
    signature, version, _, base, _ = struct.unpack_from("<5I", header)
    assert signature == 0x28635349
    major = (version >> 12) & 0xF if version >> 24 == 1 else (version & 0xFFFF) // 100
    assert major >= 6 and version >> 24 in (1, 2, 4)
    table_start = base + struct.unpack_from("<I", header, base + 0x0C)[0]
    directory_count = struct.unpack_from("<I", header, base + 0x1C)[0]
    count, offset = struct.unpack_from("<2I", header, base + 0x28)
    first = table_start + offset
    assert 1 <= directory_count <= count and first + count * 0x57 <= len(header)
    encodings = ("ascii", "utf-16le")
    rows = []
    for i in range(count):
        record = first + i * 0x57
        label, directory = struct.unpack_from("<IH", header, record + 0x3A)
        start = table_start + label
        for name, expected_size in TARGETS.items():
            if not any(header.startswith((name + "\0").encode(enc), start) for enc in encodings):
                continue
            assert 0 <= directory < directory_count and 0 <= start < len(header)
            flags, size, packed, disk_offset = struct.unpack_from("<HQQQ", header, record)
            volume = struct.unpack_from("<H", header, record + 0x55)[0]
            link_flags = header[record + 0x54]
            assert size == expected_size and 0 < packed <= 65536 and volume in (1, 2)
            rows.append(dict(name=name, descriptor=i, offset=disk_offset, volume=volume,
                             bytes=size, compressed_bytes=packed, flags=flags, link_flags=link_flags,
                             member_md5=header[record + 26:record + 42].hex()))
    assert sorted(x["name"] for x in rows) == sorted(TARGETS)
    return {"version": version, "file_count": count, "directory_count": directory_count, "targets": rows}


def exact_range(start, end, report):
    receipt, raw = zip_index.read_range(CAPTURE, start, end)
    report["requests"].append(receipt)
    return raw


def cab_prefix(entry, required, report):
    start = entry["local_header_offset"]
    end = min(start + (65536 if required <= 128 else ZIP_PREFIX_LIMIT),
              start + 30 + 65535 * 2 + entry["compressed_bytes"])
    decoder = zlib.decompressobj(-15)
    out = bytearray()
    for off in range(start, end, zip_index.CDCAP):
        raw = exact_range(off, min(off + zip_index.CDCAP, end) - 1, report)
        if raw is None:
            return None
        if off == start:
            sig, _, flags, method, _, _, crc, size, unpacked, nlen, xlen = struct.unpack_from(
                "<4s5H3I2H", raw)
            assert sig == b"PK\x03\x04" and flags == 0 and method == 8
            assert f"{crc:08x}" == entry["crc32"] and size == entry["compressed_bytes"]
            assert unpacked == entry["uncompressed_bytes"] and raw[30:30 + nlen] == b"data2.cab"
            report["data2_local_payload_offset"] = start + 30 + nlen + xlen
            raw = raw[30 + nlen + xlen:]
        out.extend(decoder.decompress(raw, required - len(out)))
        if len(out) == required:
            return out
    return None


def restart_suffix(raw, first, stop):
    """Try stored-block anchors while checking the final DEFLATE boundary."""
    for pos in range(first, stop):
        lo, hi, nlo, nhi = raw[pos:pos + 4]
        if lo ^ nlo != 255 or hi ^ nhi != 255 or hi < 16:
            continue
        decoder = zlib.decompressobj(-15, zdict=bytes(32768))
        try:
            # A stored block is byte-aligned after its header. Recreate only
            # that header and let zlib follow the original data and later blocks.
            decoder.decompress(b"\0")
            tail = decoder.decompress(memoryview(raw)[pos:], ZIP_PREFIX_LIMIT)
        except zlib.error:
            continue
        if decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail:
            return pos, tail
    return None


def recover_cab_tail(root, entry, end, rows, report):
    first_member = min(x["offset"] for x in rows)
    if entry["uncompressed_bytes"] - first_member >= ZIP_SUFFIX_BYTES - 2 * 1024 * 1024:
        report["tail_result"] = "TARGETS_OUTSIDE_BOUNDED_SUFFIX"
        return False
    prefix = cab_prefix(entry, 84, report)
    if prefix is None:
        report["tail_result"] = "CAB_HEADER_UNAVAILABLE"
        return False
    assert prefix[:4] == b"ISc("
    assert end == report["data2_local_payload_offset"] + entry["compressed_bytes"]
    start = end - ZIP_SUFFIX_BYTES
    assert start > report["data2_local_payload_offset"]
    suffix = bytearray()
    for cursor in range(start, end, zip_index.CDCAP):
        raw = exact_range(cursor, min(cursor + zip_index.CDCAP, end) - 1, report)
        if raw is None:
            report["tail_result"] = "CAB_SUFFIX_RANGE_UNAVAILABLE"
            return False
        suffix.extend(raw)
    anchors = [restart_suffix(suffix, 0, 512 * 1024),
               restart_suffix(suffix, 1024 * 1024, 1536 * 1024)]
    if any(a is None for a in anchors):
        report["tail_result"] = "TWO_INDEPENDENT_RESTARTS_UNAVAILABLE"
        return False
    origins = [entry["uncompressed_bytes"] - len(x[1]) for x in anchors]
    assert origins[0] < origins[1] < first_member - 32768
    matching = []
    for row in rows:
        lo = row["offset"]
        hi = lo + row["compressed_bytes"]
        assert hi <= entry["uncompressed_bytes"]
        parts = [data[lo - org:hi - org] for (_, data), org in zip(anchors, origins)]
        assert len(parts[0]) == row["compressed_bytes"] and parts[0] == parts[1]
        matching.append({"name": row["name"], "compressed_member_sha256": digest(parts[0])})
    with (root / "data2.cab").open("wb") as stream:
        stream.write(prefix)
        stream.seek(origins[1])
        stream.write(anchors[1][1])
        assert stream.tell() == entry["uncompressed_bytes"]
    report["tail_result"] = "TWO_RESTARTS_AGREE_ON_TARGETS"
    report["tail_anchors"] = [{"archive_length_word_offset": start + a[0], "cabinet_offset": org,
                               "output_bytes": len(a[1])} for a, org in zip(anchors, origins)]
    report["matched_compressed_members"] = matching
    return True


def classify_table(raw):
    """Only emit validated rows if the member is directly readable as text."""
    try:
        lines = raw.decode("gb18030").splitlines()
        pairs = []
        for line in lines:
            if not line or line.startswith("#"):
                continue
            index, label = line.split("\t")
            assert index.isascii() and index.isdecimal() and 0 <= int(index) < 1024
            assert 0 < len(label) <= 35 and label.isprintable()
            pairs.append({"index": int(index), "label": label})
        assert pairs and len({p["index"] for p in pairs}) == len(pairs)
        return pairs
    except (UnicodeError, AssertionError, ValueError):
        return None


def extract(root, row):
    target = row["name"]
    output = root / "selected"
    output.mkdir(exist_ok=True)
    result = subprocess.run(
        ["unshield", "-g", "DefaultComponent", "-j", "-d", str(output), "x",
         str(root / "data1.cab"), target],
        capture_output=True, timeout=12, check=False,
    )
    path = output / target
    if result.returncode != 0 or not path.is_file():
        return {"status": "EXTRACTION_FAILED", "exit": result.returncode,
                "stderr_sha256": digest(result.stderr)}
    raw = path.read_bytes()
    assert len(raw) == row["bytes"]
    assert hashlib.md5(raw).hexdigest() == row["member_md5"]
    data = {"status": "EXTRACTED", "bytes": len(raw), "sha256": digest(raw),
            "authenticated_descriptor_md5_matches": True,
            "tabs": raw.count(b"\t"), "newlines": raw.count(b"\n")}
    if target == "petlifetype.bin":
        assert data["sha256"] == TABLE_SHA
        data["direct_text_rows"] = classify_table(raw)
    return data


def run():
    base = "research/pets/PET-HIGH-FIRST-"
    existing = load_pin(base + "117-CN85-ZIP-DIRECTORY-R1.json", ZIP_INDEX_BLOB)["results"][0]
    paired = load_pin(base + "119-CN85-CAB-HDR-PAIR-R1.json", CAB_PAIR_BLOB)["results"][0]
    assert paired["cdx"] == existing["cdx"] and existing["replay_url"] == CAPTURE
    report = {"requests": [], "archive": paired["cdx"], "payloads": {},
              "prefix_limit": ZIP_PREFIX_LIMIT, "original_assets_published": False}
    members = {x["name"]: x for x in existing["entries"]}
    start, middle, end = (members[n]["local_header_offset"]
                          for n in ("data1.cab", "data1.hdr", "data2.cab"))
    pair = exact_range(start, end - 1, report)
    if pair is None:
        report["status"] = "CAB_HEADER_RANGE_UNAVAILABLE"
        return report
    assert digest(pair) == paired["attempts"][0]["range"]["response_sha256"]
    cabinet = zip_member.member(pair[:middle - start], members["data1.cab"])
    header = zip_member.member(pair[middle - start:], members["data1.hdr"])
    assert digest(cabinet) == CAB_HASH["data1.cab"] and digest(header) == CAB_HASH["data1.hdr"]
    report["authenticated_pair_sha256"] = digest(pair)
    descriptor = cabinet_rows(header)
    report["cabinet"] = descriptor
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "data1.cab").write_bytes(cabinet)
        (root / "data1.hdr").write_bytes(header)
        bounded = [x for x in descriptor["targets"] if x["volume"] == 2 and
                   x["offset"] + x["compressed_bytes"] <= ZIP_PREFIX_LIMIT and not x["link_flags"]]
        if bounded:
            needed = max(x["offset"] + x["compressed_bytes"] for x in bounded)
            prefix = cab_prefix(members["data2.cab"], needed, report)
            if prefix is not None:
                (root / "data2.cab").write_bytes(prefix)
        late = [x for x in descriptor["targets"] if x["volume"] == 2 and x not in bounded and
                not x["link_flags"] and x["flags"] == 4]
        tail_ok = bool(late) and recover_cab_tail(
            root, members["data2.cab"], members["ISSetup.dll"]["local_header_offset"],
            late, report)
        for row in descriptor["targets"]:
            if row["volume"] == 1 or (row in bounded and (root / "data2.cab").is_file()) or (row in late and tail_ok):
                status = extract(root, row)
            elif row in bounded:
                status = {"status": "CAB_PREFIX_UNAVAILABLE"}
            else:
                status = {"status": "OUTSIDE_BOUNDED_PREFIX"}
            report["payloads"][row["name"]] = status
    report["status"] = "AUTHENTICATED_CAB_DIRECTORY"
    return report


if __name__ == "__main__":
    print("CN85_PET_MEMBER_RESULT=" + json.dumps(run(), ensure_ascii=False, separators=(",", ":")),
          flush=True)
