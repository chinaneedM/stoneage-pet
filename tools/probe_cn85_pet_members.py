"""Read only bounded ranges from the previously authenticated CN85 capture."""
import hashlib
import json
import struct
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


def cabinet_rows(header, targets=TARGETS, packed_limit=65536):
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
        for name, expected_size in targets.items():
            if not any(header.startswith((name + "\0").encode(enc), start) for enc in encodings):
                continue
            assert 0 <= directory < directory_count and 0 <= start < len(header)
            flags, size, packed, disk_offset = struct.unpack_from("<HQQQ", header, record)
            volume = struct.unpack_from("<H", header, record + 0x55)[0]
            link_prev, link_next, link_flags = struct.unpack_from("<IIB", header, record + 0x4C)
            assert size == expected_size and 0 < packed <= packed_limit and volume in (1, 2)
            rows.append(dict(name=name, descriptor=i, offset=disk_offset, volume=volume,
                             bytes=size, compressed_bytes=packed, flags=flags, link_flags=link_flags,
                             link_previous=link_prev, link_next=link_next,
                             member_md5=header[record + 26:record + 42].hex()))
    assert {x["name"] for x in rows} == set(targets)
    return {"version": version, "file_count": count, "directory_count": directory_count, "targets": rows}


def exact_range(start, end, report):
    attempts = report.get("range_attempt_limit", 1)
    for _ in range(attempts):
        receipt, raw = zip_index.read_range(CAPTURE, start, end)
        report["requests"].append(receipt)
        if raw is not None:
            break
        error_type = receipt.get("error_type")
        transient_transport = error_type in ("TimeoutError", "ConnectionResetError", "URLError")
        transient_gateway = error_type == "HTTPError" and receipt.get("error", "").startswith(
            ("HTTP Error 502:", "HTTP Error 503:", "HTTP Error 504:")
        )
        if not (transient_transport or transient_gateway):
            break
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


def recover_cab_tail(entry, end, rows, report, prefix=None):
    first_member = min(x["offset"] for x in rows)
    if entry["uncompressed_bytes"] - first_member >= ZIP_SUFFIX_BYTES - 2 * 1024 * 1024:
        report["tail_result"] = "TARGETS_OUTSIDE_BOUNDED_SUFFIX"
        return {}
    if prefix is None:
        prefix = cab_prefix(entry, 84, report)
    if prefix is None:
        report["tail_result"] = "CAB_HEADER_UNAVAILABLE"
        return {}
    assert prefix[:4] == b"ISc("
    assert end == report["data2_local_payload_offset"] + entry["compressed_bytes"]
    start = end - ZIP_SUFFIX_BYTES
    assert start > report["data2_local_payload_offset"]
    suffix = bytearray()
    for cursor in range(start, end, zip_index.CDCAP):
        raw = exact_range(cursor, min(cursor + zip_index.CDCAP, end) - 1, report)
        if raw is None:
            report["tail_result"] = "CAB_SUFFIX_RANGE_UNAVAILABLE"
            return {}
        suffix.extend(raw)
    anchors = [restart_suffix(suffix, 0, 512 * 1024),
               restart_suffix(suffix, 1024 * 1024, 1536 * 1024)]
    if any(a is None for a in anchors):
        report["tail_result"] = "TWO_INDEPENDENT_RESTARTS_UNAVAILABLE"
        return {}
    origins = [entry["uncompressed_bytes"] - len(x[1]) for x in anchors]
    assert origins[0] < origins[1] < first_member - 32768
    matching = {}
    for row in rows:
        lo = row["offset"]
        hi = lo + row["compressed_bytes"]
        assert hi <= entry["uncompressed_bytes"]
        parts = [data[lo - org:hi - org] for (_, data), org in zip(anchors, origins)]
        assert len(parts[0]) == row["compressed_bytes"] and parts[0] == parts[1]
        matching[row["name"]] = parts[0]
    report["tail_result"] = "TWO_RESTARTS_AGREE_ON_TARGETS"
    report["tail_anchors"] = [{"archive_length_word_offset": start + a[0], "cabinet_offset": org,
                               "output_bytes": len(a[1])} for a, org in zip(anchors, origins)]
    report["matched_compressed_members"] = [{"name": name, "compressed_member_sha256": digest(data)}
                                            for name, data in matching.items()]
    return matching


def decode_member(packed, row):
    assert row["flags"] == 4 and row["link_flags"] in (0, 2)
    output = bytearray()
    cursor = 0
    frames = 0
    while cursor < len(packed):
        length = struct.unpack_from("<H", packed, cursor)[0]
        start = cursor + 2
        cursor = start + length
        assert length and cursor <= len(packed)
        decoder = zlib.decompressobj(-15)
        data = decoder.decompress(packed[start:cursor] + b"\0", row["bytes"] - len(output) + 1)
        assert decoder.eof and not decoder.unconsumed_tail
        assert decoder.unused_data in (b"", b"\0")
        output.extend(data)
        assert len(output) <= row["bytes"]
        frames += 1
    return bytes(output), frames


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


def describe_payload(raw, row, frames=None):
    target = row["name"]
    assert len(raw) == row["bytes"]
    assert hashlib.md5(raw).hexdigest() == row["member_md5"]
    data = {"status": "EXTRACTED", "bytes": len(raw), "sha256": digest(raw),
            "authenticated_descriptor_md5_matches": True,
            "tabs": raw.count(b"\t"), "newlines": raw.count(b"\n"), "frames": frames}
    if target == "petlifetype.bin":
        assert data["sha256"] == TABLE_SHA
        data["direct_text_rows"] = classify_table(raw)
        if data["direct_text_rows"] is None:
            candidates = []
            for key in range(1, 256):
                converted = bytes(b if b in (10, 13) else b ^ key for b in raw)
                rows = classify_table(converted)
                if rows:
                    candidates.append({"key": key, "table": rows})
            data["single_byte_xor_candidates"] = candidates
    return data


def open_capture(report):
    base = "research/pets/PET-HIGH-FIRST-"
    existing = load_pin(base + "117-CN85-ZIP-DIRECTORY-R1.json", ZIP_INDEX_BLOB)["results"][0]
    paired = load_pin(base + "119-CN85-CAB-HDR-PAIR-R1.json", CAB_PAIR_BLOB)["results"][0]
    assert paired["cdx"] == existing["cdx"] and existing["replay_url"] == CAPTURE
    report.update(archive=paired["cdx"], prefix_limit=ZIP_PREFIX_LIMIT,
                  original_assets_published=False)
    members = {x["name"]: x for x in existing["entries"]}
    start, middle, end = (members[n]["local_header_offset"]
                          for n in ("data1.cab", "data1.hdr", "data2.cab"))
    pair = exact_range(start, end - 1, report)
    if pair is None:
        report["status"] = "CAB_HEADER_RANGE_UNAVAILABLE"
        return None
    assert digest(pair) == paired["attempts"][0]["range"]["response_sha256"]
    cabinet = zip_member.member(pair[:middle - start], members["data1.cab"])
    header = zip_member.member(pair[middle - start:], members["data1.hdr"])
    assert digest(cabinet) == CAB_HASH["data1.cab"] and digest(header) == CAB_HASH["data1.hdr"]
    report["authenticated_pair_sha256"] = digest(pair)
    return members, cabinet, header


def run():
    report = {"requests": [], "payloads": {}}
    source = open_capture(report)
    if source is None:
        return report
    members, _, header = source
    descriptor = cabinet_rows(header)
    assert len(descriptor["targets"]) == len(TARGETS)
    report["cabinet"] = descriptor
    assert all(x["volume"] == 2 and not x["link_flags"] and x["flags"] == 4
               for x in descriptor["targets"])
    tail = recover_cab_tail(members["data2.cab"], members["ISSetup.dll"]["local_header_offset"],
                            descriptor["targets"], report)
    for row in descriptor["targets"]:
        if row["name"] in tail:
            raw, frames = decode_member(tail[row["name"]], row)
            status = describe_payload(raw, row, frames)
        else:
            status = {"status": "CAB_TAIL_UNAVAILABLE"}
        report["payloads"][row["name"]] = status
    report["status"] = "AUTHENTICATED_CAB_DIRECTORY"
    return report


if __name__ == "__main__":
    print("CN85_PET_MEMBER_RESULT=" + json.dumps(run(), ensure_ascii=False, separators=(",", ":")),
          flush=True)
