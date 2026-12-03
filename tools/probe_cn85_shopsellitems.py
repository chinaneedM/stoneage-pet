"""Inspect a bounded, checksum-verified original CN85 shop reader and its input."""
import json
import re
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import probe_cn85_pet_members as archive
import probe_cn85_pet_table_reader as source
import trace_cn85_pet_reader as trace


SHOP_TABLE = "shopsellitems.bin"
SHOP_SHA256 = "3f5cd0476188d0a7d9098b31673de218ebf562d8a289690ca6ec792b928368fb"
ENTRY_POINTS = {
    "sa_85_free.exe": {"loader": 0x4242A0, "index": 0x425FC0, "dispatch": 0x40D986},
    "sa_25_payment.exe": {"loader": 0x41B350, "index": 0x41D070, "dispatch": 0x40AF06},
}
PRINTABLE_ASCII_FORMAT = re.compile(rb"[%0-9sdixc.,;:| \\rnt+-]+")
INTEGER = re.compile(rb"[+-]?[0-9]{1,12}")


def shape(data):
    lines = data.split(b"\n")
    active = [line.rstrip(b"\r") for line in lines if line.strip() and not line.startswith(b"#")]
    variants = {}
    for sep in (b"\t", b"|", b",", b" ", b";"):
        fields = [line.split(sep) for line in active]
        variants[sep.hex()] = {
            "widths": dict(Counter(len(r) for r in fields)),
            "first_field_integer_rows": sum(bool(INTEGER.fullmatch(r[0].strip())) for r in fields),
        }
    try:
        data.decode("gb18030")
        valid_gb18030 = True
    except UnicodeDecodeError:
        valid_gb18030 = False
    return {
        "sha256": archive.digest(data),
        "bytes": len(data),
        "nul": data.count(b"\0"),
        "lf": data.count(b"\n"),
        "crlf": data.count(b"\r\n"),
        "hash_prefix_lines": sum(line.startswith(b"#") for line in lines),
        "nonblank_nonhash": len(active),
        "strict_gb18030": valid_gb18030,
        "delimiters": variants,
    }


def safe_literals(data, instructions):
    sections = trace.pe_sections(data)
    references = {}
    for _, op, args in instructions:
        if op not in {"push", "lea", "mov"}:
            continue
        for operand in trace.ABSOLUTE.findall(args):
            address = int(operand, 16)
            for va, start, size in sections:
                if not va <= address < va + size:
                    continue
                offset = start + address - va
                value = data[offset:min(offset + 64, start + size)].split(b"\0", 1)[0]
                if value and PRINTABLE_ASCII_FORMAT.fullmatch(value):
                    references[hex(address)] = value.decode("ascii")
    return references


def raw_trace(name, data):
    code = trace.disassemble(name, data)
    windows = {}
    for label, origin in ENTRY_POINTS[name].items():
        size = {"dispatch": 0x30, "loader": 0x19, "index": 0x220}[label]
        rows = [(va, op, args) for va, op, args in code if origin <= va < origin + size and op != "int3"]
        assert rows and rows[0][0] == origin
        windows[label] = {
            "entry": hex(origin),
            "instructions": [(hex(va), op, args) for va, op, args in rows],
            "format_literals": safe_literals(data, rows),
        }
    parser = ENTRY_POINTS[name]["index"]
    parser_tail = [row for row in code if parser + 0x1F0 <= row[0] < parser + 0x210 and row[1] == "call"]
    windows["parser_tail_targets"] = {hex(addr): {
        "target": args,
        "window": [(hex(va), op, text) for va, op, text in code
                   if int(args, 16) <= va < int(args, 16) + 0x78 and op != "int3"]
    } for addr, _, args in parser_tail if re.fullmatch(r"(?:0x)?[0-9a-f]+", args)}
    return windows



ALBUM_BLOB = "17a42f4de1d9e508b580c88de70bb012d7e03c9b"
ALBUM_PATH = "research/pets/PET-HIGH-FIRST-124-CN85-NATIVE-ALBUM-R1.json"
NUMERIC_COLUMNS = (1, 2, 4, 5, 6, 7, 8)


def read_columns(payload):
    rows = []
    for line_number, line in enumerate(payload.split(b"\n"), 1):
        active = line.split(b"#", 1)[0]
        if not active.strip():
            continue
        cells = active.split(b",")
        assert len(cells) == 9
        scalars = {}
        for column in NUMERIC_COLUMNS:
            value = cells[column - 1].strip()
            scalars[column] = int(value) if INTEGER.fullmatch(value) else None
        title_bytes = cells[2]
        parts = cells[8].split(b"|")
        rows.append((line_number, scalars, title_bytes.decode("gb18030"),
                     len(title_bytes), [len(part) for part in parts],
                     archive.digest(active)))
    return rows


def compare_album(rows, programs):
    by_name = {}
    for name in source.PROGRAMS:
        receipt = next(program for program in programs if program["program"] == name)
        assert receipt["source_sha256"] == source.PROGRAMS[name][1]
        by_name[name] = {}
        for entry in receipt["entries"]:
            label = entry.get("compiled_label")
            if label:
                by_name[name].setdefault(label, []).append(entry)
    assert by_name["sa_85_free.exe"] == by_name["sa_25_payment.exe"]
    album = by_name["sa_85_free.exe"]
    name_hits = []
    suffix_hits = []
    term_hits = Counter()
    suffixes = ("蛋", "宠", "幼崽", "兑换券", "兑换卡", "召唤券", "召唤卡", "礼包")
    for line_number, scalars, title, _, _, line_hash in rows:
        normalized = title.strip()
        for term in ("宠物", "宠蛋", "宠物蛋", "兑换", "坐骑"):
            if term in normalized:
                term_hits[term] += 1
        if normalized in album:
            name_hits.append((line_number, scalars, normalized, line_hash))
        for suffix in suffixes:
            if normalized.endswith(suffix) and normalized[:-len(suffix)] in album:
                suffix_hits.append((line_number, scalars, normalized[:-len(suffix)], line_hash, suffix))
    catalogue_fields = ("face", "ordinal", "slot")
    namespaces = {field: {entry[field] for entries in album.values() for entry in entries}
                  for field in catalogue_fields}
    numeric_overlap = {col: {kind: sum(values[col] in identifiers for _, values, *rest in rows)
                             for kind, identifiers in namespaces.items()} for col in NUMERIC_COLUMNS}
    return {
        "album_entries_per_build": sum(map(len, album.values())),
        "distinct_nonempty_labels_per_build": len(album),
        "same_raw_album_label_identity_set": True,
        "exact_display_title": [
            {"line": line, "column_values": values, "compiled_label": title, "line_sha256": line_hash,
             "album_candidates": [{field: e[field] for field in catalogue_fields} for e in album[title]]}
            for line, values, title, line_hash in name_hits
        ],
        "exact_album_stem_with_fixed_suffix": [
            {"line": line, "column_values": values, "compiled_label": stem, "suffix": suffix,
             "line_sha256": line_hash,
             "album_candidates": [{field: e[field] for field in catalogue_fields} for e in album[stem]]}
            for line, values, stem, line_hash, suffix in suffix_hits
        ],
        "title_marker_row_counts": term_hits,
        "numeric_overlap_counts_only": numeric_overlap,
    }


def column_summary(rows, album):
    summary = {}
    for col in NUMERIC_COLUMNS:
        values = [scalars[col] for _, scalars, *rest in rows if scalars[col] is not None]
        summary[col] = {"numeric_rows": len(values), "min": min(values, default=None), "max": max(values, default=None),
                        "distinct": len(set(values)),
                        "small_value_counts": dict(Counter(values)) if len(set(values)) <= 20 else {}}
    return {"rows": len(rows), "numeric_columns": summary,
            "string_3_max_bytes": max(row[3] for row in rows),
            "string_9_pipe_part_counts": Counter(len(row[4]) for row in rows),
            "string_9_max_part_bytes": max(max(row[4]) for row in rows),
            "album_candidate_screen": compare_album(rows, album)}


def segmented_replay(lo, hi, report):
    expected = report["exact_replay_digests"][f"{lo}:{hi}"]
    size = 1024 * 1024
    spans = [(start, min(start + size - 1, hi)) for start in range(lo, hi + 1, size)]

    def read(span):
        return archive.zip_index.read_range(archive.CAPTURE, *span)

    with ThreadPoolExecutor(max_workers=2) as pool:
        parts = list(pool.map(read, spans))
    report.setdefault("range_segments", []).extend(row for row, _ in parts)
    if any(data is None for _, data in parts):
        report["requests"].append({"start": lo, "end": hi, "result": "SEGMENT_UNAVAILABLE"})
        return None
    output = b"".join(data for _, data in parts)
    digest = archive.digest(output)
    assert len(output) == hi - lo + 1 and digest == expected
    report["requests"].append({"start": lo, "end": hi, "response_bytes": len(output),
                               "response_sha256": digest, "result": "EXACT_RANGE"})
    return output


def recover_from_verified_descriptors(report):
    # Earlier receipts authenticated the directory and every retained compressed span.
    evidence = Path(__file__).resolve().parents[1] / "evidence" / "asset-comparison"
    reader = archive.load_pin(evidence / "CN85-petlifetype-native-labels.json", "38b97556cd88d6b4577095dcbe056766fc23a991")
    installer = archive.load_pin(evidence / "CN85-authenticated-installer-member-replay.json", "7f53caa8dc1463e797d4fe768d737a7c8094d3d5")
    directory = archive.load_pin(
        "research/pets/PET-HIGH-FIRST-117-CN85-ZIP-DIRECTORY-R1.json", archive.ZIP_INDEX_BLOB
    )["results"][0]
    assert directory["replay_url"] == archive.CAPTURE
    assert directory["cdx"] == reader["archive_recovery"]["capture"]
    members = {entry["name"]: entry for entry in directory["entries"]}
    reference = reader["native_conversion"]["replay"]["requests"]
    exact_ranges = {(row["start"], row["end"]): row["response_sha256"]
                    for row in reference if row["result"] == "EXACT_RANGE"
                    and row["start"] >= members["data2.cab"]["local_header_offset"]}
    descriptors = reader["archive_recovery"]["executable_descriptors"]
    programs = [source.physical_program(descriptors, name) for name in source.PROGRAMS]
    report["pinned_member_descriptors"] = True
    report["exact_replay_digests"] = {f"{lo}:{hi}": digest for (lo, hi), digest in exact_ranges.items()}
    original_read_range = archive.exact_range
    archive.exact_range = segmented_replay
    try:
        decoded = source.recover_described_members(members, programs, installer["members"], report)
    finally:
        archive.exact_range = original_read_range
    good_ranges = [row for row in report["requests"] if row["result"] == "EXACT_RANGE"]
    assert all(exact_ranges[(row["start"], row["end"])] == row["response_sha256"] for row in good_ranges)
    if decoded:
        assert len(good_ranges) == len(exact_ranges) == 4
    return decoded


def run():
    report = {"requests": [], "range_attempt_limit": 3}
    recovered = recover_from_verified_descriptors(report)
    assert set(recovered) == set(source.PROGRAMS) | set(archive.TARGETS), report
    assert archive.digest(recovered[SHOP_TABLE]) == SHOP_SHA256
    report["table_shapes"] = {}
    key = source.key_from_client("sa_85_free.exe", recovered["sa_85_free.exe"])
    for name in (SHOP_TABLE, "activities.bin", "quest.bin"):
        raw = recovered[name]
        report["table_shapes"][name] = {"raw": shape(raw)}
        if b"\0" not in raw:
            report["table_shapes"][name]["pet_type_codec_probe"] = shape(source.decode_lines(raw, key))
    album_source = archive.load_pin(ALBUM_PATH, ALBUM_BLOB)["analysis"]["programs"]
    shop = source.decode_lines(recovered[SHOP_TABLE], key)
    report["shop_columns"] = column_summary(read_columns(shop), album_source)
    for label, data in [("SHAPE", report), *[(name, raw_trace(name, recovered[name])) for name in source.PROGRAMS]]:
        print("CN85_SHOP_" + label + "=" + json.dumps(data, ensure_ascii=True, separators=(",", ":")),
              flush=True)


if __name__ == "__main__":
    run()
