"""One bounded alternate archive capture and two source-linked shop index checks."""
from concurrent.futures import ThreadPoolExecutor
import json
import re
import struct
import subprocess
from tempfile import TemporaryDirectory
import zlib
from pathlib import Path
import urllib.parse
import urllib.request

import probe_cn85_pet_members as archive
import probe_cn85_pet_table_reader as source
import trace_cn85_pet_reader as trace

ORIGINAL_CAPTURE = archive.CAPTURE
INDEX = {"sa_85_free.exe": 0x425FC0, "sa_25_payment.exe": 0x41D070}
EARLIER_CAPTURE = "https://web.archive.org/web/20120113130058id_/http://download1.cinsgame.com/StoneAge.zip"
PUBLISHED_SHOP = "http://vip.yzz.cn/product/list.php?catid=85"
PUBLISHED_DRAW = "http://vip.cins.cn/product/activity.php"
ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "evidence"
SHOP_DIGEST = "3f5cd0476188d0a7d9098b31673de218ebf562d8a289690ca6ec792b928368fb"


def availability(url):
    endpoint = "https://archive.org/wayback/available?" + urllib.parse.urlencode(
        {"url": url, "timestamp": "20110302"}
    )
    try:
        with urllib.request.urlopen(endpoint, timeout=15) as response:
            raw = response.read(32769)
            status = response.status
        assert len(raw) <= 32768
        return {"input": url, "endpoint": endpoint, "status": status,
                "sha256": archive.digest(raw), "snapshots": json.loads(raw)["archived_snapshots"]}
    except (OSError, ValueError, KeyError) as exc:
        return {"input": url, "endpoint": endpoint, "error": f"{type(exc).__name__}: {exc}"[:160]}


def inspect_tables(decoded):
    campaign = archive.load_pin(DATA / "source-screen/CN85-2011-vip-points-shop-panels.json",
                                "ed4cad533dabd11face900f012d2f3154c0554be")
    targets = {row["name"] for row in campaign["transcribed_shop_listings"]}
    titles = {row["title"] for row in campaign["transcribed_shop_listings"]}
    key = source.key_from_client("sa_85_free.exe", decoded["sa_85_free.exe"])
    report = {"shop_name_hits": [], "shop_exact_package_titles": [], "tables": {}}
    results = {"shopsellitems.bin": (b",", 9), "activities.bin": (b"\t", 11), "quest.bin": (b"\t", 13)}
    for filename, (delimiter, width) in results.items():
        data = source.decode_lines(decoded[filename], key)
        widths = {}
        for number, line in enumerate(data.split(b"\n"), 1):
            if not line.strip() or line.startswith(b"#"):
                continue
            cells = line.split(delimiter)
            widths[len(cells)] = widths.get(len(cells), 0) + 1
            if filename != "shopsellitems.bin" or len(cells) != width:
                continue
            title = cells[2].decode("gb18030").strip()
            if title in titles:
                report["shop_exact_package_titles"].append({"line": number, "title": title,
                    "numeric_source_fields": {str(i + 1): int(cells[i]) for i in (0, 1, 3, 4, 5, 6, 7)
                                              if cells[i].strip().lstrip(b"+-").isdigit()},
                    "line_sha256": archive.digest(line)})
            if title in targets:
                report["shop_name_hits"].append({"line": number, "title": title,
                                                 "line_sha256": archive.digest(line)})
        report["tables"][filename] = {"decoded_sha256": archive.digest(data), "widths": widths}
    return report


def code_rows(name, exe):
    with TemporaryDirectory() as folder:
        target = Path(folder) / name
        target.write_bytes(exe)
        output = subprocess.run(["objdump", "-d", "-Mintel", "--no-show-raw-insn", str(target)],
                                stdout=subprocess.PIPE, check=True, text=True, timeout=25).stdout
    return [(int(a, 16), op, text.split(" #", 1)[0].strip())
            for a, op, text in trace.INSTRUCTION.findall(output)]


def shop_tail(name, exe):
    parser = INDEX[name]
    code = code_rows(name, exe)
    tail = [row for row in code if parser + 0x1CD <= row[0] < parser + 0x213]
    globals_seen = sorted({int(value, 16) for _, _, args in tail for value in trace.ABSOLUTE.findall(args)
                           if 0x500000 <= int(value, 16) <= 0x1FFFFFF})
    consumers = {}
    for symbol in globals_seen:
        needle = re.compile(r"\b0x" + f"{symbol:x}" + r"\b")
        matching = []
        for i, (address, op, args) in enumerate(code):
            if op in ("mov", "lea", "push", "cmp") and needle.search(args):
                if len(matching) < 12:
                    matching.append({"ref": hex(address), "subsequent": [
                        [hex(va), item, arg] for va, item, arg in code[i:i + 8]]})
        consumers[hex(symbol)] = matching
    return {"parser": hex(parser), "tail": [[hex(a), op, text] for a, op, text in tail],
            "global_operand_references": consumers}


def anchored_table_spans(native, rows, report):
    replay = native["native_conversion"]["replay"]
    start = 1338383362
    end = 1342577665
    span = next(item for item in replay["requests"] if item["start"] == start and item["end"] == end)
    raw = None
    report["new_tail_requests"] = []
    for capture in (ORIGINAL_CAPTURE, EARLIER_CAPTURE):
        item, raw = archive.zip_index.read_range(capture, start, end)
        report["new_tail_requests"].append({"capture": capture, **item})
        if raw is not None:
            assert item["response_sha256"] == span["response_sha256"]
            break
    if raw is None:
        return {}
    slices = []
    for anchor in replay["archive_restarts"]:
        cursor = anchor["archive_length_word_offset"] - start
        origin = anchor["cabinet_offset"]
        declared_size, inverse = struct.unpack_from("<HH", raw, cursor)
        assert declared_size ^ inverse == 0xFFFF and declared_size > 0
        assert min(row["offset"] for row in rows) - origin > 32768
        required = max(source.member_end(row) for row in rows) - origin
        parser = zlib.decompressobj(-15, zdict=bytes(32768))
        parser.decompress(b"\0")
        data = parser.decompress(raw[cursor:], max_length=required)
        if len(data) != required:
            report["partial_anchor_result"] = "AUTHENTICATED_4M_WINDOW_INSUFFICIENT"
            return {}
        slices.append({row["name"]: data[row["offset"] - origin:source.member_end(row) - origin]
                       for row in rows})
    assert len(slices) == 2 and slices[0] == slices[1]
    report["partial_anchor_result"] = "TWO_PINNED_ANCHORS_AGREE_IN_ONE_4M_WINDOW"
    return slices[0]


LOOKUPS = {
    "sa_85_free.exe": {"insert": (0x425D60, 0xB0), "finder": (0x4263C0, 0x90),
                       "lookup_wrapper": (0x4264C0, 0x18), "second_insert": (0x426388, 0x31)},
    "sa_25_payment.exe": {"insert": (0x41CE10, 0xB0), "finder": (0x41D470, 0x90),
                         "lookup_wrapper": (0x41D570, 0x18), "second_insert": (0x41D438, 0x31)},
}


def key_consumers(name, exe):
    all_rows = code_rows(name, exe)
    windows = {}
    for role, (start, length) in LOOKUPS[name].items():
        rows = [(hex(va), op, args) for va, op, args in all_rows
                if start <= va < start + length and op != "int3"]
        windows[role] = rows
    wrapper = hex(LOOKUPS[name]["lookup_wrapper"][0])
    direct = []
    for i, (va, op, args) in enumerate(all_rows):
        if op == "call" and args == wrapper and len(direct) < 10:
            direct.append({"address": hex(va), "nearby": [(hex(p), q, t)
                          for p, q, t in all_rows[max(0, i - 4):i + 10]]})
    return {"windows": windows, "wrapper_direct_calls": direct}


def alternate():
    root = DATA / "asset-comparison"
    native = archive.load_pin(root / "CN85-petlifetype-native-labels.json",
                              "38b97556cd88d6b4577095dcbe056766fc23a991")
    table_receipt = archive.load_pin(root / "CN85-authenticated-installer-member-replay.json",
                                     "7f53caa8dc1463e797d4fe768d737a7c8094d3d5")
    directory = archive.load_pin("research/pets/PET-HIGH-FIRST-117-CN85-ZIP-DIRECTORY-R1.json",
                                 archive.ZIP_INDEX_BLOB)["results"][0]
    members = {r["name"]: r for r in directory["entries"]}
    descriptor = native["archive_recovery"]["executable_descriptors"]
    programs = [source.physical_program(descriptor, name) for name in source.PROGRAMS]
    expected = {(row["start"], row["end"]): row["response_sha256"]
                for row in native["native_conversion"]["replay"]["requests"]}
    report = {"capture": EARLIER_CAPTURE, "requests": [], "range_attempt_limit": 1}
    archive.CAPTURE = EARLIER_CAPTURE
    prefix = archive.cab_prefix(members["data2.cab"], max(source.member_end(r) for r in programs), report)
    for row in report["requests"]:
        if row["result"] == "EXACT_RANGE":
            assert expected[(row["start"], row["end"])] == row["response_sha256"]
    if prefix is None:
        report["result"] = "NO_VERIFIED_ALTERNATE_PREFIX"
        return report
    decoded = {}
    for row in programs:
        data, _ = source.extract(row, prefix[row["offset"]:source.member_end(row)])
        decoded[row["name"]] = data
    report["verified_programs"] = {k: archive.digest(v) for k, v in decoded.items()}
    report["index_tail"] = {k: shop_tail(k, v) for k, v in decoded.items()}
    print("CN85_NATIVE_INDEX=" + json.dumps(report["index_tail"], ensure_ascii=True, separators=(",", ":")), flush=True)
    report["consumers"] = {k: key_consumers(k, v) for k, v in decoded.items()}
    report["result"] = "VERIFIED_PROGRAMS_AND_SHOP_KEY_CONSUMERS"
    return report


def run():
    return {"carrier": alternate(), "original_assets_published": False}


if __name__ == "__main__":
    print("CN85_ALTERNATE_SHOP=" + json.dumps(run(), ensure_ascii=True, separators=(",", ":")), flush=True)
