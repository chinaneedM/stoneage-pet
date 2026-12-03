"""One bounded alternate archive capture and two source-linked shop index checks."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import urllib.parse
import urllib.request

import probe_cn85_pet_members as archive
import probe_cn85_pet_table_reader as source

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
    table_rows = table_receipt["members"]
    tail = archive.recover_cab_tail(members["data2.cab"], members["ISSetup.dll"]["local_header_offset"],
                                   table_rows, report, prefix=prefix)
    for row in report["requests"]:
        if row["result"] == "EXACT_RANGE":
            assert expected[(row["start"], row["end"])] == row["response_sha256"]
    if set(tail) != {row["name"] for row in table_rows}:
        report["result"] = "VERIFIED_EXES_TABLE_TAIL_INCOMPLETE"
        return report
    for row in table_rows:
        decoded[row["name"]], _ = source.extract(row, tail[row["name"]])
    assert archive.digest(decoded["shopsellitems.bin"]) == SHOP_DIGEST
    report["analysis"] = inspect_tables(decoded)
    report["result"] = "VERIFIED_ALTERNATE_CAPTURE_SPANS"
    return report


def run():
    with ThreadPoolExecutor(max_workers=3) as pool:
        portals = [pool.submit(availability, url) for url in (PUBLISHED_SHOP, PUBLISHED_DRAW)]
        carrier = pool.submit(alternate)
        return {"linked_portals": [future.result() for future in portals], "carrier": carrier.result(),
                "original_assets_published": False}


if __name__ == "__main__":
    print("CN85_ALTERNATE_SHOP=" + json.dumps(run(), ensure_ascii=True, separators=(",", ":")), flush=True)
