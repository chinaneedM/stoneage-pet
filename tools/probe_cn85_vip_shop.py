"""Read selected public period pages and audit a checksum-bound client code prefix."""
import concurrent.futures
import hashlib
import json
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from pathlib import Path
from tempfile import TemporaryDirectory

import probe_cn85_pet_members as archive
import probe_cn85_pet_table_reader as source
import trace_cn85_pet_reader as trace

SINA = "https://tech.sina.com.cn/e/2011-02-21/13521661371.shtml"
YZZ = "https://news.yzz.cn/internalnews/2011,271302.shtml"
ORIGINAL = "http://vip.cins.cn/product/list.php?catid=85"
CDX_AVAILABILITY = "https://archive.org/wayback/available?" + urllib.parse.urlencode(
    {"url": ORIGINAL, "timestamp": "20110302"}
)
NAMES = ("奈坎特", "奈宇罗", "阔米尔", "怀沃夫", "阔尔达", "怀肯沃", "巴雅", "巴特", "维奇", "维特")
INDEX = {"sa_85_free.exe": 0x425FC0, "sa_25_payment.exe": 0x41D070}
MAX_HTML = 512 * 1024


class Links(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.hrefs = []

    def handle_starttag(self, tag, attributes):
        if tag == "a":
            self.hrefs.extend(value for attribute, value in attributes if attribute == "href" and value)


def bounded_get(url):
    request = urllib.request.Request(url, headers={"User-Agent": "stoneage-rebuild-history/1.0"})
    try:
        with urllib.request.urlopen(request, timeout=18) as response:
            data = response.read(MAX_HTML + 1)
            status = response.status
            resolved = response.geturl()
        if len(data) > MAX_HTML:
            return {"url": url, "result": "BODY_LIMIT", "status": status}, None
        return {"url": url, "resolved": resolved, "status": status, "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest()}, data
    except (OSError, ValueError) as error:
        return {"url": url, "result": type(error).__name__, "http_status": getattr(error, "code", None),
                "message": str(error)[:160]}, None


def period_page(url):
    info, data = bounded_get(url)
    if data is None:
        return info
    options = [(encoding, data.decode(encoding, errors="replace")) for encoding in ("utf-8", "gb18030")]
    encoding, html = max(options, key=lambda item: sum(name in item[1] for name in NAMES))
    parser = Links()
    parser.feed(html)
    official_links = set()
    for link in parser.hrefs:
        resolved = urllib.parse.urljoin(info["resolved"], link)
        target = urllib.parse.urlparse(resolved)
        if target.hostname in ("vip.cins.cn", "vip.yzz.cn") and target.path.startswith("/product/"):
            official_links.add(resolved)
    info["display_encoding"] = encoding
    info["source_names_found"] = [name for name in NAMES if name in html]
    info["category_locator_found"] = ORIGINAL in html
    info["storefront_product_links"] = sorted(official_links)
    return info


def category_archive():
    info, data = bounded_get(CDX_AVAILABILITY)
    if data is not None:
        try:
            found = json.loads(data)["archived_snapshots"]
            info["archived_snapshots"] = found
        except (KeyError, ValueError):
            info["result"] = "UNPARSED_AVAILABILITY_RESPONSE"
    return info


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


def verified_prefix():
    report = {"requests": [], "range_attempt_limit": 1}
    stored = Path(__file__).resolve().parents[1] / "evidence" / "asset-comparison"
    reader = archive.load_pin(stored / "CN85-petlifetype-native-labels.json",
                              "38b97556cd88d6b4577095dcbe056766fc23a991")
    captured = archive.load_pin("research/pets/PET-HIGH-FIRST-117-CN85-ZIP-DIRECTORY-R1.json",
                                archive.ZIP_INDEX_BLOB)["results"][0]
    assert captured["cdx"] == reader["archive_recovery"]["capture"]
    assert captured["replay_url"] == archive.CAPTURE
    member = next(row for row in captured["entries"] if row["name"] == "data2.cab")
    rows = [source.physical_program(reader["archive_recovery"]["executable_descriptors"], name)
            for name in source.PROGRAMS]
    cutoff = max(source.member_end(row) for row in rows)
    content = archive.cab_prefix(member, cutoff, report)
    if content is None:
        report["result"] = "NO_USABLE_ARCHIVE_PREFIX"
        return report
    assert bytes(content[:4]) == b"ISc("
    assert len(report["requests"]) == 1
    actual = report["requests"][0]
    pinned = next(row for row in reader["native_conversion"]["replay"]["requests"]
                  if (row["start"], row["end"]) == (actual["start"], actual["end"]))
    assert actual["response_sha256"] == pinned["response_sha256"]
    report["programs"] = {}
    for row in rows:
        name = row["name"]
        exe, frames = source.extract(row, content[row["offset"]:source.member_end(row)])
        report["programs"][name] = {"sha256": archive.digest(exe), "cab_frames": frames,
                                    "code": shop_tail(name, exe)}
    report["result"] = "VERIFIED_EXECUTABLES"
    return report


def run():
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        earlier = pool.submit(period_page, SINA)
        later = pool.submit(period_page, YZZ)
        category = pool.submit(category_archive)
        prefix = pool.submit(verified_prefix)
        return {"february_article": earlier.result(), "march_article": later.result(),
                "category_archive": category.result(), "native_prefix": prefix.result()}


if __name__ == "__main__":
    print("CN85_VIP_PROBE=" + json.dumps(run(), ensure_ascii=True, separators=(",", ":")), flush=True)
