#!/usr/bin/env python3
"""Bounded JPEG response receipt. No image payload is persisted."""
import argparse
import concurrent.futures
import hashlib
import io
import json
import re
import subprocess
import urllib.parse
import urllib.request
import warnings
from pathlib import Path

from PIL import Image, ImageFile, __version__ as pillow_version

LIMIT = 2 * 1024 * 1024
MAX_PIXELS = 4_000_000
MAX_BATCH = 32
Image.MAX_IMAGE_PIXELS = MAX_PIXELS
ImageFile.LOAD_TRUNCATED_IMAGES = False
warnings.simplefilter("error", Image.DecompressionBombWarning)
URL_PATTERN = re.compile(r"https://i[0-3]\.sinaimg\.cn/gm/\d{4}/\d{4}/[A-Za-z0-9_]+\.jpg")

def allowed(url):
    return isinstance(url, str) and URL_PATTERN.fullmatch(url) is not None

class RestrictedRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not allowed(newurl):
            raise ValueError("redirect outside allowlist")
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def validate_batch(doc):
    if doc.get("schema") != "stoneage.pet.period_image_batch.r1":
        raise ValueError("unknown schema")
    rows = doc["rows"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_BATCH:
        raise ValueError("batch size")
    seen = set()
    for r in rows:
        if not allowed(r["url"]) or r["url"] in seen:
            raise ValueError("unapproved or duplicate URL")
        seen.add(r["url"])
        expected = r.get("expected_sha256")
        if r["mode"] == "DECODE_UPGRADE":
            if not isinstance(expected, str) or not re.fullmatch("[0-9a-f]{64}", expected):
                raise ValueError("upgrade requires accepted digest")
        elif r["mode"] != "NEW_BYTE_RECEIPT" or expected is not None:
            raise ValueError("invalid mode or digest")
        src = r["source"]
        if not re.fullmatch("[0-9a-f]{40}", src["blob"]) or not src["pointer"] or not r["name"]:
            raise ValueError("missing provenance")
    return rows

def decode(data, expected=None):
    if not 1 <= len(data) <= LIMIT or not data.startswith(b"\xff\xd8") or not data.endswith(b"\xff\xd9"):
        raise ValueError("JPEG boundary or size")
    sha = hashlib.sha256(data).hexdigest()
    if expected is not None and sha != expected:
        raise ValueError("accepted SHA256 mismatch")
    with Image.open(io.BytesIO(data)) as im:
        if im.format != "JPEG" or not 1 <= im.width * im.height <= MAX_PIXELS:
            raise ValueError("format or pixel limit")
        size = im.size
        im.verify()
    with Image.open(io.BytesIO(data)) as im:
        im.load()
        if im.size != size:
            raise ValueError("size changed during decode")
        rgb = im.convert("RGB")
        pixels = rgb.tobytes()
        if len(pixels) != 3 * size[0] * size[1]:
            raise ValueError("decoded pixel count")
    return {"bytes":len(data),"sha256":sha,"width":size[0],"height":size[1],
            "pixel_mode":"RGB","pixel_sha256":hashlib.sha256(pixels).hexdigest(),
            "decoded_bytes":len(pixels)}

def probe(row):
    try:
        req = urllib.request.Request(row["url"], headers={"User-Agent":"Mozilla/5.0",
               "Referer":"https://games.sina.com.cn/","Accept":"image/jpeg"})
        opener = urllib.request.build_opener(RestrictedRedirect())
        with opener.open(req, timeout=15) as response:
            data = response.read(LIMIT+1)
            if response.status != 200 or not allowed(response.url):
                raise ValueError("unexpected response")
            length = response.headers.get("Content-Length")
            if length is not None and int(length) != len(data):
                raise ValueError("length mismatch")
            result = decode(data, row.get("expected_sha256"))
            return {**row,**result,"final_url":response.url,"status":200,
                    "content_type":response.headers.get("Content-Type"),
                    "result":"JPEG_FULL_DECODE_AND_HASH_VERIFIED"}
    except Exception as e:
        return {**row,"result":"FAILED","error_type":type(e).__name__,"error":str(e)[:300]}

def self_test():
    buf = io.BytesIO()
    Image.new("RGB",(8,8),(10,20,30)).save(buf,format="JPEG")
    raw = buf.getvalue()
    result = decode(raw)
    assert result["decoded_bytes"] == 192
    assert decode(raw, result["sha256"]) == result
    for bad, expected in [(raw[:-2],None),(raw,"0"*64),(b"not jpeg",None)]:
        try:
            decode(bad,expected)
        except ValueError:
            pass
        else:
            raise AssertionError("bad image accepted")
    assert not allowed("https://i0.sinaimg.cn.evil.example/gm/2010/1222/test.jpg")
    print("OFFLINE_SELF_TEST=PASS")


RECEIPT_SCHEMAS = {
    "stoneage.pet.period_image_byte_probe.r1": "JPEG_HEADER_BOUNDARY_AND_HASH_VERIFIED",
    "stoneage.pet.period_image_decode_receipt.r1": "JPEG_FULL_DECODE_AND_HASH_VERIFIED",
}

def git(*args):
    return subprocess.check_output(["git", *args], text=True, encoding="utf-8")

def accepted_registry(ref):
    # Only the accepted base is authoritative, never a receipt introduced by this PR.
    commit = git("rev-parse", "--verify", ref + "^{commit}").strip()
    by_url = {}
    for path in git("ls-tree", "-r", "--name-only", commit, "--",
                    "evidence/asset-comparison/").splitlines():
        if not path.endswith(".json"):
            continue
        doc = json.loads(git("show", commit + ":" + path))
        required = RECEIPT_SCHEMAS.get(doc.get("schema"))
        if required is None:
            continue
        for row in doc["rows"]:
            if row["result"] == "FAILED":
                continue
            if row["result"] != required or row.get("status") != 200:
                raise ValueError("invalid accepted image receipt: " + path)
            url, sha = row["url"], row["sha256"]
            pixel = row.get("pixel_sha256")
            if not allowed(url) or not re.fullmatch("[0-9a-f]{64}", sha):
                raise ValueError("invalid accepted URL or digest")
            if required == "JPEG_FULL_DECODE_AND_HASH_VERIFIED":
                if not isinstance(pixel, str) or not re.fullmatch("[0-9a-f]{64}", pixel):
                    raise ValueError("missing accepted pixel digest")
                if row["decoded_bytes"] != 3 * row["width"] * row["height"]:
                    raise ValueError("invalid accepted pixel count")
            else:
                pixel = None
            prior = by_url.get(url)
            if prior and prior["sha256"] != sha:
                raise ValueError("accepted URL hash conflict: " + url)
            if prior and prior["pixel_sha256"] and pixel and prior["pixel_sha256"] != pixel:
                raise ValueError("accepted pixel hash conflict: " + url)
            by_url[url] = {"sha256": sha, "pixel_sha256": pixel or
                           (prior["pixel_sha256"] if prior else None)}
    return by_url

def preflight(rows, registry, seen):
    for r in rows:
        url = r["url"]
        if url in seen:
            raise ValueError("duplicate URL across proposed batches: " + url)
        seen.add(url)
        known = registry.get(url)
        if r["mode"] == "NEW_BYTE_RECEIPT":
            if known:
                raise ValueError("already accepted URL: " + url)
        elif not known or known["sha256"] != r["expected_sha256"]:
            raise ValueError("upgrade digest not in accepted registry: " + url)
        elif known["pixel_sha256"] is not None:
            raise ValueError("already fully decoded URL: " + url)

def annotate_content_aliases(results, registry):
    # New URL may only be identified as duplicate content after the response arrives.
    raw = {}
    pixels = {}
    for url, row in sorted(registry.items()):
        raw.setdefault(row["sha256"], url)
        if row["pixel_sha256"]:
            pixels.setdefault(row["pixel_sha256"], url)
    for row in results:
        if row["result"] == "FAILED":
            continue
        url = row["url"]
        old_raw = raw.get(row["sha256"])
        old_pixels = pixels.get(row["pixel_sha256"])
        row["raw_alias_of"] = old_raw if old_raw != url else None
        row["pixel_alias_of"] = old_pixels if old_pixels != url else None
        row["unique_new_raw_payload"] = old_raw is None
        raw.setdefault(row["sha256"], url)
        pixels.setdefault(row["pixel_sha256"], url)

def registry_self_test(registry):
    # Replay actual completed manifest offline. It must be blocked before probe().
    existing = Path("evidence/image-batches/cn2010-and-decode-upgrade-r1.json")
    old = validate_batch(json.loads(existing.read_text(encoding="utf-8")))
    assert len(old) == 14
    assert all(registry.get(r["url"], {}).get("pixel_sha256") for r in old)
    for row in old:
        try:
            preflight([row], registry, set())
        except ValueError as e:
            assert "already" in str(e)
        else:
            raise AssertionError("completed batch row accepted again")
    # Synthetic legal upgrade, mismatched digest, and cross-batch duplicate.
    url = old[0]["url"]
    sha = registry[url]["sha256"]
    partial = {url: {"sha256": sha, "pixel_sha256": None}}
    upgrade = {**old[0], "mode": "DECODE_UPGRADE", "expected_sha256": sha}
    preflight([upgrade], partial, set())
    for rows, reg, seen in [([upgrade], {}, set()),
                            ([{**upgrade, "expected_sha256": "0"*64}], partial, set()),
                            ([upgrade], partial, {url})]:
        try:
            preflight(rows, reg, seen)
        except ValueError:
            pass
        else:
            raise AssertionError("bad preflight accepted")
    # Simulate different URL returning existing bytes; no unique payload increment.
    alias = {"url": old[1]["url"]+"-test", "result": "JPEG_FULL_DECODE_AND_HASH_VERIFIED",
             "sha256": sha, "pixel_sha256": registry[url]["pixel_sha256"]}
    annotate_content_aliases([alias], registry)
    assert alias["raw_alias_of"] and alias["pixel_alias_of"] and not alias["unique_new_raw_payload"]
    print("REGISTRY_SELF_TEST=PASS accepted_urls=%d fully_decoded=%d blocked_completed_rows=%d network_requests=0" %
          (len(registry), sum(bool(r["pixel_sha256"]) for r in registry.values()), len(old)))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("batches", nargs="*")
    ap.add_argument("--base", default="HEAD")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--registry-self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        self_test()
    registry = accepted_registry(args.base)
    if args.registry_self_test:
        registry_self_test(registry)
    seen = set()
    planned = []
    for batch in args.batches:
        path = Path(batch)
        if not re.fullmatch(r"evidence/image-batches/[a-z0-9-]+\.json",path.as_posix()):
            raise ValueError("invalid batch path")
        rows = validate_batch(json.loads(path.read_text(encoding="utf-8")))
        preflight(rows, registry, seen)
        planned.append((path, rows))
    # Entire requested batch set must pass preflight before any network access.
    for path, rows in planned:
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(probe,rows))
        annotate_content_aliases(results, registry)
        for r in results:
            if r["result"] != "FAILED":
                registry[r["url"]] = {"sha256":r["sha256"], "pixel_sha256":r["pixel_sha256"]}
        print("PERIOD_IMAGE_DECODE_RECEIPT="+json.dumps({"batch":path.as_posix(),
              "pillow_version":pillow_version,"rows":results,
              "success":sum(r["result"]!="FAILED" for r in results),
              "unique_new_raw_payloads":sum(r.get("unique_new_raw_payload",False) for r in results),
              "payload_persisted":False},ensure_ascii=True,separators=(",",":")))
        if any(r["mode"]=="DECODE_UPGRADE" and r["result"]=="FAILED" for r in results):
            raise SystemExit("accepted byte receipt upgrade failed")

if __name__ == "__main__":
    main()
