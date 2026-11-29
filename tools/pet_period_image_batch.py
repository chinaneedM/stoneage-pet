#!/usr/bin/env python3
"""Bounded JPEG response receipt. No image payload is persisted."""
import argparse
import concurrent.futures
import hashlib
import io
import json
import re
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

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("batch", nargs="?")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        self_test()
    if not args.batch:
        return
    path = Path(args.batch)
    if not re.fullmatch(r"evidence/image-batches/[a-z0-9-]+\.json",path.as_posix()):
        raise ValueError("invalid batch path")
    rows = validate_batch(json.loads(path.read_text(encoding="utf-8")))
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(probe,rows))
    print("PERIOD_IMAGE_DECODE_RECEIPT="+json.dumps({"batch":path.as_posix(),
          "pillow_version":pillow_version,"rows":results,
          "success":sum(r["result"]!="FAILED" for r in results),
          "payload_persisted":False},ensure_ascii=True,separators=(",",":")))
    if any(r["mode"]=="DECODE_UPGRADE" and r["result"]=="FAILED" for r in results):
        raise SystemExit("accepted byte receipt upgrade failed")

if __name__ == "__main__":
    main()
