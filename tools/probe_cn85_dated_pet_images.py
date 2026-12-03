"""Verify original period-article images without retaining or exporting them."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from io import BytesIO
import json
from pathlib import PurePosixPath
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from PIL import Image

SOURCES = {
    "SNAKES": "https://games.sina.com.cn/o/n/2012-02-15/1217583223.shtml",
    "WATER": "https://games.sina.com.cn/o/n/2011-02-28/1320478055.shtml",
}
IMAGES = {
    "ANGEL": ("SNAKES", "https://i0.sinaimg.cn/gm/2012/0215/U7232P115DT20120215121618.jpg"),
    "BAT": ("SNAKES", "https://i2.sinaimg.cn/gm/2012/0215/U7232P115DT20120215121607.jpg"),
    "WATER_STATUS": ("WATER", "https://i2.sinaimg.cn/gm/2011/0228/U4512P115DT20110228131945.jpg"),
    "WATER_BATTLE": ("WATER", "https://i1.sinaimg.cn/gm/2011/0228/U4512P115DT20110228131957.jpg"),
}


def read(url, size_limit):
    request = Request(url, headers={"User-Agent": "Mozilla/5.0", "Accept-Encoding": "identity"})
    with urlopen(request, timeout=22) as response:
        raw = response.read(size_limit + 1)
        if response.status != 200 or response.url != url or len(raw) > size_limit:
            raise ValueError("unexpected source bounds")
        receipt = {"url": url, "status": response.status, "bytes": len(raw),
                   "sha256": sha256(raw).hexdigest(), "mime": response.headers.get_content_type()}
    return raw, receipt


def verify_source(item):
    source_id, url = item
    try:
        raw, receipt = read(url, 2 * 1024 * 1024)
        image_refs = [image_id for image_id, (owner, link) in IMAGES.items()
                      if owner == source_id and PurePosixPath(urlsplit(link).path).name.encode() in raw]
        return source_id, {**receipt, "image_filenames_found": image_refs}
    except (OSError, ValueError) as error:
        return source_id, {"url": url, "error": str(error)}


def verify_image(item):
    image_id, (source_id, url) = item
    try:
        raw, receipt = read(url, 1024 * 1024)
        if receipt["mime"] != "image/jpeg":
            raise ValueError("expected original JPEG content type")
        with Image.open(BytesIO(raw)) as picture:
            if picture.format != "JPEG" or picture.size != (550, 413) or picture.mode != "RGB":
                raise ValueError("unexpected image dimensions or format")
            picture.verify()
        with Image.open(BytesIO(raw)) as picture:
            picture.load()
            pixels = picture.tobytes()
        return image_id, {**receipt, "source_id": source_id, "width": 550, "height": 413,
                          "pixel_sha256": sha256(pixels).hexdigest(), "pixel_mode": "RGB"}
    except (OSError, ValueError) as error:
        return image_id, {"url": url, "source_id": source_id, "error": str(error)}


if __name__ == "__main__":
    with ThreadPoolExecutor(max_workers=6) as io:
        sources = io.map(verify_source, SOURCES.items())
        images = io.map(verify_image, IMAGES.items())
        data = {"articles": dict(sources), "images": dict(images)}
    print("CN85_PERIOD_IMAGE_CHECK=" + json.dumps(data, separators=(",", ":")), flush=True)
