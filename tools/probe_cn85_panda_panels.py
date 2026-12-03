"""Verify original period-article images without retaining or exporting them."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from io import BytesIO
import json
import sys
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from PIL import Image

from pet_cn85_vip_birth_comparison import GOVERNANCE_PINS, MARGINALS, MASTER, compare_candidate, pinned

SOURCES = {
    "PANDAS": "https://games.sina.com.cn/o/n/2012-02-09/1338581086.shtml",
}
IMAGES = {
    "PANDA_LI": ("PANDAS", "https://i1.sinaimg.cn/gm/2012/0209/U4512P115DT20120209132828.jpg"),
    "PANDA_DUO": ("PANDAS", "https://i1.sinaimg.cn/gm/2012/0209/U4512P115DT20120209132842.jpg"),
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


def compare_panda_panels(governance):
    inputs = {path: pinned(governance / path, blob) for path, blob in GOVERNANCE_PINS.items()}
    master = {row["template_id"]: row for row in json.loads(inputs[MASTER])["pet_flag_1_field_projections"]}
    marginal = {row["template_id"]: row for row in json.loads(inputs[MARGINALS])["rows"]}
    sys.path.insert(0, str(governance.resolve()))
    from tools.stoneage_pet_growth_model import project_pet_birth
    from tools.stoneage_pet_detail30_base_panel import project_pet_source_base_panel
    from tools.stoneage_pet_high_first_tw75_conditional_ranges import BIRTH_ROLLS
    panels = ((108, "胖達利", (48, 10, 9, 7)), (115, "胖達多", (49, 10, 8, 7)))
    assert len(BIRTH_ROLLS) == 286
    comparisons = {}
    for template, label, target in panels:
        row = master[template]
        assert row["name"] == label
        comparisons[str(template)] = compare_candidate(
            row, target, marginal[template], project_pet_birth, project_pet_source_base_panel, BIRTH_ROLLS)
    return comparisons


if __name__ == "__main__":
    with ThreadPoolExecutor(max_workers=6) as io:
        sources = io.map(verify_source, SOURCES.items())
        images = io.map(verify_image, IMAGES.items())
        data = {"articles": dict(sources), "images": dict(images)}
    data["comparison"] = compare_panda_panels(Path(sys.argv[1]))
    print("CN85_PANDA_CHECK=" + json.dumps(data, separators=(",", ":")), flush=True)
