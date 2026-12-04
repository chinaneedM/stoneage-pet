"""Replay the HF46 catalogue portrait comparison with the pinned private inputs."""

import argparse
import hashlib
import io
import json
from pathlib import Path
from zipfile import ZipFile

from PIL import Image


ROOT = Path(__file__).resolve().parents[1]
RECEIPT = ROOT / "evidence/asset-comparison/HF46-jellyfish-portrait-acquisition-bridge-r1.json"
SOURCE_GALLERY = "R67-tw85-gallery.json"
PREVIEW_SOURCE = "TW85_ORIGINAL_RD_NEW_GRAY_PREVIEW"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def catalogue_grid(raw):
    with Image.open(io.BytesIO(raw)) as image:
        if (image.format, image.mode, image.size, image.n_frames) != ("GIF", "P", (95, 104), 1):
            raise ValueError("Expected a single indexed 95 × 104 GIF")
        return image.tobytes()


def native_grid(raw):
    with Image.open(io.BytesIO(raw)) as image:
        if image.mode != "L" or image.size != (96, 104):
            return None
        # The archived byte values are palette indices in bottom-to-top row order.
        # The web GIF stores the same indices, without the leftmost archive column.
        return image.transpose(Image.Transpose.FLIP_TOP_BOTTOM).crop((1, 0, 96, 104)).tobytes()


def compare_portraits(archive_path, catalogue_paths):
    source_grids = {number: catalogue_grid(path.read_bytes()) for number, path in catalogue_paths.items()}
    matches = {number: [] for number in source_grids}
    with ZipFile(archive_path) as archive:
        gallery_raw = archive.read(SOURCE_GALLERY)
        references = {}
        for row in json.loads(gallery_raw)["rows"]:
            for portrait in row["portraits"]:
                if portrait["source"] == PREVIEW_SOURCE:
                    references.setdefault(portrait["path"], set()).add((row["alias"], int(portrait["bitmap"])))

        eligible = 0
        for member, aliases in sorted(references.items()):
            raw = archive.read(member)
            grid = native_grid(raw)
            if grid is None:
                continue
            eligible += 1
            for number, source_grid in source_grids.items():
                if grid == source_grid:
                    matches[number].append({
                        "member": member,
                        "member_sha256": sha256(raw),
                        "index_grid_sha256": sha256(grid),
                        "positions_equal": len(grid),
                        "alias_bitmap_pairs": [list(pair) for pair in sorted(aliases)],
                    })
    return {
        "gallery_member": SOURCE_GALLERY,
        "gallery_member_sha256": sha256(gallery_raw),
        "unique_native_preview_members": len(references),
        "eligible_same_size_members": eligible,
        "unique_match_by_catalogue_number": {str(k): v for k, v in matches.items()},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("portrait_345", type=Path)
    parser.add_argument("portrait_346", type=Path)
    args = parser.parse_args()
    receipt = json.loads(RECEIPT.read_bytes())

    with args.archive.open("rb") as archive_file:
        archive_sha = hashlib.file_digest(archive_file, "sha256").hexdigest()
    if archive_sha != receipt["private_reference_archive"]["sha256"]:
        raise ValueError("Unexpected private reference archive hash")

    paths = {345: args.portrait_345, 346: args.portrait_346}
    for source in receipt["catalogue_portraits"]:
        candidate = paths[source["catalogue_number"]].read_bytes()
        if len(candidate) != source["bytes"] or sha256(candidate) != source["sha256"]:
            raise ValueError(f"Unexpected catalogue portrait for {source['catalogue_number']}")

    result = compare_portraits(args.archive, paths)
    if result != receipt["portrait_comparison"]:
        raise ValueError("Replayed portrait results differ from the receipt")
    print("PET_HF46_JELLYFISH_PORTRAITS_PASS " + json.dumps(result, ensure_ascii=False, sort_keys=True))


if __name__ == "__main__":
    main()
