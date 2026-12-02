"""Build an additive, private action-preview overlay for the recovered R124 atlas."""

import argparse
from contextlib import ExitStack
from hashlib import file_digest, sha256
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[1]
RECEIPT = ROOT / "evidence/asset-comparison/R124-selected-sequence-role-audit.json"
OVERLAY_SHA = "2ca47f8715e13da2edc2b88223e490ae0d2d8fc80a0f978d4efce3dfd9b6bcfe"
ENTRY = "START-R124-ACTIONS.html"
RESIDUAL = "r124-residual-actions.html"
EXCLUDED = {"EFFECT_LIKE", "PLANAR_PREVIEW"}
DISPLAYED = {"CREATURE_LIKE_CANDIDATE", "EGG_OR_CONTAINER_SEQUENCE"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_pinned(raw, expected):
    require(sha256(raw).hexdigest() == expected, "source member SHA-256 mismatch")
    return raw


def open_pinned(stack, path, pin):
    file = stack.enter_context(path.open("rb"))
    if "bytes" in pin:
        require(path.stat().st_size == pin["bytes"], f"archive size mismatch: {path}")
    require(file_digest(file, "sha256").hexdigest() == pin["sha256"],
            f"archive SHA-256 mismatch: {path}")
    return stack.enter_context(ZipFile(file))


def embedded_json(html, element_id):
    tag = f'<script type="application/json" id="{element_id}">'.encode()
    _, found, rest = html.partition(tag)
    require(bool(found), f"missing data script: {element_id}")
    return json.loads(rest.split(b"</script>", 1)[0])


def selected_candidate(key, row, evidence, base):
    preview = row["preview"]
    if key.startswith("CN85:"):
        paths = [frame["path"] for frame in preview["frames"]]
        action, direction = preview["action"], preview["direction"]
    else:
        sequence = preview["sequence"]
        paths = sequence["output_paths"]
        action, direction = sequence["action"], sequence["direction"]
    require(preview["graphic"] == evidence["graphic"]
            and preview["spr_sha256"] == evidence["spr_sha256"]
            and (action, direction) == (evidence["action"], evidence["direction"]),
            f"legacy selection differs from audit: {key}")
    hashes = [sha256(base.read(path)).hexdigest() for path in paths]
    require(hashes == evidence["ordered_png_sha256"], f"legacy frame mismatch: {key}")
    if evidence["visual_class"] in EXCLUDED:
        return None
    require(evidence["visual_class"] in DISPLAYED, f"unknown preview disposition: {key}")
    return {
        "graphic": evidence["graphic"],
        "kind": evidence["visual_class"],
        "action": action,
        "directions": {str(direction): paths},
    }


def alternate_candidate(evidence, index, archives, retained_frames):
    graphic = evidence["graphic"]
    source = index[str(evidence["physical_group"])]
    require(source["graphic"] == graphic and source["spr_sha256"] == evidence["spr_sha256"],
            f"alternate graphic or SPR mismatch: {graphic}")
    require(source["all_source_sequences"] == evidence["source_sequence_count"]
            and len(source["direct_sequences"]) == evidence["direct_sequence_count"],
            f"alternate sequence inventory mismatch: {graphic}")
    action = evidence["sampled_action"]
    sequences = {s["direction"]: s for s in source["direct_sequences"] if s["action"] == action}
    samples = evidence["sampled_direction_frames"]
    require(len(sequences) == len(samples)
            and set(sequences) == {s["direction"] for s in samples},
            f"alternate direction inventory mismatch: {graphic}")
    directions = {}
    for sample in samples:
        direction = sample["direction"]
        sequence = sequences[direction]
        paths = sequence["paths"]
        offset = sample["sample_offset"]
        archive = archives[sample["archive"]]
        require(paths[offset] == sample["member"] and sequence["frames"][offset] == sample["frame"],
                f"alternate direction sample mismatch: {graphic}/{direction}")
        read_pinned(archive.read(paths[offset]), sample["sha256"])
        for path in paths:
            require(re.fullmatch(r"tw85-r10/motion-[0-9]+\.png", path) is not None,
                    f"unexpected archive member: {path}")
            raw = archive.read(path)
            previous = retained_frames.setdefault(path, raw)
            require(previous == raw, f"same archive path with different bytes: {path}")
        directions[str(direction)] = paths
    return {
        "graphic": graphic,
        "kind": "CREATURE_LIKE_CANDIDATE",
        "action": action,
        "directions": directions,
        "missing_directions": evidence["unsampled_action_0_directions"],
    }


def preview_rows(receipt, residual_groups, legacy_rows, base, alternates):
    previews = {}
    for audit in receipt["rows"]:
        group = audit["group"]
        carriers = {c["key"]: c for c in residual_groups[group]["carriers"]}
        audited = {key for s in audit["selected_sequences"] for key in s["keys"]}
        require(audited == carriers.keys(), f"audit carrier set differs: {group}")
        for selected in audit["selected_sequences"]:
            for key in selected["keys"]:
                carrier = carriers[key]
                row = legacy_rows[key]
                require(row["name"] == carrier["name"] and key not in previews,
                        f"legacy carrier mismatch: {key}")
                require(selected["graphic"] in carrier["graphics"], f"legacy graphic mismatch: {key}")
                candidate = selected_candidate(key, row, selected, base)
                previews[key] = {
                    "selected_graphic": selected["graphic"],
                    "selected_kind": selected["visual_class"],
                    "candidates": [candidate] if candidate else [],
                    "taiwan_keys": [],
                }
        for alternate, candidate in alternates.get(group, []):
            for key in alternate["carrier_keys"]:
                require(key.startswith("TW85:") and candidate["graphic"] in carriers[key]["graphics"],
                        f"alternate graphic absent in Taiwan carrier: {key}")
                previews[key]["candidates"].append(candidate)
        taiwan_keys = [key for key in carriers if key.startswith("TW85:")
                       and previews[key]["candidates"]]
        for key in carriers:
            if key.startswith("CN85:") and not previews[key]["candidates"]:
                previews[key]["taiwan_keys"] = taiwan_keys
    require(len(previews) == receipt["summary"]["positions"], "audit coverage mismatch")
    return previews


def replace_once(text, target, replacement):
    require(text.count(target) == 1, f"atlas template anchor differs: {target}")
    return text.replace(target, replacement, 1)


def render_entry(raw, previews):
    source = raw.decode("utf-8")
    data = json.dumps(previews, ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c")
    source = replace_once(source, "查看器 R124</title>", "查看器 R124 动作复核</title>")
    source = replace_once(source, "R124 离线候选版", "R124 离线候选版 · 动作复核")
    styles = (".r124-motion{margin:12px 0}"
              ".r124-motion img{display:block;width:120px;height:100px;object-fit:contain;"
              "image-rendering:pixelated;margin:8px 0}"
              ".r124-motion label{display:inline-block;margin-right:6px}"
              ".r124-motion a{display:block}")
    source = replace_once(source, "</style>", styles + "</style>")
    source = source.replace('r124-residual.html', RESIDUAL)
    source = replace_once(source, '<option value="reverse">', '<option value="action-review">动作复核</option><option value="reverse">')
    source = replace_once(source, '<script type="application/json" id="data">',
                          f'<script type="application/json" id="r124-motion-data">{data}</script>'
                          '<script src="r124-action-preview.js"></script>'
                          '<script type="application/json" id="data">')
    source = replace_once(source, "(m==='all'||m==='ref'",
                          "(m==='all'||m==='action-review'&&r124Actions.has(r.key)||m==='ref'")
    source = replace_once(source, "m==='pose'&&!r.portrait&&r.pose",
                          "m==='pose'&&!r.portrait&&r.pose&&!r124Actions.has(r.key)")
    source = replace_once(source, "+' · 图号 '+r.graphics.join('/')",
                          "+(r124Actions.has(r.key)?' · 记录图号 ':' · 图号 ')+r.graphics.join('/')")
    source = replace_once(source, "['姿态',r.pose]", "['姿态',r124Actions.has(r.key)?null:r.pose]")
    source = replace_once(source, "el('small',r.grade+'；'+r.sequence_scope,c);el('p',null,c).append(anchor('打开此来源的详细档案',r.detail));",
                          "el('small',r124Actions.has(r.key)?r.grade:r.grade+'；'+r.sequence_scope,c);"
                          "r124Actions.draw(r.key,c);"
                          "el('p',null,c).append(anchor(r124Actions.has(r.key)?'旧版来源档案（含旧预览）':'打开此来源的详细档案',r.detail));")
    source = replace_once(source, "function render(){const rr=",
                          "function render(){r124Actions.stop();const rr=")
    hash_read = "if(location.hash.startsWith('#id=')){$('q').value='id:'+decodeURIComponent(location.hash.slice(4));}"
    return replace_once(source, hash_read + "render();",
                        "function openAtlasHash(){$('q').value='';" + hash_read + "page=0;render();}"
                        "window.addEventListener('hashchange',openAtlasHash);openAtlasHash();")


def build(base_path, overlay_path, index_path, asset_paths, output):
    require(not output.exists(), f"output already exists: {output}")
    receipt = json.loads(RECEIPT.read_bytes())
    require(receipt["schema"] == "stoneage.pet.r124.selected_sequence_role_audit.r1", "unexpected audit schema")
    pins = receipt["inputs"]
    with ExitStack() as stack:
        base = open_pinned(stack, base_path, pins["atlas_base"])
        overlay = open_pinned(stack, overlay_path, {"sha256": OVERLAY_SHA})
        index_pin = pins["alternate_motion_index"]
        index_zip = open_pinned(stack, index_path, index_pin)
        index = embedded_json(read_pinned(index_zip.read(index_pin["member"]), index_pin["member_sha256"]),
                              "data")["private_tw85_motion"]
        archives = {pin["name"]: open_pinned(stack, path, pin)
                    for path, pin in zip(asset_paths, pins["alternate_tw85_motion_archives"], strict=True)}
        lexical = pins["lexical_keys"]
        groups = json.loads(read_pinned(overlay.read(lexical["member"]), lexical["sha256"]))["groups"]
        cn = pins["cn_manifest"]
        rows = {f"CN85:{row['ordinal']}": row
                for row in json.loads(read_pinned(base.read(cn["member"]), cn["sha256"]))["rows"]}
        tw = pins["tw_viewer"]
        rows.update({f"TW85:{row['id']}": row
                     for row in embedded_json(read_pinned(base.read(tw["member"]), tw["sha256"]), "data")["rows"]})

        retained = {}
        alternates = {}
        for evidence in receipt["alternate_tw85_sequence_samples"]:
            candidate = alternate_candidate(evidence, index, archives, retained)
            alternates.setdefault(evidence["r124_group"], []).append((evidence, candidate))
        previews = preview_rows(receipt, groups, rows, base, alternates)
        entry = render_entry(overlay.read("START-R124.html"), previews)
        residual = overlay.read("r124-residual.html").decode("utf-8").replace("START-R124.html", ENTRY)

    with TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp) / "overlay"
        (stage / "tw85-r10").mkdir(parents=True)
        for member, raw in retained.items():
            (stage / member).write_bytes(raw)
        (stage / ENTRY).write_text(entry, encoding="utf-8", newline="\n")
        (stage / RESIDUAL).write_text(residual, encoding="utf-8", newline="\n")
        (stage / "r124-action-preview.js").write_bytes(Path(__file__).with_name("r124-action-preview.js").read_bytes())
        require(not output.exists(), f"output appeared during build: {output}")
        stage.rename(output)
    print(f"{len(previews)} reviewed locations, {len(retained)} indexed frame files, entry {ENTRY}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, required=True, help="recovered R123 ZIP")
    parser.add_argument("--overlay", type=Path, required=True, help="recovered R124 overlay ZIP")
    parser.add_argument("--index", type=Path, required=True, help="recovered R24 CN85 index ZIP")
    parser.add_argument("--asset", type=Path, required=True, action="append", help="R10 asset ZIP in volume order")
    parser.add_argument("--output", type=Path, required=True, help="new directory for the additive overlay")
    args = parser.parse_args()
    build(args.base, args.overlay, args.index, args.asset, args.output)


if __name__ == "__main__":
    main()
