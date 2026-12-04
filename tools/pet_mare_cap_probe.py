"""Verify the bounded Mare cap projection against an existing upstream Git checkout."""

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path

RECEIPT = (
    Path(__file__).resolve().parents[1]
    / "evidence/source-screen/descendant-mare-level-cap.json"
)
TALK_DIR = "gmsv/data/npc/pettalk/"
ITEM_TABLE = "gmsv/data/itemset6.txt"
SPIRIT = "gmsv/data/npc/sa75/spirit/spirit31201_41_6.arg"


def read_sources(checkout, source):
    def git(*args):
        return subprocess.check_output(["git", "-C", str(checkout), *args])

    commit = source["commit"]
    if git("rev-parse", f"{commit}^{{tree}}").decode().strip() != source["tree"]:
        raise ValueError("Upstream tree mismatch")

    files = {}
    for entry in source["files"]:
        raw = git("show", f"{commit}:{entry['path']}")
        header = f"blob {len(raw)}\0".encode()
        if len(raw) != entry["size"] or hashlib.sha1(header + raw).hexdigest() != entry["blob"]:
            raise ValueError(f"Upstream bytes differ for {entry['path']}")
        files[entry["path"]] = raw
    return files


def cap_rows(raw):
    rows = []
    branch = None
    for number, line in enumerate(raw.splitlines(), start=1):
        leader = re.fullmatch(rb"((?:TALKRUN|EVENTRUN|BOTH)\d+):", line.strip())
        if leader:
            branch = {"branch": leader[1].decode(), "line": number}
        elif branch is not None:
            key, _, value = line.strip().partition(b":")
            if key in (b"FREE", b"PET", b"FLOOR", b"LimitLevel", b"AddItem"):
                branch[key.decode()] = value.decode("ascii")
            if line.rstrip().endswith(b"OVER"):
                if "LimitLevel" in branch:
                    branch["LimitLevel"] = int(branch["LimitLevel"])
                    rows.append(branch)
                branch = None
    return rows


def item_rows(raw):
    rows = []
    for number, line in enumerate(raw.splitlines(), start=1):
        fields = line.split(b",")
        if len(fields) <= 16:
            continue
        argument = fields[3]
        if argument.startswith((b"LVUPUP ", b"UPUPLV ")) or fields[16] in (b"2449", b"19293", b"19304", b"19688"):
            rows.append({
                "line": number,
                "id": int(fields[16]),
                "name": fields[0].decode("gbk"),
                "argument": argument.decode("gbk"),
                "handler": fields[10].decode("ascii"),
            })
    return rows


def verify_anchors(files, anchors):
    for anchor in anchors:
        lines = files[anchor["path"]].split(b"\n")
        for line, tokens in anchor["lines"].items():
            text = lines[int(line) - 1]
            if not all(token.encode("ascii") in text for token in tokens):
                raise ValueError(f"Source anchor differs at {anchor['path']}:{line}")


def unique_row(raw, column, key):
    matches = []
    for line, raw_line in enumerate(raw.split(b"\n"), start=1):
        fields = raw_line.rstrip(b"\r").split(b",")
        if len(fields) > column and fields[column] == str(key).encode():
            matches.append((line, fields))
    if len(matches) != 1:
        raise ValueError(f"Expected one row for {key} in column {column}, found {len(matches)}")
    return matches[0]


def setup_projection(files):
    setup = files["gmsv/setup.cf"]
    values = {}
    for key in (b"enemyfile", b"enemybasefile", b"groupfile", b"encountfile"):
        match = re.findall(rb"(?m)^" + key + rb"=(.+)$", setup)
        if len(match) != 1:
            raise ValueError(f"Expected one setup value for {key!r}")
        values[key.decode()] = "gmsv/" + match[0].strip().removeprefix(b"./").decode()
    instances, templates, groups, encounters = (files[path] for path in values.values())
    pets = {}
    for iid in (1479, 2547):
        line, row = unique_row(instances, 3, iid)
        template_id = int(row[4])
        template_line, template = unique_row(templates, 6, template_id)
        pets[str(iid)] = {
            "instance_line": line,
            "template": template_id,
            "template_line": template_line,
            "level": [int(value) for value in row[5:7]],
            "name": template[0].decode("gbk"),
            "init": int(template[7]),
            "growth_literal": template[8].decode("ascii"),
            "base": [int(value) for value in template[9:13]],
            "graphic": int(template[36]),
            "initial_cap": int(template[54]),
        }
    _, item_target = unique_row(templates, 6, 1140)
    encounter_line, encounter = unique_row(encounters, 0, 606)
    group_id = int(encounter[10])
    group_line, group = unique_row(groups, 1, group_id)
    instance_id = int(group[5])
    instance_line, enemy = unique_row(instances, 3, instance_id)
    return {
        "files": values,
        "instance_id_column_zero_based": 3,
        "pet_rewards": pets,
        "template_1140_name": item_target[0].decode("gbk"),
        "snow_flower_encounter": {
            "entry": 606, "encounter_line": encounter_line,
            "floor": int(encounter[1]), "group": group_id, "group_line": group_line,
            "instance": instance_id, "instance_line": instance_line,
            "template": int(enemy[4]), "item_slot": 3, "item": int(enemy[16]),
            "item_probability_raw": int(enemy[26]),
        },
    }


def project(files):
    menu = files[TALK_DIR + "pettalk.menu"].splitlines()
    scripts = {}
    for line in menu:
        row = re.fullmatch(rb"PETTEMPNO:(\w+\.arg),(\d+)END", line.strip())
        if row and int(row[2]) in (718, 401):
            path = row[1].decode()
            scripts[row[2].decode()] = {"file": path, "rows": cap_rows(files[TALK_DIR + path])}
    spirit = files[SPIRIT].splitlines()
    return {
        "setup": setup_projection(files),
        "dialogue": scripts,
        "item_table": item_rows(files[ITEM_TABLE]),
        "spirit_flower_followup": {
            "event": int(spirit[51].split(b":")[1]),
            "conditions": spirit[53].split(b":")[1].decode("ascii"),
            "deletes_item": int(spirit[61].split(b":")[1]),
            "snow_flower_alternative": {
                "conditions": spirit[38].split(b":")[1].decode("ascii"),
                "deletes_item": int(spirit[46].split(b":")[1]),
            },
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path, help="Upstream Git checkout with the pinned objects")
    args = parser.parse_args()
    receipt = json.loads(RECEIPT.read_text(encoding="utf-8"))
    files = read_sources(args.checkout, receipt["source"])
    verify_anchors(files, receipt["anchors"])
    projection = project(files)
    if projection != receipt["projection"]:
        raise SystemExit("Mare level-cap projection differs from the accepted receipt")
    counts = {key: len(value["rows"]) for key, value in projection["dialogue"].items()}
    print(f"PASS files={len(files)} cap_rows={counts} item_rows={len(projection['item_table'])}")


if __name__ == "__main__":
    main()
