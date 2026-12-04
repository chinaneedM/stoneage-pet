"""Recheck the dated Mare panel report and compare it with the pinned descendant model."""

import argparse
from collections import Counter
import hashlib
from html.parser import HTMLParser
from itertools import product
import json
from pathlib import Path
import re
import struct


RECEIPT = (Path(__file__).resolve().parents[1] / "evidence/source-screen"
           / "CN2002-2012-mare-panel-progression.json")
PANEL_ROW = re.compile(r"等级[:：]\s*(\d+)\s*血[:：]\s*(\d+)\s*[攻功][:：]\s*(\d+)"
                       r"\s*防[:：]\s*(\d+)\s*敏[:：]\s*(\d+)")


class TextReader(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_data(self, data):
        self.parts.append(data)


def source_rows(html):
    def parse(text):
        return [tuple(int(value) for value in row) for row in PANEL_ROW.findall(text)]

    parser = TextReader()
    parser.feed(html)
    rows = parse(html)
    if not rows or rows != parse(" ".join(parser.parts)):
        raise ValueError("Raw-text and HTML-parser panel rows disagree")
    return rows


def report_projection(raw):
    html = raw.decode("utf-8")
    birth = re.search(r"玛蕾菲雅\((\d+)\.(\d+)\.(\d+)\.(\d+)\)", html)
    if birth is None:
        raise ValueError("Missing repeated initial panel")
    initial = tuple(int(value) for value in birth.groups())
    rows = source_rows(html)
    counts = Counter(row[0] for row in rows)
    panels = {1: initial}
    for level, *values in rows:
        values = tuple(values)
        if level in panels and panels[level] != values:
            raise ValueError(f"Conflicting repeated panel at level {level}")
        panels[level] = values
    missing = sorted(set(range(1, max(panels) + 1)) - panels.keys())
    canonical = "".join(",".join(map(str, row)) + "\n" for row in rows).encode("ascii")
    endpoints = [(1, 10), (10, 20), (20, 40), (40, 60), (60, 72), (72, 78)]
    return {
        "reported_level_rows": len(rows),
        "unique_levels_excluding_initial": len(counts),
        "missing_in_reported_span": missing,
        "identical_repeated_levels": {str(level): count for level, count in counts.items() if count > 1},
        "level_rows_sha256": hashlib.sha256(canonical).hexdigest(),
        "selected_panels": {str(level): list(panels[level]) for level in (1, 2, 10, 20, 40, 60, 72, 73, 78)},
        "intervals": [
            {
                "levels": [low, high],
                "panel_difference": [b - a for a, b in zip(panels[low], panels[high])],
            }
            for low, high in endpoints
        ],
    }


def float32(value):
    return struct.unpack("f", struct.pack("f", value))[0]


def max_hp(raw):
    vital, strength, toughness, dexterity = raw
    return int(float32((4 * vital + strength + toughness + dexterity) * 0.01))


def panel(raw):
    vital, strength, toughness, dexterity = raw
    return (
        max_hp(raw),
        int(strength * 0.01 + toughness * 0.01 * 0.1 + vital * 0.01 * 0.1 + dexterity * 0.01 * 0.05),
        int(toughness * 0.01 + strength * 0.01 * 0.1 + vital * 0.01 * 0.1 + dexterity * 0.01 * 0.05),
        int(dexterity * 0.01),
    )


def allocations(total):
    for a in range(total + 1):
        for b in range(total - a + 1):
            for c in range(total - a - b + 1):
                yield a, b, c, total - a - b - c


def birth_states(birth_rule):
    low, high = birth_rule["offsets_each"]
    bases = birth_rule["base"]
    multiplier = birth_rule["init_multiplier"]
    draws = list(allocations(birth_rule["allocation_total"]))
    for offsets in product(range(low, high + 1), repeat=len(bases)):
        packed = tuple(base + offset for base, offset in zip(bases, offsets))
        for draw in draws:
            raw = tuple(multiplier * (base + point) for base, point in zip(packed, draw))
            yield packed, draw, raw, panel(raw)


def matching_birth_states(birth_rule, target):
    return [(packed, allocation, raw)
            for packed, allocation, raw, displayed in birth_states(birth_rule)
            if displayed == target]


def compare_panels(baseline, birth_panels, second_panel):
    initial_states = set()
    matches = Counter()
    for packed, _, raw, displayed in birth_states(baseline["birth"]):
        if displayed in birth_panels:
            matches[displayed] += 1
            if displayed == birth_panels[0]:
                initial_states.add((packed, raw))

    growth_rule = baseline["growth"]
    lower, upper = growth_rule["rank0_draw_range"]
    # Both endpoints are exactly representable. All updates and the HP conversion are monotonic in the coefficient.
    endpoints = (float32(lower * 0.01), float32(upper * 0.01))
    growth_draws = list(allocations(growth_rule["additional_allocation_total"]))
    ranges = {}

    def grown_hp(packed, raw, draw, coefficient):
        return max_hp(tuple(old + int(base * coefficient + point * coefficient)
                            for old, base, point in zip(raw, packed, draw)))

    for name, states in (
        ("untreated", initial_states),
        ("all_packed_bases_50", {((50,) * 4, raw) for _, raw in initial_states}),
    ):
        ranges[name] = [
            bound(grown_hp(packed, raw, draw, coefficient)
                  for packed, raw in states for draw in growth_draws)
            for bound, coefficient in zip((min, max), endpoints)
        ]

    return {
        "joint_birth_matches": [matches[target] for target in birth_panels],
        "first_birth_distinct_raw_vectors": len({raw for _, raw in initial_states}),
        "level_2_max_hp_ranges": ranges,
        "level_2_reported_max_hp": second_panel[0],
    }


def replay_intermediate_example(example, baseline):
    birth = baseline["birth"]
    packed = example["birth_packed"]
    birth_draw = example["birth_allocation"]
    if not all(min(birth["offsets_each"]) <= value - base <= max(birth["offsets_each"])
               for value, base in zip(packed, birth["base"])):
        raise ValueError("Example birth bases exceed the source range")
    growth_draw = example["growth_allocation"]
    if (tuple(birth_draw) not in allocations(birth["allocation_total"])
            or tuple(growth_draw) not in allocations(baseline["growth"]["additional_allocation_total"])):
        raise ValueError("Example has invalid random allocation inputs")
    raw = tuple(birth["init_multiplier"] * (base + point) for base, point in zip(packed, birth_draw))
    f = float32(example["coefficient_hundredths"] * 0.01)
    grown = tuple(old + int(float32(float32(base * f) + float32(point * f)))
                  for old, base, point in zip(raw, example["packed_before_growth"], growth_draw))
    return panel(raw), panel(grown)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("html", type=Path, help="Saved 17173 HTML response for 2002-02-17")
    args = parser.parse_args()
    receipt = json.loads(RECEIPT.read_text(encoding="utf-8"))
    report = report_projection(args.html.read_bytes())
    if report != receipt["level_report"]:
        raise SystemExit("Period panel projection differs from the receipt")
    baseline = json.loads(RECEIPT.with_name("descendant-mare-base-panel-growth.json").read_text())
    case = receipt["descendant_comparison"]
    result = compare_panels(baseline, [tuple(row) for row in case["level_1_panels"]],
                            report["selected_panels"]["2"])
    if result != case["projection"]:
        raise SystemExit("Descendant arithmetic differs from the receipt")
    witness = replay_intermediate_example(case["intermediate_example"], baseline)
    expected = (tuple(report["selected_panels"]["1"]), tuple(report["selected_panels"]["2"]))
    if witness != expected:
        raise SystemExit("Hypothetical intermediate growth state fails to match the reported pair")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
