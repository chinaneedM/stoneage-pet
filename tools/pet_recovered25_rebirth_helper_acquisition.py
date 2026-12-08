"""Audit the configured recovered25 source encounter routes for rebirth helpers.

Only a source join: template -> capturable variant -> positive group slot ->
positive encounter area -> stable geometry admission. No invented quest,
natural acquisition, historical official deployment or native execution.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from tools.stoneage_encount_chain_probe import (
    configured_file, parse_encount, parse_enemy, parse_group, setup_values,
)
from tools.stoneage_enemybase_probe import setup_value
from tools.stoneage_recovered25_enemybase_runtime import load_recovered25_enemybase_runtime
from tools.stoneage_recovered25_encounter_runtime import (
    _area, _enemy, _group, load_recovered25_encounter_runtime,
)

ROOT = Path(__file__).resolve().parents[1]
HELPERS = (401, 718)
RECEIPT = ROOT / ".shared-governance/research/recovered/STONEAGE-O21-ENCOUNTER-TWO-NAMED-PET-SOURCE-R1.json"


def verify(path, expected):
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if (path.stat().st_size, digest) != (expected["bytes"], expected["sha256"]):
        raise ValueError(f"source fingerprint drift: {path.name}")
    return digest


def derive(archive, data_dir, setup):
    source = json.loads(RECEIPT.read_bytes())["original_sources"]
    hashes = {"archive": verify(archive, source["mixed25_rar"])}
    config = setup_values(setup)
    paths = {}
    for key, name in (("encountfile", "encount.txt"), ("groupfile", "group1.txt"),
                      ("enemyfile", "enemy.txt")):
        p = configured_file(data_dir, config, key, [name])
        if p is None or p.name.lower() != name:
            raise ValueError(f"unexpected configured source {key}")
        hashes[name] = verify(p, source[name])
        paths[name] = p
    base_setting = setup_value(setup, "enemybasefile")
    if not base_setting:
        raise ValueError("no configured enemybase")
    base_path = data_dir / Path(base_setting.replace(chr(92), "/")).name
    hashes["enemybase.txt"] = verify(base_path, source["enemybase.txt"])
    _, area_rows, area_bad, _ = parse_encount(paths["encount.txt"])
    _, group_rows, group_bad, _ = parse_group(paths["group1.txt"])
    _, enemy_rows, enemy_bad, _, _ = parse_enemy(paths["enemy.txt"])
    if any((area_bad, group_bad, enemy_bad)):
        raise ValueError("malformed source rows")
    # Match existing loader-first semantics. Report duplicates rather than
    # joining a discarded definition into a fictional acquisition route.
    groups, enemies = {}, {}
    for row in group_rows:
        group = _group(row)
        groups.setdefault(group.group_id, group)
    for row in enemy_rows:
        enemy = _enemy(row)
        enemies.setdefault(enemy.enemy_id, enemy)
    areas = tuple(_area(row) for row in area_rows)
    runtime = load_recovered25_encounter_runtime(data_dir=data_dir, setup=setup)
    base = load_recovered25_enemybase_runtime(data_dir=data_dir, setup=setup)
    assert runtime.groups == groups and runtime.enemies == enemies
    stable = {area.index for area in runtime.encounter_areas}
    duplicates = sorted(i for i, n in Counter(row["id"] for row in group_rows).items() if n > 1)
    result = []
    for template_id in HELPERS:
        template = base.templates.get(template_id)
        if template is None:
            raise ValueError(f"helper template absent: {template_id}")
        variants = []
        for variant in sorted(enemies.values(), key=lambda v: v.enemy_id):
            if variant.tempno != template_id:
                continue
            routes = []
            for group in sorted(groups.values(), key=lambda g: g.group_id):
                weights = [w for eid, w in group.enemy_slots if eid == variant.enemy_id and w > 0]
                if not weights:
                    continue
                area_matches = []
                for area in areas:
                    group_weights = [w for gid, w in area.group_slots if gid == group.group_id and w > 0]
                    if not group_weights:
                        continue
                    area_matches.append(dict(area=area.index, floor=area.floor,
                        rectangle=[area.min_x, area.min_y, area.max_x, area.max_y],
                        group_weights=group_weights, zorder=area.zorder,
                        encounter_probability=[area.probability_min, area.probability_max],
                        stable_geometry_admitted=area.index in stable))
                routes.append(dict(group=group.group_id, variant_weights=weights,
                    appear_item=group.appear_by_item_id, not_appear_item=group.not_appear_by_item_id,
                    empty_inventory_eligible=group.is_eligible(()), areas=area_matches))
            variants.append(dict(variant=variant.enemy_id,
                level_min=variant.level_min, level_max=variant.level_max,
                capturable=variant.capturable, routes=routes))
        candidates = [(v, g, a) for v in variants if v["capturable"]
            for g in v["routes"] for a in g["areas"]
            if a["zorder"] > 0 and a["encounter_probability"][1] > 0]
        result.append(dict(template=template_id, present=True, variants=variants,
            positive_capture_route_count=len(candidates),
            stable_empty_inventory_route_count=sum(
                a["stable_geometry_admitted"] and g["empty_inventory_eligible"]
                for v, g, a in candidates),
            assessment=("STATIC_WILD_CAPTURE_CANDIDATE" if candidates
                        else "NO_POSITIVE_CAPTURABLE_WILD_ROUTE_IN_ACTIVE_TABLES")))
    return dict(schema="stoneage.pet.recovered25.rebirth_helper_acquisition_audit.r1",
        source_hashes=hashes, helpers=result, loader_first_duplicate_groups=duplicates,
        stable_area_count=len(stable), all_area_count=len(areas),
        static_source_join_only=True, natural_acquisition_verified=False,
        quest_or_exchange_acquisition_verified=False, walkability_verified=False,
        native_client_execution=False, historical_official_deployment_verified=False,
        original_assets_published=False, official_closures=0, npc_locked=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive", type=Path, required=True)
    p.add_argument("--data-dir", type=Path, required=True)
    p.add_argument("--setup", type=Path, required=True)
    a = p.parse_args()
    print(json.dumps(derive(a.archive, a.data_dir, a.setup), sort_keys=True))
