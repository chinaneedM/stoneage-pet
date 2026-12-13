"""Build an offline source-record atlas from the existing verified PET lookup.
Not an official species roster or a private original-pixel viewer.
"""
import argparse
import json
from pathlib import Path
import stoneage_pet_source_lookup as lookup

FIELDS = [
    "身份与正式发行", "名称、别名及系列", "属性", "初始数值与区间",
    "成长算法与范围", "自带／可学技能", "头像与图鉴说明", "原2D图与动作",
    "捕获地点、坐标、等级", "任务、奖励及其他取得", "来源、冲突、未知"
]

# PET31 is an immutable historical audit; PET32/33 subsequently appended
# later-carrier portrait variants to these four dossiers, not TW1 portraits.
PORTRAIT_SUPERSESSIONS = {
    "PET-000116": [
        "c30074eea6d3a512dd770e98128dacf7c24b5949",
        "12b9cf7eacffffb79a99a969a0f548fd44de3f29"
    ],
    "PET-000117": [
        "7c26aa68f09a78a1aa3fd604a9b43012ab27c5c7",
        "b273779f037a3964adb038cff1f4631d1bf5ba9f"
    ],
    "PET-000118": [
        "478fb629a402e008239cbcdfc3d4310c8c6de9c6",
        "951fcb88fd6ccb4892546068072c11b4f246ef5c"
    ],
    "PET-000119": [
        "0c5af1a2d02e12da747f257e2219d361a59c6053",
        "b95ce83701681c66713e0e963c2aaacdf4f941bb"
    ]
}


def late_profiles(rows, data):
    """Project existing source-qualified fields, never consolidate by species name."""
    a = data["hf45"]["projection"]
    assert a["route_columns"] == ["area_id","area_group_slot","group_id","group_enemy_slot",
                                  "enemy_instance_id","area_group_weight","group_enemy_weight"]
    areas = {v["id"]: v for v in a["area_metadata"]}
    instances = {v["id"]: v for v in a["instance_metadata"]}
    routes = {v["template_id"]: v for v in a["mixed25_template_routes"]}
    floor_names = {v["floor_id"]: v["later_recovered_name"] for v in data["hf45_floor"]["rows"]}
    out = {}
    for row in rows:
        if row["source"] != "tw75":
            continue
        raw = lookup.resolve(data, row["source"], row["pointer"])
        i = row["pointer"][-1]
        k = raw["template_id"]
        v = row["detail"]
        selected = data["hf76"]["rows"][i]
        birth = data["tw75_birth"]["rows"][selected["conditional_range_index"]]
        ac = a["claimed_tw75_rows"][i]
        assert selected["position"] == i == ac["tw75_row_index"]
        assert selected["row_sha256"] == birth["source_row_sha256"] == ac["tw75_row_sha256"] == raw["row_sha256"]
        assert selected["template_id"] == birth["template_id"] == ac["template_id"] == k
        assert v["template_id"] == k and raw["pet_flag"] == 1
        assert selected["selected_table_grade"] == ac["match_status"]
        source_id = f"TW75-TEMPLATE-{k}"
        assert source_id not in out
        exact = ac["match_status"] == "EXACT_SHARED_TEMPLATE_ROW"
        rr = []
        if ac["positive_route_count"]:
            assert exact
            route = routes[k]
            assert route["source_template_row_sha256"] == raw["row_sha256"]
            for aid, agslot, gid, geslot, eid, aw, ew in route["routes"]:
                area, instance = areas[aid], instances[eid]
                assert instance["template_id"] == k and aw > 0 and ew > 0
                floor = area["floor"]
                name = floor_names.get(floor)
                rr.append(dict(floor_id=floor, map_name_candidate=name["display_name_candidate"] if name else None,
                               rectangle=area["raw_rectangle"], inverted_rectangle=area["inverted_rectangle"],
                               level=instance["level"], instance_pet_flag=instance["pet_flag"],
                               area_id=aid, group_id=gid, instance_id=eid, area_group_slot=agslot, group_enemy_slot=geslot,
                               area_group_weight=aw, group_enemy_weight=ew,
                               raw_rate_fields=area["raw_rate_fields"], raw_event_fields=area["raw_event_fields"],
                               area_source_line=area["source_line"], instance_source_line=instance["source_line"]))
        assert len(rr) == ac["positive_route_count"]
        assert sum(r["instance_pet_flag"] == 1 for r in rr) == ac["double_pet_flag_route_count"]
        assert sum(r["instance_pet_flag"] == 1 and r["level"][0] <= 1 <= r["level"][1] for r in rr) == ac["lv1_double_flag_route_count"]
        skills = v["saved_selected_master_fields"]["configured_skill_slots"]
        assert len(skills) == len(selected["configured_skill_slots"])
        assert exact or (not rr and not skills and selected["saved_reward_instance_id"] is None)
        # These are candidate records, not canonical official PET numbers.
        row["source_keys"].append(source_id)
        out[source_id] = dict(
            source_observation_id=source_id, original_name=raw["name"], template_id=k, source_position=i,
            physical_line=raw["physical_line"], row_sha256=raw["row_sha256"], graphic=raw["graphic"],
            carrier="CLAIMED_TW75_UNAUTHENTICATED_PC_MASTER", official_identity_verified=False,
            formal_fields={"official_pet_id":None,"official_release_date":None,"official_level1_ranges":None,
                           "official_growth_ranges":None,"official_total_panel_growth":None,
                           "official_innate_skills":None,"official_learnable_skills":None,
                           "official_capture":None,"official_other_acquisition":None,
                           "official_encyclopedia":None,"official_family":None},
            comparison_grade=ac["match_status"], selected_row_sha256=selected["selected_row_sha256"],
            selected_field_conflicts=selected["selected_fields_differing_from_claim"],
            claimed_elements_raw=raw["elements"], claimed_internal_base=raw["base"],
            claimed_initnum=raw["initnum"], claimed_lvup_literal=raw["lvup_literal"],
            model_rank=birth["rank"], conditional_internal_level1=birth["level1_internal_marginal_ranges"],
            conditional_panel_level1=birth["level1_unmodified_work_panel_marginal_ranges"],
            conditional_internal_increment=birth["per_level_internal_increment_marginal_ranges"],
            conditional_panel_total_growth=None, conditional_model_sources=data["tw75_birth"]["input_git_blobs"],
            claimed_skill_slots=raw["skill_slots"], claimed_skill_slot_capacity=raw["skill_slot_capacity"],
            saved_named_skill_slots=skills, saved_reward_instance_id=selected["saved_reward_instance_id"],
            positive_routes=rr, acquisition_gap=v["saved_mixed25_acquisition"]["gap_classification"],
            dated_family_references=v.get("dated_family_references", []),
            visual_reference_grade=v.get("visual_reference", {}).get("qualification"),
            original_pixels_included=False, official_deployment_verified=False)
    return out

def model_identity_index(rows):
    """Source-local graphic-number groups and exact-name cross-version candidates.

    A graphic number is not a rendered model fingerprint or an official
    species ID. CN50 may list multiple SPR groups per record; CN85 compiled
    rows and TW85 grid rows have no qualified direct graphic in this index.
    Never transfer stats, count these as species, or merge any source row.
    """
    from collections import defaultdict, Counter

    direct = ("tw10", "tw75", "tw85_spr", "cn50")
    groups = {source: defaultdict(list) for source in direct}
    names = {source: defaultdict(set) for source in direct}
    record_graphics = {}
    by_source = Counter(row["source"] for row in rows)
    for i, row in enumerate(rows):
        source = row["source"]
        if source not in direct:
            continue
        detail = row.get("detail") or {}
        values = detail.get("graphic_groups", []) if source == "cn50" else [detail.get("graphic")]
        ids = sorted({v for v in values if type(v) is int and v > 0})
        if not ids:
            continue
        record_graphics[str(i)] = ids
        for g in ids:
            groups[source][g].append(i)
        for label in row["labels"]:
            if label:
                names[source][label].update(ids)

    census = {}
    for source in direct:
        g = groups[source]
        covered = {i for indexes in g.values() for i in indexes}
        census[source] = {
            "source_positions": by_source[source],
            "positions_with_direct_graphic": len(covered),
            "positions_without_direct_graphic": by_source[source]-len(covered),
            "distinct_graphic_numbers": len(g),
            "multi_position_graphic_numbers": sum(len(v)>1 for v in g.values()),
            "same_graphic_distinct_literal_names": sum(
                len({label for i in v for label in rows[i]["labels"] if label})>1
                for v in g.values()),
            "same_literal_name_multiple_graphics": sum(len(v)>1 for v in names[source].values()),
        }

    # Compare TW75 master observations to TW85 named native SPR routes.
    # Only exact literal labels are used, not simplified/traditional folding,
    # alias expansion or inferred position correspondence.
    reverse = {}
    tw85_names = defaultdict(set)
    for graphic, indices in groups["tw85_spr"].items():
        for i in indices:
            for label in rows[i]["labels"]:
                if label:
                    tw85_names[label].add(i)
    for i, row in enumerate(rows):
        if row["source"] != "tw75":
            continue
        graphic_matches = {j for g in record_graphics.get(str(i), [])
                           for j in groups["tw85_spr"].get(g, [])}
        name_matches = {j for label in row["labels"] if label
                        for j in tw85_names.get(label, ())}
        exact = graphic_matches & name_matches
        grade = ("EXACT_LITERAL_NAME_AND_GRAPHIC_CANDIDATE" if exact else
                 "NAME_AND_GRAPHIC_DISAGREE" if name_matches and graphic_matches else
                 "NAME_ONLY" if name_matches else "GRAPHIC_ONLY" if graphic_matches else
                 "NO_DIRECT_NAME_OR_GRAPHIC_MATCH")
        reverse[str(i)] = {
            "grade": grade, "exact_positions": sorted(exact),
            "same_name_other_graphic_positions": sorted(name_matches-exact),
            "same_graphic_other_name_positions": sorted(graphic_matches-exact),
        }
    return {
        "schema": "stoneage.pet.atlas_model_identity_index.r1",
        "source_local_census": census,
        "source_local_graphic_groups": {s:{str(g):v for g,v in sorted(gs.items())}
                                        for s,gs in groups.items()},
        "record_graphics": record_graphics,
        "tw75_to_tw85": reverse,
        "reverse_grade_counts": dict(sorted(Counter(v["grade"] for v in reverse.values()).items())),
        "compiled_only_positions_not_promoted": {s:by_source[s] for s in ("tw85_grid","cn85_original")},
        "official_species_count": None, "official_identity_closures": 0,
        "scope": "Source-local graphic numbers, exact literal candidate edges only; not native selector, art deduplication or species identity.",
    }


def model_resource_index(rows, data, direct_index):
    """Join original static resource witnesses without equating species.

    TW85 album positions are compiled selector candidates, not executed
    selectors. TW75 graphic numbers alone never authenticate resource bytes.
    The exact same segment can support multiple names or different graphics.
    """
    from collections import defaultdict, Counter
    import re
    fingerprints = defaultdict(list)
    per_record = {}
    grid_by_name = defaultdict(set)
    grid_by_graphic = defaultdict(set)
    grid_by_position = {}
    record_position = {}
    for i,row in enumerate(rows):
        s=row["source"]
        d=row.get("detail") or {}
        visual=d.get("visual_reference", {})
        if s=="tw85_grid":
            position=f"{d['program']}:{d['slot']}"
            assert position not in grid_by_position
            grid_by_position[position]=i
            record_position[str(i)]=position
            for label in row["labels"]:
                if label:
                    grid_by_name[label].add(i)
            for group in visual.get("motion_groups", []):
                grid_by_graphic[group["graphic"]].add(i)
        if s not in ("tw10","cn50","tw85_spr","tw85_grid"):
            continue
        if s=="tw10":
            album=next(lookup.resolve(data,l["source"],l["pointer"])
                       for l in row["linked_records"] if l["source"]=="tw10_album")
            pairs={(d["graphic"],album["spr_original_segment_sha256"])}
        elif s=="cn50":
            raw=lookup.resolve(data,s,row["pointer"])
            pairs={(g["spr_group"],g["sha256"]) for g in raw["spr_groups"]}
        else:
            pairs={(g["graphic"],g["spr_sha256"]) for g in visual.get("motion_groups",[])}
        if not pairs:
            continue
        for graphic,digest in sorted(pairs):
            assert type(graphic) is int and graphic>0
            assert re.fullmatch(r"[0-9a-f]{64}",digest), (s,graphic,digest)
            fingerprints[digest].append({"row":i,"graphic":graphic})
        per_record[str(i)]=[{"graphic":g,"sha256":h} for g,h in sorted(pairs)]

    by_hash={}
    for digest,edges in sorted(fingerprints.items()):
        carriers={("tw85" if rows[e["row"]]["source"] in ("tw85_spr","tw85_grid")
                   else rows[e["row"]]["source"]) for e in edges}
        by_hash[digest]={"edges":edges,"carriers":sorted(carriers),
            "graphic_numbers":sorted({e["graphic"] for e in edges}),
            "literal_names":sorted({n for e in edges for n in rows[e["row"]]["labels"] if n})}

    reverse={}
    coverage=Counter()
    prior_grades=Counter()
    comparison=Counter()
    for key,edge in direct_index["tw75_to_tw85"].items():
        row=rows[int(key)]
        d=row["detail"]
        g=d["graphic"]
        name_matches={j for name in row["labels"] if name for j in grid_by_name.get(name,())}
        graphic_matches=grid_by_graphic.get(g,set())
        exact=name_matches & graphic_matches
        direct=bool(edge["exact_positions"])
        grade=("DIRECT_AND_GRID" if direct and exact else "DIRECT_ONLY" if direct
               else "GRID_STATIC_ROUTE_ONLY" if exact else "NO_EXACT_IN_EITHER")
        coverage[grade]+=1
        prior=d.get("review_portrait_reference") or {}
        prior_grade=prior.get("grade","NO_PRIOR_REFERENCE")
        prior_grades[prior_grade]+=1
        prior_positions=set(prior.get("exact_positions",[]))
        positions={record_position[str(j)] for j in exact}
        comparison["SAME_EXACT_POSITION_SET" if positions==prior_positions
                   else "DIFFERENT_EXACT_POSITION_SET"]+=1
        reverse[key]={"coverage":grade,"static_grid_exact_positions":sorted(exact),
            "grid_same_name_other_graphic_positions":sorted(name_matches-exact),
            "grid_same_graphic_other_name_positions":sorted(graphic_matches-exact),
            "prior_portrait_grade":prior_grade,"prior_exact_positions":sorted(prior_positions),
            "prior_positions_not_reproduced":sorted(prior_positions-positions),
            "new_static_positions":sorted(positions-prior_positions),
            "official_identity_verified":False}
    # Resource counts are exact observed SPR segment hashes only, not all
    # original art nor counts of distinct species.
    resource_census={}
    for s in ("tw10","cn50","tw85_grid","tw85_spr"):
        own={h for h,edges in fingerprints.items()
             if any(rows[e["row"]]["source"]==s for e in edges)}
        resource_census[s]={"positions_with_segment_reference":sum(
            rows[int(i)]["source"]==s for i in per_record),
            "distinct_segment_sha256":len(own)}
    return {"schema":"stoneage.pet.atlas_model_resource_index.r1",
        "scope":"Exact preserved SPR segment bytes, static route candidates and portrait reference comparison; no live native selector or identity merge.",
        "resource_census":resource_census,"resource_groups":by_hash,
        "record_segments":per_record,"grid_position_count":len(grid_by_position),
        "cross_carrier_exact_segment_hashes":sum(len(x["carriers"])>1 for x in by_hash.values()),
        "same_segment_multiple_literal_names":sum(len(x["literal_names"])>1 for x in by_hash.values()),
        "same_segment_multiple_graphic_numbers":sum(len(x["graphic_numbers"])>1 for x in by_hash.values()),
        "tw75_coverage_counts":dict(sorted(coverage.items())),
        "prior_portrait_grade_counts":dict(sorted(prior_grades.items())),
        "prior_exact_position_comparison":dict(sorted(comparison.items())),
        "tw75_static_comparison":reverse,"official_species_count":None,
        "official_identity_closures":0}


def cross_carrier_candidates(rows, resources):
    """Exact segment and literal label join; do not take transitive closure.

    A CN50 record may reference several segments and a TW85 grid position
    may reference multiple candidates. Preserve the actual shared hash on
    each edge. Matching labels add evidence, not official identity.
    """
    from collections import defaultdict, Counter
    def carrier(i):
        s=rows[i]["source"]
        return "tw85" if s in ("tw85_spr","tw85_grid") else s
    pairs=defaultdict(set)
    intersections=Counter()
    for digest, group in resources["resource_groups"].items():
        ids=sorted({e["row"] for e in group["edges"]})
        by_carrier=defaultdict(list)
        for i in ids:
            by_carrier[carrier(i)].append(i)
        keys=sorted(by_carrier)
        for n,a in enumerate(keys):
            for b in keys[n+1:]:
                intersections[a+":"+b]+=1
                for i in by_carrier[a]:
                    for j in by_carrier[b]:
                        pairs[tuple(sorted((i,j)))].add(digest)
    matches=defaultdict(list)
    grade_counts=Counter()
    pair_counts=defaultdict(Counter)
    for (i,j), hashes in sorted(pairs.items()):
        shared_names=sorted((set(rows[i]["labels"]) & set(rows[j]["labels"]))-{""})
        grade="EXACT_SEGMENT_AND_LITERAL_NAME" if shared_names else "EXACT_SEGMENT_NAME_UNRESOLVED"
        key=":".join(sorted((carrier(i),carrier(j))))
        grade_counts[grade]+=1
        pair_counts[key][grade]+=1
        matches[str(i)].append({"row":j,"grade":grade,"shared_sha256":sorted(hashes),"shared_names":shared_names})
        matches[str(j)].append({"row":i,"grade":grade,"shared_sha256":sorted(hashes),"shared_names":shared_names})
    census={}
    for s in ("tw10","cn50","tw85_grid","tw85_spr"):
        ids=[i for i,r in enumerate(rows) if r["source"]==s]
        with_edges=[i for i in ids if str(i) in matches]
        with_name=[i for i in with_edges if any(x["grade"]=="EXACT_SEGMENT_AND_LITERAL_NAME" for x in matches[str(i)])]
        multiple=[i for i in with_name if len({(carrier(x["row"]),tuple(x["shared_names"]))
                   for x in matches[str(i)] if x["shared_names"]})>1]
        census[s]={"positions":len(ids),"positions_with_cross_carrier_bytes":len(with_edges),
                   "positions_with_name_and_bytes":len(with_name),
                   "positions_with_multiple_named_carrier_label_sets":len(multiple)}
    return {"schema":"stoneage.pet.atlas_cross_carrier_candidates.r1",
            "scope":"Pairwise shared segment bytes and exact literal names; no transitive merge or inferred fields.",
            "distinct_shared_hashes_by_carrier_pair":dict(sorted(intersections.items())),
            "candidate_pair_counts_by_grade":dict(sorted(grade_counts.items())),
            "candidate_pair_counts_by_carrier_pair":{k:dict(sorted(v.items())) for k,v in sorted(pair_counts.items())},
            "source_position_census":census,"candidate_edges":dict(matches),
            "official_species_count":None,"official_identity_closures":0}


def resource_inheritance_summary(rows, resources, data):
    """Deduplicate exact segment hashes; retain original geometry exceptions.

    Counts refer to preserved resources, not species or playable assets.
    The original geometry records are evidence, not a synthetic frame policy.
    """
    sets = {s: set() for s in ("tw10", "cn50", "tw85_grid", "tw85_spr")}
    for key, segments in resources["record_segments"].items():
        source = rows[int(key)]["source"]
        if source in sets:
            sets[source].update(x["sha256"] for x in segments)
    tw10, cn50, grid, named = (sets[s] for s in sets)
    tw85 = grid | named
    visual = data["hf74"]
    group_ids = {i for p in visual["positions"].values() for i in p["group_ids"]}
    by_hash = {}
    for i in sorted(group_ids):
        g = visual["groups"][i]
        by_hash.setdefault(g["spr_sha256"], set()).add(g["status"])
    assert set(by_hash) == grid
    from collections import Counter
    counts = Counter("+".join(sorted(s)) for s in by_hash.values())
    exceptions = {}
    for geom in data["hf72"]["geometry_records"]:
        assert geom["width"] <= 0 or geom["height"] <= 0
        assert geom["rd_status"] == "HEADER_MATCH"
        assert geom["rd_width"] == geom["width"] and geom["rd_height"] == geom["height"]
        assert geom["rd_size"] == geom["size"] == 16
        assert geom["pixel_receipt_promoted"] is False
        for f in geom["frame_references"]:
            i = str(f["group_index"])
            assert i in group_ids
            g = visual["groups"][i]
            assert g["graphic"] == f["graphic"]
            assert g["status"] == "NO_COMPLETE_SEQUENCE"
            record = {
                "graphic": g["graphic"], "group_id": i, "bitmap": geom["bitmap"],
                "width": geom["width"], "height": geom["height"],
                "rd_size": geom["rd_size"], "rd_sha256": geom["rd_sha256"],
                "frame": f["frame"], "frame_count": f["frame_count"],
                "action": f["action"], "direction": f["direction"],
                "positions": [f"{p['program']}:{p['slot']}" for p in geom["named_positions"]],
                "geometry": geom["geometry"], "pixel_payload_present": False,
                "original_runtime_verified": False,
            }
            exceptions.setdefault(g["spr_sha256"], []).append(record)
    assert set(exceptions) == {h for h, s in by_hash.items() if "NO_COMPLETE_SEQUENCE" in s}
    return {
        "source_hash_counts": {s: len(v) for s, v in sets.items()},
        "tw85_union": len(tw85), "all_union": len(tw10 | cn50 | tw85),
        "tw10_not_cn50": len(tw10 - cn50), "cn50_not_tw85": len(cn50 - tw85),
        "tw85_new_over_cn50": len(tw85 - cn50), "tw85_named_not_grid": len(named - grid),
        "tw85_grid_hash_motion_status": dict(sorted(counts.items())),
        "nonpositive_geometry_by_hash": exceptions,
        "official_species_count": None, "original_runtime_verified": False,
    }


def runtime_residual_resources(data):
    """Retain earlier template-linked motion evidence outside named atlas rows."""
    v = data["hf74"]
    named = {i for p in v["positions"].values() for i in p["group_ids"]}
    out = {}
    for i, g in sorted(v["groups"].items()):
        if i in named or g["scope"] != "PET68_FULL_MOTION":
            continue
        assert g["status"] in ("STRICT_COMPLETE", "BOUNDED_COMPLETE")
        assert not g["geometry_indices"]
        out.setdefault(str(g["graphic"]), []).append({
            "group_id": i, "spr_sha256": g["spr_sha256"], "motion_status": g["status"],
        })
    assert sum(map(len, out.values())) == v["summary"]["residual_group_status"]["PET68_ALREADY_COVERED"]
    return out


def runtime_visual_reference(payload, *, source_version, actor, template):
    """Resolve a runtime pet's graphic against the preserved atlas.

    This is a read-only cross-carrier candidate resolver, not a renderer.
    The caller supplies a loaded version-qualified template and the owned
    actor; their identifiers and graphic values must agree. Names only
    annotate candidate records and never select, merge, or overwrite them.
    """
    if source_version != "recovered25":
        raise ValueError("unqualified runtime source version")
    ids = (actor.template_id.value, template.tempno, actor.variant_id.value)
    if any(type(v) is not int or v < 0 for v in ids):
        raise ValueError("invalid runtime pet identifiers")
    if ids[0] != ids[1]:
        raise ValueError("runtime pet/template identity mismatch")
    graphic = template.graphic_id
    state_graphic = actor.state.get("graphic_id")
    if (type(graphic) is not int or graphic <= 0 or
            type(state_graphic) is not int or state_graphic != graphic):
        raise ValueError("missing or inconsistent runtime graphic")
    rows = payload["rows"]
    resources = payload["model_resource_index"]
    inheritance = payload["resource_inheritance"]
    candidates = []
    for h, group in resources["resource_groups"].items():
        matching = [edge for edge in group["edges"] if edge["graphic"] == graphic]
        if not matching:
            continue
        refs = []
        for edge in matching:
            row = rows[edge["row"]]
            refs.append({
                "source": row["source"], "pointer": row["pointer"],
                "labels": row["labels"], "source_file": payload["sources"][row["source"]],
                "literal_template_name_match": bool(template.name and template.name in row["labels"]),
            })
        candidates.append({
            "spr_sha256": h, "graphic": graphic, "references": refs,
            "nonpositive_geometry": inheritance["nonpositive_geometry_by_hash"].get(h, []),
            "qualification": "CROSS_CARRIER_NUMERIC_GRAPHIC_CANDIDATE",
            "original_pixels_available": None,
            "same_deployment_identity_verified": False,
        })
    for g in payload["runtime_residual_resources"].get(str(graphic), []):
        candidates.append({
            "spr_sha256": g["spr_sha256"], "graphic": graphic,
            "references": [{
                "source": "hf74", "pointer": ["groups", g["group_id"]],
                "labels": [], "source_file": payload["sources"]["hf74"],
                "literal_template_name_match": False,
            }],
            "motion_status": g["motion_status"], "nonpositive_geometry": [],
            "qualification": "CROSS_CARRIER_NUMERIC_GRAPHIC_CANDIDATE_UNNAMED_ROUTE",
            "original_pixels_available": None,
            "same_deployment_identity_verified": False,
        })
    return {
        "source_version": source_version, "template_id": ids[0],
        "variant_id": ids[2], "graphic_id": graphic,
        "status": ("CROSS_CARRIER_CANDIDATES" if candidates else "NO_INDEXED_CANDIDATE"),
        "candidates": candidates, "selected_resource": None,
        "original_runtime_verified": False, "official_identity_verified": False,
    }


def runtime_roster_visual_references(payload, *, source_version, player, templates):
    """Read-only consumer of the persistent roster and versioned templates.

    Resolve each occupied slot separately; never collapse owned individuals
    sharing a model. Do not modify the roster or persist asset selections.
    An invalid slot, missing template or inconsistent graphic fails closed.
    """
    if source_version != "recovered25":
        raise ValueError("unqualified runtime source version")
    if player.default_pet_slot is not None and player.default_pet_slot not in player.pets:
        raise ValueError("default pet slot is not owned")
    result = []
    for slot, actor in sorted(player.pets.items()):
        if slot != actor.slot or type(slot.value) is not int or not 0 <= slot.value < 5:
            raise ValueError("invalid runtime roster slot")
        tid = actor.template_id.value
        if tid not in templates:
            raise ValueError("missing versioned pet template")
        reference = runtime_visual_reference(payload, source_version=source_version,
                                             actor=actor, template=templates[tid])
        result.append({"slot": slot.value, "default": slot == player.default_pet_slot,
                       "reference": reference})
    return result


def payload():
    manifest, data = lookup.load()
    rows = lookup.build(data)
    lookup.verify(manifest, data, rows)
    sources = {k: {"path": v["path"], "git_blob": v["git_blob"]}
               for k, v in manifest["sources"].items()}
    profiles = {}
    for row in rows:
        if row["source"] != "tw10":
            continue
        detail = row["detail"]
        path = detail["dossier_path"]
        assert path.startswith("research/pets/profiles/") and ".." not in Path(path).parts
        raw = (lookup.ROOT / path).read_bytes()
        source_row = lookup.resolve(data, row["source"], row["pointer"])
        current_blob = lookup.blob(raw)
        audit_blob = source_row["dossier_git_blob"]
        if detail["pet_id"] in PORTRAIT_SUPERSESSIONS:
            assert [audit_blob, current_blob] == PORTRAIT_SUPERSESSIONS[detail["pet_id"]]
        else:
            assert current_blob == audit_blob
        profile = json.loads(raw)
        assert profile["profile_id"] == detail["pet_id"]
        assert profile["names"]["original_client"] in row["labels"]
        assert profile["appearance"]["graphic_number"] == detail["graphic"]
        assert not profile["status"]["all_fields_historically_complete"]
        if detail["pet_id"] in PORTRAIT_SUPERSESSIONS:
            candidates = profile["appearance"]["cross_version_original_portrait_rd_candidates"]
            assert candidates["original_TW10_portrait_remains_missing"]
            assert candidates["original_TW10_source_RDto_appearance_portrait_not_backfilled"]
            assert len(candidates["TW85_saved_PC_higher_variants"]) == 2
            assert profile["appearance"]["portrait"]["source_rd_bitmap_number"] is None
        profiles[profile["profile_id"]] = {"path": path, "git_blob": current_blob, "historical_audit_git_blob": audit_blob, "profile": profile}
    late = late_profiles(rows, data)
    identity = model_identity_index(rows)
    resources = model_resource_index(rows,data,identity)
    return {
        "late_profiles": late,
        "model_identity_index": identity,
        "model_resource_index": resources,
        "cross_carrier_candidates": cross_carrier_candidates(rows,resources),
        "resource_inheritance": resource_inheritance_summary(rows,resources,data),
        "runtime_residual_resources": runtime_residual_resources(data),
        "profiles": profiles,
        "schema": "stoneage.pet.offline_source_atlas.r1",
        "summary": lookup.summary(rows),
        "fields": FIELDS,
        "historically_complete": False,
        "official_species_count": None,
        "original_pixels_included": False,
        "sources": sources,
        "rows": rows,
    }

def safe_json(data):
    # No source text can close the inert script element or inject HTML.
    return json.dumps(data, ensure_ascii=False, separators=(",", ":")).replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")

PAGE = """<!doctype html>
<html lang="zh-Hans"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'none'; img-src 'none'; base-uri 'none'; form-action 'none'">
<title>石器时代｜离线宠物来源档案 R1</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f4f3ef;color:#262820;font:15px/1.55 system-ui,sans-serif}header{background:#293c34;color:white;padding:22px 28px}h1{font-size:24px;margin:0 0 6px}main{padding:18px 24px;max-width:1450px;margin:auto}.notice{padding:12px;background:#fff4d8;border:1px solid #e5d5a5;margin-bottom:15px}.controls{display:flex;gap:8px;flex-wrap:wrap;align-items:center}input,select,button{font:inherit;padding:8px;border:1px solid #a8aca4;border-radius:5px;background:white;color:#26392f}input{flex:1;min-width:200px}.layout{display:grid;grid-template-columns:minmax(250px,1fr) minmax(0,2fr);gap:15px;margin-top:14px}.panel{background:white;padding:15px;border:1px solid #ddd;border-radius:7px;min-width:0}#list button{display:block;width:100%;text-align:left;margin:5px 0;overflow-wrap:anywhere}button:hover,button:focus{border-color:#2d6d50}pre{font:13px/1.5 ui-monospace,monospace;white-space:pre-wrap;overflow-wrap:anywhere;background:#f5f5f1;padding:12px}h2{font-size:19px;margin:0}h3{font-size:15px;margin:16px 0 4px}small{color:#555}ul{padding-left:20px;overflow-wrap:anywhere}@media(max-width:760px){.layout{grid-template-columns:1fr}main{padding:12px}}
.data-table{border-collapse:collapse;width:100%;font-size:13px;margin:6px 0 14px}.data-table th,.data-table td{border:1px solid #dedfd9;text-align:left;padding:5px 7px;overflow-wrap:anywhere}.data-table th{background:#eeefe9}.panel{overflow-x:auto}</style><header><h1>石器时代 · 宠物来源档案</h1>离线研究入口 R1 ｜ 原版经典 PC ｜ 来源位置互相独立</header>
<main><div class="notice">本页是来源记录整合，不是全量官服物种图鉴。没有原图像文件；图像哈希和动作引用不等于可观看原图。正式身份、初值、成长、技能和取得没有同部署证据时仍为未知。</div>
<div id="summary"></div><div class="controls"><input id="query" aria-label="搜索名称或来源编号" placeholder="名称或精确来源编号"><select id="source" aria-label="来源"><option value="">全部来源</option></select><button id="prev">上一页</button><button id="next">下一页</button><span id="page"></span></div>
<div class="layout"><section class="panel"><h2>来源记录</h2><div id="list"></div></section><section class="panel" id="detail"><h2>选择左侧记录</h2><p>显示证据与字段缺口，不把相同名称合并为物种。</p></section></div></main>
<script type="application/json" id="data">__DATA__</script>
<script>
"use strict";
const d=JSON.parse(document.getElementById("data").textContent);
const el=id=>document.getElementById(id), pageSize=40;
let page=0, matches=[];
function make(tag,text,parent){const n=document.createElement(tag);n.textContent=text;parent.appendChild(n);return n;}
function json(parent,title,value){if(value===undefined||value===null)return;make("h3",title,parent);make("pre",JSON.stringify(value,null,2),parent);}
function label(r){return r.labels.join(" / ")||"（无名称，保留来源位置）";}
for(const [k,v] of Object.entries(d.summary.by_source)){const o=make("option",k+" · "+v,el("source"));o.value=k;}
el("summary").textContent=d.summary.source_record_occurrences+" 个来源位置 · "+d.summary.literal_labels+" 个不同字面 · 官服正式物种数未知";
const mi=d.model_identity_index, mr=d.model_resource_index, cc=d.cross_carrier_candidates, riSummary=d.resource_inheritance;
make("p","各来源不同图号（不相加为物种数）： "+Object.entries(mi.source_local_census).map(([k,v])=>k+" "+v.distinct_graphic_numbers).join(" ｜ "),el("summary"));
make("p","TW75 对 TW85 字面名称与图号候选："+Object.entries(mi.reverse_grade_counts).map(([k,v])=>k+" "+v).join(" ｜ "),el("summary"));
make("p","加入静态图鉴位置对照："+Object.entries(mr.tw75_coverage_counts).map(([k,v])=>k+" "+v).join(" ｜ "),el("summary"));
make("p","跨载体完全相同SPR段指纹："+mr.cross_carrier_exact_segment_hashes+"；不是物种数。",el("summary"));
make("p","资源指纹去重：台湾1.0 "+riSummary.source_hash_counts.tw10+" ｜ 大陆5.0 "+riSummary.source_hash_counts.cn50+" ｜ 台湾8.5 "+riSummary.tw85_union+" ｜ 合并 "+riSummary.all_union+"。早期未被后期覆盖数："+riSummary.tw10_not_cn50+" / "+riSummary.cn50_not_tw85+"。",el("summary"));
make("p","台湾8.5静态图鉴动作证据："+Object.entries(riSummary.tw85_grid_hash_motion_status).map(([k,v])=>k+" "+v).join(" ｜ ")+"；非正尺寸原记录不补图，原客户端处理方式未证。",el("summary"));

function table(parent,title,headers,rows){
 make("h3",title,parent);if(!rows.length){make("p","本来源无合格记录（不等于历史不存在）",parent);return;}
 const t=make("table","",parent);t.className="data-table";
 const head=make("tr","",make("thead","",t));for(const h of headers)make("th",h,head);
 const body=make("tbody","",t);for(const row of rows){const tr=make("tr","",body);for(const v of row)make("td",v==null?"未证":String(v),tr);}
}
function showLate(p,r){
 const v=d.late_profiles["TW75-TEMPLATE-"+r.detail.template_id];
 make("h3","独立高版本来源档案 · "+v.source_observation_id,p);
 make("p","标称台湾7.5的保存主表，版本归属和官服投放未认证。相同名称模板保持分开。",p);
 table(p,"原始主表字段",["字段","原值"],[
 ["名称",v.original_name],["模板号",v.template_id],["物理行",v.physical_line],["原图号",v.graphic],
 ["属性原四槽（未改写）",v.claimed_elements_raw.join(" / ")],["内部基础四槽",v.claimed_internal_base.join(" / ")],
 ["initnum",v.claimed_initnum],["lvup原字面",v.claimed_lvup_literal],["对照主档资格",v.comparison_grade]]);
 const fmt=a=>a.join("–");
 table(p,"条件一级面板范围（非原服实值）",["血量","攻击","防御","敏捷"],[v.conditional_panel_level1.map(fmt)]);
 table(p,"条件每级内部增量（非面板成长率）",["体力","力量","耐力","敏捷"],[v.conditional_internal_increment.map(fmt)]);
 make("p","条件模型以该模板和后期PC算法计算各项边际范围；各项最大值不能直接相加为总成长，原服成长率未证。",p);
 table(p,"配置技能槽（保存档同指纹具名定义，不是出生技能）",["槽","ID","名称","同档学习配置"],v.saved_named_skill_slots.map(s=>[s.slot_index,s.skill_id,s.name,s.saved_skillshop_reference?.qualification||"未证"]));
 make("p","标称主表原技能槽："+v.claimed_skill_slots.map(x=>x==null?"空":x).join(" / ")+"；实际出生、可学资格仍未证。",p);
 table(p,"保存档取得／地图配置（非正式抓捕证明）",["地图号","地图名候选","坐标原范围","等级","实例","宠标记","权重原值"],v.positive_routes.map(x=>[x.floor_id,x.map_name_candidate,x.rectangle.join(", ")+(x.inverted_rectangle?"（反向）":""),x.level.join("–"),x.instance_id,x.instance_pet_flag,x.area_group_weight+" / "+x.group_enemy_weight]));
 make("p","保存档奖励实例："+(v.saved_reward_instance_id==null?"未证":v.saved_reward_instance_id)+"；上述遇敌和奖励配置不等于官服实际取得。",p);
 if(v.dated_family_references.length)table(p,"同期宠物系别参考",["系别","日期","相容状态"],v.dated_family_references.map(x=>[x.family,x.source_date,x.element_status]));
 json(p,"取得缺件分类",v.acquisition_gap);
 json(p,"正式原服字段（未证为 null）",v.formal_fields);
 json(p,"原始行及模型来源",{row_sha256:v.row_sha256,selected_row_sha256:v.selected_row_sha256,selected_field_conflicts:v.selected_field_conflicts,model_sources:v.conditional_model_sources,visual_reference_grade:v.visual_reference_grade,original_pixels_included:v.original_pixels_included});
}

function show(r){
 const p=el("detail");p.replaceChildren();make("h2",label(r),p);
 make("p","来源："+r.source+" ｜ "+r.role,p);
 json(p,"来源定位与编号",{pointer:r.pointer,source_keys:r.source_keys,source_file:d.sources[r.source]});
 make("h3","正式字段验收（非本页已完成项）",p);
 const u=make("ul","",p);for(const field of d.fields)make("li",field+"：参见下方来源数据；缺同部署原证不得晋升为正式字段",u);
 if(r.source==="tw75"&&r.detail)showLate(p,r);
 if(r.source==="tw10"&&r.detail){
  const q=d.profiles[r.detail.pet_id], f=q.profile;
  json(p,"原零售档案编号与来源",{id:f.profile_id,version:f.version_scope,path:q.path,git_blob:q.git_blob,historical_audit_git_blob:q.historical_audit_git_blob});
  json(p,"名称、系列与官服身份",{names:f.names,family:f.encyclopedia.category_or_family,identity:f.actual_official_pet_identity});
  json(p,"属性与一级初值范围（null = 未证）",f.combat_stats);
  json(p,"成长与算法（null = 未证）",f.growth);
  json(p,"原生技能（null = 未证）",f.skills);
  json(p,"捕捉和其他取得（null = 未证）",f.acquisition);
  json(p,"图鉴、头像及动作原证索引",{encyclopedia:f.encyclopedia,appearance:f.appearance});
  json(p,"融合／进化／骑乘",f.pet_systems);
  json(p,"私人观察凭证（本页不含原图）",f.provenance);
  json(p,"独立同期及后期字段参考，不回填官方值",r.detail.field_reference);
  json(p,"仍需证据",f.next_evidence_gap);
 }
 const ri=d.rows.indexOf(r), graphics=mi.record_graphics[String(ri)]||[];
 if(graphics.length){
  make("h3","本来源图号组（不合并身份）",p);
  for(const g of graphics){const ids=mi.source_local_graphic_groups[r.source][String(g)];
   table(p,"图号 "+g,["名称","来源定位"],ids.map(i=>[label(d.rows[i]),JSON.stringify(d.rows[i].pointer)]));}
 }
 const reverse=mi.tw75_to_tw85[String(ri)];
 if(reverse){make("h3","TW85 对照候选 · "+reverse.grade,p);
  for(const [key,heading] of [["exact_positions","同名同图号"],["same_name_other_graphic_positions","同名不同图号"],["same_graphic_other_name_positions","同图号不同名称"]]){
   table(p,heading,["名称","图号","来源定位"],reverse[key].map(i=>[label(d.rows[i]),d.rows[i].detail.graphic,JSON.stringify(d.rows[i].pointer)]));}}
 const segments=mr.record_segments[String(ri)]||[];
 if(segments.length){table(p,"已保存SPR资源指纹",["图号","SHA-256","载体","不同名称"],segments.map(s=>[s.graphic,s.sha256,mr.resource_groups[s.sha256].carriers.join(" / "),mr.resource_groups[s.sha256].literal_names.join(" / ")]));}
 const geometry=[...new Set(segments.map(s=>s.sha256))].flatMap(h=>riSummary.nonpositive_geometry_by_hash[h]||[]);
 if(geometry.length){
  make("p","原始非正尺寸RD，只有16字节文件头，无像素负载；不是待下载图片。不补图，原客户端播放语义未证。",p);
  table(p,"异常原始帧（从0计）",["图号","位图","宽×高","帧","原RD SHA-256","静态图鉴位置"],geometry.map(g=>[g.graphic,g.bitmap,g.width+" × "+g.height,g.frame+" / "+g.frame_count,g.rd_sha256,g.positions.join(" / ")]));
 }
 const staticRef=mr.tw75_static_comparison[String(ri)];
 if(staticRef){make("h3","静态图鉴位置对照 · "+staticRef.coverage,p);
  table(p,"同名同图号静态路径（不等于执行选择器）",["名称","程序位置","头像别名"],staticRef.static_grid_exact_positions.map(i=>[label(d.rows[i]),d.rows[i].detail.program+":"+d.rows[i].detail.slot,d.rows[i].detail.portrait_alias]));
  json(p,"原有头像参考与复算差异",{prior_grade:staticRef.prior_portrait_grade,prior_positions:staticRef.prior_exact_positions,not_reproduced:staticRef.prior_positions_not_reproduced,new_static_positions:staticRef.new_static_positions});}
 const cross=cc.candidate_edges[String(ri)]||[];
 if(cross.length){table(p,"跨版本共享资源候选（不合并身份）",["名称","来源","匹配资格","共同指纹"],cross.map(e=>[label(d.rows[e.row]),d.rows[e.row].source,e.grade,e.shared_sha256.join(" / ")]));}
 json(p,"现存来源字段和视觉证据索引",r.detail);
 json(p,"关联来源及资格（本地仓库路径可追溯）",r.linked_records.map(x=>({source:x.source,pointer:x.pointer,qualification:x.qualification,file:d.sources[x.source]})));
}
function render(){
 const q=el("query").value.trim().toLocaleLowerCase(), src=el("source").value;
 matches=d.rows.filter(r=>(!src||r.source===src)&&(!q||r.labels.some(n=>n.toLocaleLowerCase().includes(q))||r.source_keys.some(n=>n.toLocaleLowerCase()===q)));
 const pages=Math.max(1,Math.ceil(matches.length/pageSize));page=Math.min(Math.max(page,0),pages-1);
 el("page").textContent=matches.length+" 条 · "+(page+1)+"/"+pages;
 el("prev").disabled=page===0;el("next").disabled=page===pages-1;
 const list=el("list");list.replaceChildren();
 for(const r of matches.slice(page*pageSize,(page+1)*pageSize)){const b=make("button",label(r)+" ｜ "+r.source,list);b.type="button";b.onclick=()=>show(r);}
}
el("query").oninput=el("source").onchange=()=>{page=0;render();};
el("prev").onclick=()=>{page--;render();};el("next").onclick=()=>{page++;render();};render();
</script></html>
"""

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, required=True)
    args=p.parse_args()
    data=payload()
    args.output.write_text(PAGE.replace("__DATA__", safe_json(data), 1), encoding="utf-8")
    print(json.dumps(data["summary"], ensure_ascii=False))

if __name__=="__main__":
    main()
