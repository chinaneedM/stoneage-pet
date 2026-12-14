"""Build a model-resource field dossier from the verified existing atlas.

Exact segment identity is resource identity, not a claim of visual equivalence
or official species identity. Keep every field observation source qualified.
"""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
from tempfile import TemporaryDirectory

FIELD_KEYS = ("elements", "initial", "growth", "skills", "capture", "other_acquisition")
SOURCE_PRIORITY = {"tw85_spr": 0, "tw85_grid": 1, "cn50": 2, "tw10": 3}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def row_ref(row, i):
    return dict(row=i, source=row["source"], pointer=row["pointer"], labels=row["labels"])


def coverage(record):
    return [k for k in FIELD_KEYS if record.get(k) is not None]


def tw75_fields(p):
    # A null value differs from an empty configured slot list. These are
    # claimed master values or conditional calculations, not official fields.
    return dict(elements=p["claimed_elements_raw"],
                initial=dict(internal_base=p["claimed_internal_base"],
                             initnum=p["claimed_initnum"],
                             conditional_internal=p["conditional_internal_level1"],
                             conditional_panel=p["conditional_panel_level1"]),
                growth=dict(lvup_literal=p["claimed_lvup_literal"],
                            conditional_increment=p["conditional_internal_increment"],
                            conditional_total=p["conditional_panel_total_growth"]),
                skills=dict(claimed_slots=p["claimed_skill_slots"],
                            saved_named_slots=p["saved_named_skill_slots"]),
                capture=p["positive_routes"] or None,
                other_acquisition=dict(saved_reward_instance_id=p["saved_reward_instance_id"],
                                       dated_family_references=p["dated_family_references"])
                if p["saved_reward_instance_id"] is not None or p["dated_family_references"] else None)


def tw10_fields(row):
    f=row["detail"]["field_reference"]
    ratios=f["waei_2001_ratios"]
    later=f["later_candidates"]
    return dict(elements=dict(period_ratios=ratios,later_candidates=later,
                              status=f["element_status"]) if ratios or later else None,
                initial=None,growth=None,skills=None,
                capture=f["acquisition_witnesses"] or None,
                other_acquisition=f["period_starter_witness"])


def build_catalog(payload):
    rows=payload["rows"]
    resources=payload["model_resource_index"]
    direct=payload["model_identity_index"]["tw75_to_tw85"]
    static=resources["tw75_static_comparison"]
    segments=resources["record_segments"]
    groups={}
    for digest, group in sorted(resources["resource_groups"].items()):
        require(len(digest)==64 and all(c in "0123456789abcdef" for c in digest),"invalid digest")
        members=[]
        for e in sorted(group["edges"],key=lambda e:(SOURCE_PRIORITY[rows[e["row"]]["source"]],e["row"],e["graphic"])):
            i,g=e["row"],e["graphic"]
            require(dict(graphic=g,sha256=digest) in segments[str(i)],"resource inverse mismatch")
            members.append(dict(**row_ref(rows[i],i),graphic=g,
                                multi_resource_position=len(segments[str(i)])>1))
        groups[digest]=dict(resource_sha256=digest, members=members,
                            graphic_numbers=group["graphic_numbers"],
                            labels=group["literal_names"],
                            preferred_resource_source=members[0]["source"],
                            historical_field_observations=[],
                            canonical_pet_id=None, unified_game_fields=None)
    unresolved=[]
    counts=Counter()
    # No resource merging through multi-segment rows; candidate edges remain
    # separate and carry exact original source position and graphic.
    for i,row in enumerate(rows):
        if row["source"]=="tw10":
            ss=segments[str(i)]
            require(len(ss)==1,"TW10 direct group cardinality")
            fields=tw10_fields(row)
            if coverage(fields):
                groups[ss[0]["sha256"]]["historical_field_observations"].append(
                    dict(**row_ref(row,i),grade="TW10_PERIOD_AND_LATER_REFERENCES_NOT_SAME_DEPLOYMENT",
                         fields=fields,source_links=row["linked_records"]))
            counts["tw10_positions"]+=1
        elif row["source"]=="tw75":
            detail=row["detail"]
            p=payload["late_profiles"]["TW75-TEMPLATE-"+str(detail["template_id"])]
            require(p["source_position"]==row["pointer"][-1] and p["graphic"]==detail["graphic"],
                    "claimed master pointer mismatch")
            fields=tw75_fields(p)
            targets=sorted(set(direct[str(i)]["exact_positions"]) |
                           set(static[str(i)]["static_grid_exact_positions"]))
            candidate=defaultdict(set)
            for j in targets:
                require(set(row["labels"]) & set(rows[j]["labels"]),"literal name drift")
                for s in segments.get(str(j),[]):
                    if s["graphic"]==p["graphic"]:
                        candidate[s["sha256"]].add(j)
            obs=dict(**row_ref(row,i),template_id=p["template_id"],graphic=p["graphic"],
                     row_sha256=p["row_sha256"],grade=p["comparison_grade"],fields=fields,
                     source_links=row["linked_records"])
            if len(candidate)==1:
                digest,positions=next(iter(candidate.items()))
                groups[digest]["historical_field_observations"].append(
                    dict(**obs,resource_binding="EXACT_LITERAL_NAME_GRAPHIC_UNIQUE_RESOURCE_CANDIDATE",
                         matching_positions=sorted(positions)))
                counts["tw75_unique_resource_candidate"]+=1
            else:
                reason="MULTIPLE_RESOURCE_CANDIDATES" if candidate else "NO_EXACT_RESOURCE_CANDIDATE"
                unresolved.append(dict(**obs,reason=reason,
                    candidate_resources={k:sorted(v) for k,v in sorted(candidate.items())}))
                counts[reason]+=1
    for group in groups.values():
        obs=group["historical_field_observations"]
        group["field_observation_counts"]={k:sum(k in coverage(o["fields"]) for o in obs)
                                           for k in FIELD_KEYS}
        # Compare within the claimed TW75 lane only. Do not equate differently
        # qualified historical values or compute a canonical gameplay value.
        late=[o["fields"] for o in obs if o["source"]=="tw75"]
        group["tw75_differing_fields"]=[k for k in FIELD_KEYS if len({
            json.dumps(o[k],sort_keys=True,ensure_ascii=False)
            for o in late if o[k] is not None})>1]
    require(sum(counts[k] for k in ("tw75_unique_resource_candidate","MULTIPLE_RESOURCE_CANDIDATES",
                                   "NO_EXACT_RESOURCE_CANDIDATE"))==len(direct),"TW75 coverage")
    require(len(groups)==len(resources["resource_groups"]),"resource cardinality")
    summary=dict(resource_groups=len(groups),
                 groups_with_field_observations=sum(bool(g["historical_field_observations"]) for g in groups.values()),
                 groups_with_tw75_conflicts=sum(bool(g["tw75_differing_fields"]) for g in groups.values()),
                 field_group_coverage={k:sum(g["field_observation_counts"][k]>0 for g in groups.values()) for k in FIELD_KEYS},
                 position_counts=dict(sorted(counts.items())),
                 official_species_count=None,canonical_gameplay_values_assigned=0)
    return dict(schema="stoneage.pet.model-resource-field-dossiers.r1",summary=summary,
                source_manifest=payload["sources"],resource_dossiers=groups,
                unresolved_tw75=unresolved,official_identity_verified=False,
                full_visual_equivalence_verified=False,original_pixels_included=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--write",type=Path,required=True)
    a=p.parse_args()
    from replay_pinned_atlas import ROOT,LOCK,git,stage
    import stoneage_pet_offline_atlas as atlas
    lock=json.loads(LOCK.read_text())
    archive=lock["archive"]
    require(git(a.archive,"rev-parse","HEAD")==archive["commit"] and
            git(a.archive,"rev-parse","HEAD^{tree}")==archive["tree"],"archive identity")
    with TemporaryDirectory() as tmp:
        work=Path(tmp)
        for row in archive["files"]:
            stage(a.archive,work,row)
        for row in lock["active_code"]:
            stage(ROOT,work,row)
        old=atlas.lookup.ROOT
        atlas.lookup.ROOT=work
        try:
            payload=atlas.payload()
        finally:
            atlas.lookup.ROOT=old
        require(len(payload["rows"])==lock["expected"]["atlas_source_positions"],"atlas coverage")
        report=build_catalog(payload)
    a.write.write_text(json.dumps(report,ensure_ascii=False,sort_keys=True,indent=2)+"\n")
    print("PET_MODEL_FIELD_DOSSIERS",json.dumps(report["summary"],ensure_ascii=False,sort_keys=True))


if __name__=="__main__":
    main()
