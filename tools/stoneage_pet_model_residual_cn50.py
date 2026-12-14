"""Extend accepted model dossiers with independent residual and CN50 evidence.

Numeric-only edges and period name-linked fields are not official identity.
Do not modify accepted resource groups, TW75 observations or raw values.
"""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from stoneage_pet_model_field_dossiers import build_catalog, require, row_ref


def build_extension(payload, original):
    rows=payload["rows"]
    groups=original["resource_dossiers"]
    numeric=defaultdict(set)
    names=defaultdict(set)
    for digest,g in groups.items():
        for n in g["graphic_numbers"]:
            numeric[n].add(digest)
        for n in g["labels"]:
            names[n].add(digest)
    residual=[]
    for o in original["unresolved_tw75"]:
        g=numeric[o["graphic"]]
        n=set().union(*(names[x] for x in o["labels"]))
        overlap=g & n
        # Shared hash-level name and number may still originate in distinct
        # member rows; preserve provenance and never infer a direct join.
        grade=("HASH_LEVEL_INTERSECTION_REQUIRES_REVIEW" if overlap else
               "NUMBER_AND_NAME_DISAGREE" if g and n else
               "NUMBER_ONLY" if g else "NAME_ONLY" if n else "NO_CANDIDATE")
        residual.append(dict(row=o["row"],template_id=o["template_id"],
                             source_pointer=o["pointer"],labels=o["labels"],
                             graphic=o["graphic"],grade=grade,
                             numeric_resources=sorted(g),literal_name_resources=sorted(n),
                             intersection=sorted(overlap),resolved=False))
    # CN50 named compiled album is a source-local route, not a game server.
    # Use only explicit existing period catalogue/fusion links, never free text
    # search, cross-name expansion or the numeric-only TW75 residual edges.
    by_position={(r["source"],tuple(r["pointer"])):i for i,r in enumerate(rows)}
    require(len(by_position)==len(rows),"duplicate source pointer")
    cn50=[]
    attached=defaultdict(list)
    unresolved=[]
    for i,row in enumerate(rows):
        if row["source"]!="cn50":
            continue
        edges=payload["model_resource_index"]["record_segments"][str(i)]
        candidates=sorted({e["sha256"] for e in edges})
        require(candidates and all(h in groups for h in candidates),"CN50 resource")
        references=[]
        for link in row["linked_records"]:
            source=link["source"]
            if source not in ("sina2003","fusion2003"):
                continue
            j=by_position.get((source,tuple(link["pointer"])))
            require(j is not None,"period source pointer")
            witness=rows[j]
            require(bool(set(row["labels"]) & set(witness["labels"])) or source=="fusion2003",
                    "period name association drift")
            if source=="sina2003":
                detail=witness["detail"]
                fields=dict(reported_elements=detail["reported_elements"],
                            acquisition_cell_present=detail["level_one_acquisition_cell_has_text"],
                            innate_skill_cell_present=detail["innate_skill_cell_has_text"])
            else:
                # Panel samples retain source pointer, not a calculated
                # initial range or species-level innate skill.
                fields=None
            references.append(dict(**row_ref(witness,j),qualification=link["qualification"],
                                   observed_fields=fields))
        entry=dict(**row_ref(row,i),candidate_resources=candidates,
                   period_references=references,official_deployment_verified=False)
        cn50.append(entry)
        if references:
            if len(candidates)==1:
                attached[candidates[0]].append(i)
            else:
                unresolved.append(i)
    counts=dict(residual_grades=dict(sorted(Counter(x["grade"] for x in residual).items())),
                cn50_positions=len(cn50),
                cn50_with_period_reference=sum(bool(x["period_references"]) for x in cn50),
                cn50_unique_resource_reference_positions=sum(map(len,attached.values())),
                cn50_multi_resource_reference_positions=len(unresolved),
                resource_groups_with_cn50_reference=len(attached),
                catalogue_references=sum(l["source"]=="sina2003" for x in cn50 for l in x["period_references"]),
                fusion_panel_references=sum(l["source"]=="fusion2003" for x in cn50 for l in x["period_references"]))
    require(counts["cn50_with_period_reference"]==
            counts["cn50_unique_resource_reference_positions"]+len(unresolved),"CN50 partition")
    require(len(residual)==len(original["unresolved_tw75"]),"residual partition")
    return dict(schema="stoneage.pet.model-field-residual-and-cn50.r1",
                summary=counts,residual_tw75=residual,cn50_observations=cn50,
                cn50_single_resource_observation_rows=dict(sorted(attached.items())),
                cn50_multi_resource_observation_rows=unresolved,
                official_species_count=None,canonical_gameplay_values_assigned=0)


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
        original=build_catalog(payload)
        require(len(original["resource_dossiers"])==1313 and
                len(original["unresolved_tw75"])==43,"accepted baseline")
        report=build_extension(payload,original)
    a.write.write_text(json.dumps(report,ensure_ascii=False,sort_keys=True,indent=2)+"\n")
    print("PET_RESIDUAL_CN50",json.dumps(report["summary"],ensure_ascii=False,sort_keys=True))


if __name__=="__main__":
    main()
