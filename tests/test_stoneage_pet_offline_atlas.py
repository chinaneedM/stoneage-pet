import json
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import stoneage_pet_offline_atlas as atlas

class AtlasTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data=atlas.payload()

    def test_all_existing_primary_source_positions(self):
        d=self.data
        self.assertEqual(len(d["rows"]), 5924)
        self.assertEqual(d["summary"]["literal_labels"], 1046)
        self.assertEqual(d["summary"]["unlabelled_source_occurrences"], 16)
        self.assertEqual(len(d["sources"]), 98)
        self.assertFalse(d["historically_complete"])
        self.assertFalse(d["original_pixels_included"])
        self.assertIsNone(d["official_species_count"])
        self.assertTrue(all(not x["official_same_deployment_identity_verified"] for x in d["rows"]))
        self.assertEqual(len({(x["source"],tuple(x["pointer"])) for x in d["rows"]}),5924)

    def test_versioned_field_access(self):
        d=self.data
        tw=[x for x in d["rows"] if x["source"]=="tw10"]
        late=[x for x in d["rows"] if x["source"]=="tw75"]
        self.assertEqual(len(tw),124)
        self.assertEqual(len(d["profiles"]),124)
        self.assertEqual({k for k,v in d["profiles"].items() if v["git_blob"] != v["historical_audit_git_blob"]}, set(atlas.PORTRAIT_SUPERSESSIONS))
        for k in atlas.PORTRAIT_SUPERSESSIONS:
            f=d["profiles"][k]["profile"]["appearance"]
            self.assertIsNone(f["portrait"]["source_rd_bitmap_number"])
            self.assertEqual(len(f["cross_version_original_portrait_rd_candidates"]["TW85_saved_PC_higher_variants"]),2)
        w=d["profiles"]["PET-000001"]["profile"]
        self.assertEqual(w["names"]["original_client"],"烏力")
        self.assertEqual(w["appearance"]["graphic_number"],100250)
        self.assertEqual(w["appearance"]["action_sequences"]["source_sequences"],56)
        self.assertIsNone(w["combat_stats"]["initial_stat_ranges"]["minimum"]["derived_hp"])
        self.assertIsNone(w["acquisition"]["original_capture"]["map_name"])
        self.assertFalse(w["status"]["all_fields_historically_complete"])
        self.assertEqual(len(late),467)
        self.assertTrue(all("field_reference" in x["detail"] for x in tw))
        self.assertTrue(all({"conditional_lv1_panel","conditional_per_level_internal","elements","skill_slots","saved_mixed25_acquisition"} <= set(x["detail"]) for x in late))
        self.assertTrue(all(x["source"] in d["sources"] for x in d["rows"]))
        self.assertTrue(all(l["source"] in d["sources"] for x in d["rows"] for l in x["linked_records"]))

    def test_late_source_profiles(self):
        p=self.data["late_profiles"]
        self.assertEqual(len(p),467)
        self.assertEqual(len({x["original_name"] for x in p.values()}),438)
        self.assertEqual(sum(x["comparison_grade"]=="EXACT_SHARED_TEMPLATE_ROW" for x in p.values()),440)
        self.assertEqual(sum(x["comparison_grade"]=="SAME_ID_NONIDENTICAL_ROW" for x in p.values()),26)
        self.assertEqual(sum(x["comparison_grade"]=="NO_SAME_ID_IN_SELECTED_MIXED25_TABLE" for x in p.values()),1)
        self.assertEqual(sum(len(x["saved_named_skill_slots"]) for x in p.values()),941)
        self.assertEqual(sum(bool(x["positive_routes"]) for x in p.values()),123)
        self.assertEqual(sum(any(r["instance_pet_flag"]==1 for r in x["positive_routes"]) for x in p.values()),118)
        self.assertEqual(sum(any(r["instance_pet_flag"]==1 and r["level"][0]<=1<=r["level"][1] for r in x["positive_routes"]) for x in p.values()),94)
        self.assertEqual(sum(x["saved_reward_instance_id"] is not None for x in p.values()),36)
        self.assertTrue(all(all(v is None for v in x["formal_fields"].values()) for x in p.values()))
        self.assertTrue(all(not x["official_identity_verified"] and not x["original_pixels_included"] for x in p.values()))
        w=p["TW75-TEMPLATE-1"]
        self.assertEqual(w["original_name"],"烏力")
        self.assertEqual(w["conditional_panel_level1"],[[12,18],[1,2],[1,3],[2,3]])
        self.assertEqual(len(w["positive_routes"]),65)
        self.assertEqual(w["saved_named_skill_slots"][0]["name"],"攻擊")
        self.assertTrue(all("rectangle" in r and "instance_id" in r and "area_source_line" in r for r in w["positive_routes"]))
        self.assertIsNone(w["conditional_panel_total_growth"])

    def test_model_identity_index_preserves_all_source_positions(self):
        d=self.data
        idx=d["model_identity_index"]
        self.assertIsNone(idx["official_species_count"])
        self.assertEqual(idx["official_identity_closures"],0)
        for source,census in idx["source_local_census"].items():
            groups=idx["source_local_graphic_groups"][source]
            observed=set()
            for graphic,positions in groups.items():
                self.assertTrue(positions)
                self.assertEqual(len(set(positions)),len(positions))
                for i in positions:
                    row=d["rows"][i]
                    self.assertEqual(row["source"],source)
                    self.assertIn(int(graphic),idx["record_graphics"][str(i)])
                    observed.add(i)
            self.assertEqual(census["distinct_graphic_numbers"],len(groups))
            self.assertEqual(census["positions_with_direct_graphic"],len(observed))
            self.assertEqual(census["source_positions"],sum(r["source"]==source for r in d["rows"]))
            self.assertEqual(census["positions_without_direct_graphic"],census["source_positions"]-len(observed))
        self.assertEqual(idx["source_local_census"]["tw10"]["positions_with_direct_graphic"],124)
        self.assertEqual(idx["source_local_census"]["tw75"]["positions_with_direct_graphic"],467)
        self.assertEqual(len(idx["tw75_to_tw85"]),467)
        self.assertEqual(sum(idx["reverse_grade_counts"].values()),467)
        self.assertEqual(idx["compiled_only_positions_not_promoted"],{
            s:sum(r["source"]==s for r in d["rows"]) for s in ("tw85_grid","cn85_original")})
        native=[(j,r) for j,r in enumerate(d["rows"]) if r["source"]=="tw85_spr"
                and str(j) in idx["record_graphics"]]
        for i,edge in idx["tw75_to_tw85"].items():
            row=d["rows"][int(i)]
            expected_name={j for j,r in native if (set(row["labels"])-{""}) & set(r["labels"])}
            expected_graphic={j for j,r in native if row["detail"]["graphic"] in idx["record_graphics"][str(j)]}
            exact=expected_name & expected_graphic
            self.assertEqual(set(edge["exact_positions"]),exact)
            self.assertEqual(set(edge["same_name_other_graphic_positions"]),expected_name-exact)
            self.assertEqual(set(edge["same_graphic_other_name_positions"]),expected_graphic-exact)
        print("MODEL_IDENTITY_CENSUS",json.dumps({k:idx[k] for k in ("source_local_census","reverse_grade_counts","compiled_only_positions_not_promoted","official_species_count")},sort_keys=True))

    def test_same_model_is_not_automatically_same_pet(self):
        def row(source,name,graphic=None,groups=None):
            return {"source":source,"labels":[name],"detail":
                    {"graphic_groups":groups} if groups is not None else {"graphic":graphic}}
        rows=[row("tw75","A",1),row("tw75","B",1),row("tw75","A",2),
              row("tw85_spr","A",1),row("tw85_spr","A",1),
              row("tw85_spr","C",2),row("cn50","A",groups=[1,1,3]),
              row("cn85_original","A",1),row("tw75","Z",4)]
        idx=atlas.model_identity_index(rows)
        self.assertEqual(idx["source_local_census"]["tw75"]["distinct_graphic_numbers"],3)
        self.assertEqual(idx["source_local_census"]["tw75"]["same_graphic_distinct_literal_names"],1)
        self.assertEqual(idx["source_local_census"]["tw75"]["same_literal_name_multiple_graphics"],1)
        self.assertEqual(idx["source_local_census"]["tw85_spr"]["multi_position_graphic_numbers"],1)
        self.assertEqual(idx["source_local_graphic_groups"]["cn50"],{"1":[6],"3":[6]})
        self.assertNotIn("7",idx["record_graphics"])
        self.assertEqual(idx["tw75_to_tw85"]["0"]["exact_positions"],[3,4])
        self.assertEqual(idx["tw75_to_tw85"]["1"]["grade"],"GRAPHIC_ONLY")
        self.assertEqual(idx["tw75_to_tw85"]["2"]["grade"],"NAME_AND_GRAPHIC_DISAGREE")
        self.assertEqual(idx["tw75_to_tw85"]["8"]["grade"],"NO_DIRECT_NAME_OR_GRAPHIC_MATCH")
        self.assertIsNone(idx["official_species_count"])

    def test_original_resource_fingerprints_and_static_position_join(self):
        d=self.data
        ix=d["model_resource_index"]
        direct=d["model_identity_index"]
        self.assertIsNone(ix["official_species_count"])
        self.assertEqual(ix["official_identity_closures"],0)
        self.assertEqual(ix["grid_position_count"],1889)
        self.assertEqual(len(ix["tw75_static_comparison"]),467)
        self.assertEqual(sum(ix["tw75_coverage_counts"].values()),467)
        self.assertEqual(ix["prior_portrait_grade_counts"],
                         {"EXACT_NAME_GRAPHIC_UNIQUE_ALIAS":424,"NO_EXACT_NAME":28,"NAME_ONLY":15})
        for h,g in ix["resource_groups"].items():
            self.assertRegex(h,r"^[0-9a-f]{64}$")
            for edge in g["edges"]:
                i=edge["row"]
                self.assertNotEqual(d["rows"][i]["source"],"tw75")
                self.assertIn({"graphic":edge["graphic"],"sha256":h},ix["record_segments"][str(i)])
        self.assertEqual(sum(len(g["edges"]) for g in ix["resource_groups"].values()),
                         sum(len(v) for v in ix["record_segments"].values()))
        self.assertGreater(ix["cross_carrier_exact_segment_hashes"],0)
        grid=[(i,r) for i,r in enumerate(d["rows"]) if r["source"]=="tw85_grid"]
        for i,e in ix["tw75_static_comparison"].items():
            row=d["rows"][int(i)]
            name={j for j,r in grid if (set(row["labels"])-{""}) & set(r["labels"])}
            graphic={j for j,r in grid if any(g["graphic"]==row["detail"]["graphic"]
                     for g in r["detail"].get("visual_reference",{}).get("motion_groups",[]))}
            exact=name & graphic
            self.assertEqual(set(e["static_grid_exact_positions"]),exact)
            self.assertEqual(set(e["grid_same_name_other_graphic_positions"]),name-exact)
            self.assertEqual(set(e["grid_same_graphic_other_name_positions"]),graphic-exact)
            self.assertFalse(e["official_identity_verified"])
            prior=set(e["prior_exact_positions"])
            current={f"{d['rows'][j]['detail']['program']}:{d['rows'][j]['detail']['slot']}" for j in exact}
            self.assertEqual(set(e["prior_positions_not_reproduced"]),prior-current)
            self.assertEqual(set(e["new_static_positions"]),current-prior)
            if direct["tw75_to_tw85"][i]["exact_positions"]:
                self.assertIn(e["coverage"],("DIRECT_AND_GRID","DIRECT_ONLY"))
        print("MODEL_RESOURCE_CENSUS",json.dumps({k:ix[k] for k in (
            "resource_census","grid_position_count","cross_carrier_exact_segment_hashes",
            "same_segment_multiple_literal_names","same_segment_multiple_graphic_numbers",
            "tw75_coverage_counts","prior_portrait_grade_counts","prior_exact_position_comparison",
            "official_species_count")},sort_keys=True))

    def test_cross_carrier_pairs_preserve_exact_shared_bytes(self):
        d=self.data
        ix=d["cross_carrier_candidates"]
        mr=d["model_resource_index"]
        def carrier(i):
            s=d["rows"][i]["source"]
            return "tw85" if s in ("tw85_grid","tw85_spr") else s
        expected=set()
        for digest,g in mr["resource_groups"].items():
            ids=sorted({e["row"] for e in g["edges"]})
            expected.update((i,j,digest) for i in ids for j in ids
                            if i<j and carrier(i)!=carrier(j))
        actual=set()
        total=0
        for i,edges in ix["candidate_edges"].items():
            i=int(i)
            self.assertEqual(len(edges),len({e["row"] for e in edges}))
            for e in edges:
                j=e["row"]
                self.assertNotEqual(carrier(i),carrier(j))
                self.assertEqual(e["shared_names"],sorted(
                    (set(d["rows"][i]["labels"]) & set(d["rows"][j]["labels"]))-{""}))
                self.assertEqual(e["grade"],"EXACT_SEGMENT_AND_LITERAL_NAME" if e["shared_names"]
                                 else "EXACT_SEGMENT_NAME_UNRESOLVED")
                other=next(x for x in ix["candidate_edges"][str(j)] if x["row"]==i)
                self.assertEqual(other,{**e,"row":i})
                if i<j:
                    actual.update((i,j,h) for h in e["shared_sha256"])
                    total+=1
        self.assertEqual(actual,expected)
        self.assertEqual(total,sum(ix["candidate_pair_counts_by_grade"].values()))
        self.assertIsNone(ix["official_species_count"])
        self.assertEqual(ix["official_identity_closures"],0)
        print("CROSS_CARRIER_CENSUS",json.dumps({k:ix[k] for k in (
            "distinct_shared_hashes_by_carrier_pair","candidate_pair_counts_by_grade",
            "candidate_pair_counts_by_carrier_pair","source_position_census",
            "official_species_count")},sort_keys=True))

    def test_shared_resource_edges_do_not_create_transitive_identity(self):
        rows=[{"source":"tw10","labels":["A"]},
              {"source":"cn50","labels":["A"]},
              {"source":"tw85_grid","labels":["B"]},
              {"source":"tw85_spr","labels":["A"]}]
        resources={"resource_groups":{
            "x":{"edges":[{"row":0},{"row":1},{"row":3}]},
            "y":{"edges":[{"row":1},{"row":2}]}}}
        ix=atlas.cross_carrier_candidates(rows,resources)
        self.assertEqual({e["row"] for e in ix["candidate_edges"]["0"]},{1,3})
        self.assertEqual({e["row"] for e in ix["candidate_edges"]["2"]},{1})
        self.assertEqual(ix["candidate_edges"]["2"][0]["grade"],"EXACT_SEGMENT_NAME_UNRESOLVED")
        self.assertIsNone(ix["official_species_count"])

    def test_resource_inheritance_and_nonpositive_geometry(self):
        d=self.data
        ix=d["resource_inheritance"]
        self.assertEqual(ix["source_hash_counts"],
                         {"tw10":124,"cn50":594,"tw85_grid":1313,"tw85_spr":514})
        self.assertEqual((ix["tw85_union"],ix["all_union"],ix["tw85_new_over_cn50"]),
                         (1313,1313,719))
        self.assertEqual((ix["tw10_not_cn50"],ix["cn50_not_tw85"],ix["tw85_named_not_grid"]),
                         (0,0,0))
        self.assertEqual(ix["tw85_grid_hash_motion_status"],
                         {"STRICT_COMPLETE":1223,"BOUNDED_COMPLETE":88,"NO_COMPLETE_SEQUENCE":2})
        geom=[g for values in ix["nonpositive_geometry_by_hash"].values() for g in values]
        self.assertEqual(len(geom),2)
        self.assertEqual({(g["graphic"],g["bitmap"],g["width"],g["height"],g["rd_size"],g["frame"],g["frame_count"]) for g in geom},
                         {(101685,322863,4,-263,16,0,28),(101857,344133,4,-307,16,19,20)})
        self.assertEqual({pos for g in geom for pos in g["positions"]},
                         {f"{p}.exe:{s}" for p in ("sa","sb","sd") for s in (483,504)})
        self.assertTrue(all(not g["pixel_payload_present"] and not g["original_runtime_verified"] for g in geom))
        self.assertIsNone(ix["official_species_count"])
        self.assertFalse(ix["original_runtime_verified"])
        for digest, values in ix["nonpositive_geometry_by_hash"].items():
            refs=d["model_resource_index"]["resource_groups"][digest]["edges"]
            self.assertTrue(any(e["graphic"]==values[0]["graphic"] for e in refs))
        print("RESOURCE_INHERITANCE", json.dumps({k:v for k,v in ix.items() if k!="nonpositive_geometry_by_hash"}, sort_keys=True))

    def test_runtime_visual_reference_preserves_source_and_refuses_guessing(self):
        from types import SimpleNamespace as NS
        from copy import deepcopy
        d=self.data
        # Runtime-shaped input from the accepted recovered25 creation
        # receipt: instance 119 -> template 113 -> IMGNUMBER 100297.
        # This is a controlled projection, not another native lifecycle run.
        actor=NS(template_id=NS(value=113),variant_id=NS(value=119),
                 state={"graphic_id":100297,"name":"custom name","level":2})
        template=NS(tempno=113,graphic_id=100297,name="昆伊")
        before=deepcopy(actor.state)
        report=atlas.runtime_visual_reference(d,source_version="recovered25",actor=actor,template=template)
        self.assertEqual(actor.state,before)
        self.assertEqual((report["template_id"],report["variant_id"],report["graphic_id"]),(113,119,100297))
        self.assertEqual(report["status"],"CROSS_CARRIER_CANDIDATES")
        candidates=report["candidates"]
        self.assertEqual(len(candidates),1)
        self.assertEqual(candidates[0]["spr_sha256"],"0be2deee9bc390903efc8e6f5f600b4aaf3cac2f0ee140cdd4d590e2300d3ec9")
        self.assertEqual({x["source"] for x in candidates[0]["references"]},{"tw10","cn50","tw85_grid"})
        self.assertTrue(any(x["literal_template_name_match"] for x in candidates[0]["references"]))
        self.assertIsNone(candidates[0]["original_pixels_available"])
        self.assertIsNone(report["selected_resource"])
        self.assertFalse(report["official_identity_verified"])
        self.assertFalse(report["original_runtime_verified"])
        # An exact numeric graphic must not be replaced by a matching name.
        for version, tid, graphic in (("tw10",113,100297),("recovered25",114,100297),
                                       ("recovered25",113,100298),("recovered25",113,None),
                                       ("recovered25",113,True),("recovered25",113,"100297")):
            with self.subTest(version=version,tid=tid,graphic=graphic):
                other=NS(template_id=NS(value=tid),variant_id=NS(value=119),
                         state={"graphic_id":graphic,"name":"昆伊"})
                with self.assertRaises(ValueError):
                    atlas.runtime_visual_reference(d,source_version=version,actor=other,template=template)
        unknown=NS(template_id=NS(value=113),variant_id=NS(value=119),state={"graphic_id":99999999})
        report=atlas.runtime_visual_reference(d,source_version="recovered25",actor=unknown,
                                                template=NS(tempno=113,graphic_id=99999999,name="昆伊"))
        self.assertEqual(report["status"],"NO_INDEXED_CANDIDATE")
        self.assertEqual(report["candidates"],[])
        self.assertIsNone(report["selected_resource"])

    def test_runtime_residual_resources_reuse_prior_motion_without_identity_merge(self):
        from types import SimpleNamespace as NS
        d=self.data
        # Source-qualified numeric template/instance projections from
        # the preserved mixed25 active enemybase/enemy tables.
        source_rows=((913,1816,100015),(914,1818,100018),(719,1481,100401),
                     (720,1483,100432),(718,1479,100451),(401,2547,100454))
        self.assertEqual(set(d["runtime_residual_resources"]),{str(x[2]) for x in source_rows})
        for tid,vid,graphic in source_rows:
            with self.subTest(graphic=graphic):
                actor=NS(template_id=NS(value=tid),variant_id=NS(value=vid),
                         state={"graphic_id":graphic})
                template=NS(tempno=tid,graphic_id=graphic,name=None)
                report=atlas.runtime_visual_reference(d,source_version="recovered25",
                                                        actor=actor,template=template)
                self.assertEqual(report["status"],"CROSS_CARRIER_CANDIDATES")
                self.assertEqual(len(report["candidates"]),1)
                c=report["candidates"][0]
                self.assertEqual(c["qualification"],"CROSS_CARRIER_NUMERIC_GRAPHIC_CANDIDATE_UNNAMED_ROUTE")
                self.assertEqual(c["motion_status"],"BOUNDED_COMPLETE" if graphic==100401 else "STRICT_COMPLETE")
                self.assertEqual(c["references"][0]["source"],"hf74")
                self.assertEqual(c["references"][0]["labels"],[])
                self.assertIsNone(c["original_pixels_available"])
                self.assertIsNone(report["selected_resource"])
                self.assertFalse(c["same_deployment_identity_verified"])
        self.assertEqual(d["resource_inheritance"]["tw85_union"],1313)
        self.assertIsNone(d["official_species_count"])

    def test_every_referenced_pet_has_explicit_motion_candidates(self):
        from collections import Counter
        from types import SimpleNamespace as NS
        from stoneage_pet_late_motion_assets import GROUPS, R10_BOUNDED_INDICES
        from stoneage_pet_r4_motion_acceptance import roster_cases
        path=atlas.lookup.ROOT / "research/recovered/STONEAGE-PET-MODULE-10-ORIGINAL-MIXED25-SERVER-TABLES-R1.json"
        raw=path.read_bytes()
        self.assertEqual(atlas.lookup.blob(raw),"25a37aeb134fb180e322e7dc335029b7374452d8")
        tables=json.loads(raw)["source_rows"]
        cases, pets, refs=roster_cases(self.data,tables)
        local={row[1] for row in tables["spradrn_5.bin"]}
        seen=set()
        counts=Counter()
        for tid,vid,graphic in cases:
            if tid in seen:
                continue
            seen.add(tid)
            actor=NS(template_id=NS(value=tid),variant_id=NS(value=vid),state={"graphic_id":graphic})
            template=NS(tempno=tid,graphic_id=graphic,name=None)
            reference=atlas.runtime_visual_reference(self.data,source_version="recovered25",
                                                     actor=actor,template=template)
            self.assertIsNone(reference["selected_resource"])
            self.assertEqual(len(reference["candidates"]),1)
            candidate=reference["candidates"][0]
            self.assertFalse(candidate["same_deployment_identity_verified"])
            counts["not_local"] += graphic not in local
            counts["options"] += len(refs[graphic])
            self.assertEqual(len({r[0] for r in refs[graphic]}),1)
            counts[refs[graphic][0][0]] += 1
            for src,key,spr,index in refs[graphic]:
                self.assertEqual((graphic,spr),(candidate["graphic"],candidate["spr_sha256"]))
                if src=="tw10":
                    self.assertTrue(any(r["source"]=="tw10" for r in candidate["references"]))
                else:
                    self.assertEqual(GROUPS[int(key)][1:],(graphic,spr))
                    self.assertNotIn(index,R10_BOUNDED_INDICES.get(int(key),()))
        self.assertEqual((len(pets),len(seen),len({g for _,_,g in cases})),(495,450,379))
        self.assertEqual(counts,dict(tw10=182,hf74=268,not_local=148,options=452))
        self.assertEqual({k for _,k,_,_ in refs[101866]},{"1550","1551","1552"})

    def test_real_runtime_roster_growth_and_disk_roundtrip(self):
        from dataclasses import replace
        from tempfile import TemporaryDirectory
        from types import MappingProxyType
        from tools.stoneage_singleplayer_domain import (
            PersistentPlayerState, PetActor, PetSlot, PetTemplateId, EnemyVariantId,
            PetGrowthState, PetSkill,
        )
        from tools.stoneage_tw10_25_bridge_model import PetTemplateBridge, build_pet_birth_bridge
        from tools.stoneage_pet_growth_model import (
            advance_pet_growth, PetLevelGrowthRolls, unpack_growth_base, RANK_ROLL_RANGES,
        )
        from tools.stoneage_singleplayer_persistence import (
            encode_persistent_state, decode_persistent_state,
        )
        from tools.stoneage_local_filesystem_persistence import LocalFilesystemPersistenceStore
        # Exact pinned numeric table; names and AI below are explicit fixture
        # inputs. No new original archive acquisition or natural capture claim.
        path=atlas.lookup.ROOT / "research/recovered/STONEAGE-PET-MODULE-10-ORIGINAL-MIXED25-SERVER-TABLES-R1.json"
        raw=path.read_bytes()
        self.assertEqual(atlas.lookup.blob(raw),"25a37aeb134fb180e322e7dc335029b7374452d8")
        source=json.loads(raw)
        rows={r[1]:r for r in source["source_rows"]["enemybase.txt"]}
        variants={r[1]:r[2] for r in source["source_rows"]["enemy.txt"]}
        templates={}
        for tid,vid in ((113,119),(718,1479)):
            r=rows[tid]
            self.assertEqual(variants[vid],tid)
            self.assertEqual(r[3],1)
            templates[tid]=PetTemplateBridge(
                tempno=tid,graphic_id=r[2],name="昆伊" if tid==113 else None,
                ai=150 if tid==113 else 0,earth=int(r[10]),water=int(r[11]),
                fire=int(r[12]),wind=int(r[13]),skill_slots=r[14],
                skill_ids=tuple(x for x in r[15] if x is not None and x>0),
                init_num=int(r[4]),level_up_point=int(float(r[5])),
                base_vital=int(r[6]),base_strength=int(r[7]),
                base_toughness=int(r[8]),base_dexterity=int(r[9]))
        def actor(slot,tid,vid):
            t=templates[tid]
            birth=build_pet_birth_bridge(t,level=1,birth_offsets=(-1,0,1,2),
                                         spawn_allocation_rolls=(0,1,2,3,3,0,1,2,3,3))
            growth=PetGrowthState(birth.pet_rank,birth.alloc_point,birth.internal_vital,
                                  birth.internal_strength,birth.internal_toughness,
                                  birth.internal_dexterity,0)
            return PetActor(PetSlot(slot),EnemyVariantId(vid),PetTemplateId(tid),None,
                            MappingProxyType({**birth.combat_projection(),"name":"controlled name"}),
                            tuple(PetSkill(x,{}) for x in t.skill_ids),growth)
        a,b,c=actor(0,113,119),actor(1,718,1479),actor(2,113,119)
        player=PersistentPlayerState(pets={x.slot:x for x in (a,b,c)},default_pet_slot=c.slot)
        def refs(p):
            return atlas.runtime_roster_visual_references(self.data,source_version="recovered25",
                                                         player=p,templates=templates)
        initial=refs(player)
        self.assertEqual([r["slot"] for r in initial],[0,1,2])
        self.assertEqual([r["default"] for r in initial],[False,False,True])
        self.assertEqual(initial[0]["reference"],initial[2]["reference"])
        self.assertEqual([r["reference"]["graphic_id"] for r in initial],[100297,100451,100297])
        self.assertTrue(all(len(r["reference"]["candidates"])==1 and r["reference"]["selected_resource"] is None for r in initial))
        self.assertEqual(initial[1]["reference"]["candidates"][0]["motion_status"],"STRICT_COMPLETE")
        with TemporaryDirectory() as tmp:
            store=LocalFilesystemPersistenceStore(Path(tmp))
            before=encode_persistent_state(player)
            store.save("birth",before)
            self.assertEqual(refs(decode_persistent_state(store.load("birth"))),initial)
            g=a.growth
            transition=advance_pet_growth(unpack_growth_base(g.alloc_point),g.pet_rank,
                (g.internal_vital,g.internal_strength,g.internal_toughness,g.internal_dexterity),
                g.variable_ai,(PetLevelGrowthRolls((0,1,2,3,3,0,1,2,3,3),RANK_ROLL_RANGES[g.pet_rank][0]),))
            self.assertEqual(transition.levels_gained,1)
            self.assertNotEqual(transition.start_internal_stats,transition.end_internal_stats)
            grown=replace(a,state=MappingProxyType({**a.state,"level":2,"name":"renamed"}),
                growth=PetGrowthState(g.pet_rank,g.alloc_point,*transition.end_internal_stats,transition.end_variable_ai))
            changed=replace(player,pets={a.slot:grown,c.slot:c},default_pet_slot=a.slot)
            store.save("grown",encode_persistent_state(changed))
            restored=decode_persistent_state(store.load("grown"))
            self.assertEqual(restored.pets[a.slot],grown)
            later=refs(restored)
            self.assertEqual([r["slot"] for r in later],[0,2])
            self.assertEqual([r["default"] for r in later],[True,False])
            self.assertEqual([r["reference"] for r in later],[initial[0]["reference"],initial[2]["reference"]])
            self.assertEqual(store.load("birth"),before)
            self.assertEqual(encode_persistent_state(player),before)
            self.assertEqual(refs(player),initial)
            for bad in (replace(a,state=MappingProxyType({**a.state,"graphic_id":100451})),
                        replace(a,template_id=PetTemplateId(999999)),replace(a,slot=PetSlot(4))):
                invalid=replace(player,pets={a.slot:bad},default_pet_slot=a.slot)
                with self.assertRaises(ValueError):
                    refs(invalid)
            with self.assertRaises(ValueError):
                refs(replace(player,default_pet_slot=PetSlot(4)))
            self.assertEqual(refs(PersistentPlayerState()),[])
        print("RUNTIME_ROSTER_VISUAL",json.dumps({"source_templates":2,"owned_actors":3,
            "birth_disk_roundtrip":True,"growth_disk_roundtrip":True,"removed_slot_absent":True,
            "same_model_individuals_retained":True,"candidate_selection":False,
            "natural_capture_or_rebirth_verified":False,"rendered":False},sort_keys=True))

    def test_private_asset_loader_explicit_runtime_source_and_integrity(self):
        import hashlib, struct, zlib, zipfile
        from tempfile import TemporaryDirectory
        from types import SimpleNamespace as NS
        from stoneage_pet_private_assets import R123Assets
        def chunk(kind, data):
            return struct.pack(">I",len(data))+kind+data+struct.pack(">I",zlib.crc32(kind+data))
        png=b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack(">IIBBBBB",1,1,8,2,0,0,0))+chunk(b"IDAT",zlib.compress(b"\x00\x12\x34\x56"))+chunk(b"IEND",b"")
        digest="0be2deee9bc390903efc8e6f5f600b4aaf3cac2f0ee140cdd4d590e2300d3ec9"
        # Synthetic one-pixel archive only. Real asset bytes stay private.
        seq={"action":0,"direction":0,"duration_raw":800,"frames":[1,1,2]}
        m={"sha256":hashlib.sha256(png).hexdigest(),"size":[1,1]}
        doc={"rows":[{"id":"PET-000048","graphic":100297,"spr_sha256":digest,"sequences":[seq]}],
             "assets":{"images/1.png":m,"images/2.png":m}}
        actor=NS(template_id=NS(value=113),variant_id=NS(value=119),state={"graphic_id":100297})
        template=NS(tempno=113,graphic_id=100297,name="昆伊")
        ref=atlas.runtime_visual_reference(self.data,source_version="recovered25",actor=actor,template=template)
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"synthetic.zip"
            def build(*, corrupt=False, duplicate=False):
                with zipfile.ZipFile(p,"w") as z:
                    z.writestr("R66-tw10-all-actions-fields.json",json.dumps(doc))
                    z.writestr("images/1.png",png)
                    z.writestr("images/2.png",png+b"bad" if corrupt else png)
                    if duplicate:
                        z.writestr("../escape.png",png)
                raw=p.read_bytes()
                return dict(expected_sha256=hashlib.sha256(raw).hexdigest(),expected_bytes=len(raw))
            kw=build()
            with R123Assets(p,**kw) as assets:
                args=dict(source="tw10",source_id="PET-000048",spr_sha256=digest,sequence_index=0)
                plan=assets.runtime_sequence(self.data,ref,**args)
                self.assertEqual(plan["paths"],["images/1.png","images/1.png","images/2.png"])
                self.assertEqual([assets.read_frame(plan,i) for i in range(3)],[png,png,png])
                self.assertFalse(plan["original_timing_verified"])
                self.assertFalse(plan["original_palette_verified"])
                for change in ({"source_id":"PET-000001"},{"spr_sha256":"0"*64},{"sequence_index":1}):
                    with self.assertRaises(ValueError):
                        assets.runtime_sequence(self.data,ref,**{**args,**change})
                with self.assertRaises(ValueError):
                    assets.read_frame({**plan,"paths":["images/2.png"]},0)
                with self.assertRaises(ValueError):
                    assets.read_frame(plan,3)
            with self.assertRaises(ValueError):
                R123Assets(p,**{**kw,"expected_sha256":"0"*64})
            with R123Assets(p,**build(corrupt=True)) as assets:
                plan=assets.runtime_sequence(self.data,ref,**args)
                self.assertEqual(assets.read_frame(plan,0),png)
                with self.assertRaises(ValueError):
                    assets.read_frame(plan,2)
            with self.assertRaises(ValueError):
                R123Assets(p,**build(duplicate=True))

    def test_late_motion_provider_runtime_reference_and_bounded_opt_in(self):
        import hashlib, struct, zipfile, zlib
        from tempfile import TemporaryDirectory
        from types import SimpleNamespace as NS
        from stoneage_pet_late_motion_assets import (LateMotionAssets, GROUPS, ROUTES, PINS, STRICT, BOUNDED,
                                                     SOURCE_PALETTE_SHA256, R4_NAMED_GROUPS, R6_NAMED_GROUPS, R7_NAMED_GROUPS, R7_EXTRA_NAMED_GROUPS, R7_PRIOR_NAMED_GROUPS, R6_PRIOR_INDEX, R6_PRIOR_SPLITS, R8_NAMED_GROUPS, R8_EXTRA_NAMED_GROUPS, R9_NAMED_GROUPS, NAMED_GROUPS)
        from stoneage_pet_late_motion_assets import (
            R6_SENTINEL_GROUPS, R10_SENTINEL_GROUPS, SENTINEL_INDICES,
            R10_BOUNDED_INDICES, SENTINEL_ONLY, _sentinel_header,
        )
        from stoneage_pet_r4_motion_acceptance import source_line
        from unittest.mock import patch
        palette=bytes(v for i in range(256) for v in (i,i,255-i))
        def color_png(level):
            def chunk(kind,data):
                return struct.pack(">I",len(data))+kind+data+struct.pack(">I",zlib.crc32(kind+data))
            return (b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack(">IIBBBBB",1,1,8,3,0,0,0))
                    +chunk(b"PLTE",palette)+chunk(b"tRNS",b"\x00")
                    +chunk(b"IDAT",zlib.compress(bytes([0,level])))+chunk(b"IEND",b""))
        def png(level):
            def chunk(kind,data):
                return struct.pack(">I",len(data))+kind+data+struct.pack(">I",zlib.crc32(kind+data))
            return b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack(">IIBBBBB",1,1,8,0,0,0,0))+chunk(b"IDAT",zlib.compress(bytes([0,level])))+chunk(b"IEND",b"")
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            pins={}
            files={name:{} for name in PINS}
            prior_rows,prior_colors={},{}
            for route in ROUTES:
                index,member,asset,prefix=ROUTES[route]
                gray_asset,color_asset=(asset,asset) if isinstance(asset,str) else asset
                reuse=route in ("r7reuse2","r7reuse3")
                if reuse:
                    gray_asset,color_asset=R6_PRIOR_SPLITS[:2]
                    prefix="tw85-r6"
                groups,bitmaps,colors={},{},{}
                for gid,(origin,graphic,spr) in GROUPS.items():
                    if route!=origin:
                        continue
                    sequences=[{"index":0,"action":0,"direction":0,"duration":800,"count":3,
                                "frames":[[gid,0,0,0],[gid,0,0,10000],[gid,0,0,0]]}]
                    if gid in NAMED_GROUPS:
                        _,_,n,total=NAMED_GROUPS[gid]
                        omit = SENTINEL_INDICES if gid in R6_SENTINEL_GROUPS or gid in R10_SENTINEL_GROUPS else ()
                        indices = [i for i in range(n) if i not in omit]
                        q,rem=divmod(total,len(indices))
                        sequences=[{"index":i,"action":i%13,"direction":i%8,"duration":800,
                                    "count":q+(j<rem),"frames":[[gid,0,0,0]]*(q+(j<rem))}
                                   for j,i in enumerate(indices)]
                    group={"graphic":graphic,"spr_sha256":spr,"sequences":sequences,
                           "all_source_sequences":n if gid in NAMED_GROUPS else len(sequences)}
                    for bounded_index in R10_BOUNDED_INDICES.get(gid, ()):
                        limited=next(s for s in sequences if s["index"]==bounded_index)
                        sequences.remove(limited)
                        limited["frames"][0]=[gid+1000,0,0,0]
                        group.setdefault("bounded_sequences",[]).append(limited)
                    if gid in R10_SENTINEL_GROUPS:
                        group["sentinel_sequences"]=[_sentinel_header(gid, i) for i in SENTINEL_INDICES]
                    for bitmap,grade in [(gid,STRICT),(gid+1000,BOUNDED)] if gid==364 or gid in R10_BOUNDED_INDICES else [(gid,STRICT)]:
                        raw=png(bitmap%256)
                        meta={"bitmap":bitmap,"path":f"motion-{bitmap}.png","width":1,"height":1,
                              "png_sha256":hashlib.sha256(raw).hexdigest(),"grade":grade,
                              "indexed_pixel_sha256":hashlib.sha256(bytes([bitmap%256])).hexdigest()}
                        if grade==BOUNDED:
                            meta["boundary"]={"excess_all_zero":True,"canvas_prefix_sha256":meta["indexed_pixel_sha256"]}
                            meta["strict"]={"status":"STRICT_DECODE_REJECTED"}
                            if gid==364:
                                group["bounded_sequences"]=[{"index":1,"action":0,"direction":1,"duration":800,
                                    "count":1,"frames":[[bitmap,0,0,0]]}]
                                group["all_source_sequences"]=2
                        bitmaps[str(bitmap)]=meta
                        files[gray_asset][prefix+"/"+meta["path"]]=raw
                        color=color_png(bitmap%256)
                        color_path=prefix+"-color/"+meta["path"]
                        colors[prefix+"/"+meta["path"]]={"path":color_path,
                            "sha256":hashlib.sha256(color).hexdigest(),"grade":grade}
                        files[color_asset][color_path]=color
                    groups[str(gid)]=group
                doc=json.loads(files[index].get(member, '{"motion_groups": {}, "motion_bitmaps": {}}'))
                doc["motion_groups"].update(groups)
                doc["motion_bitmaps"].update(bitmaps)
                files[index][member]=json.dumps(doc)
                if reuse:
                    prior_rows.update(bitmaps)
                    prior_colors.update(colors)
                elif route=="r4":
                    files[index]["r4-color-preview-receipt.json"]=json.dumps({"palette":{
                        "source_palette_sha256":SOURCE_PALETTE_SHA256,
                        "native_runtime_palette_verified":False,"raw_index_pngs_retained":True},"images":colors})
                else:
                    color_member = f"{prefix.removeprefix('tw85-')}-color-preview-receipt.json"
                    color_doc=json.loads(files[index].get(color_member, '{"images": {}}'))
                    color_doc.update({"palette_sha256":SOURCE_PALETTE_SHA256,"native_runtime_palette_verified":False})
                    color_doc["images"].update(colors)
                    files[index][color_member]=json.dumps(color_doc)
            # Merge the R7 reuse fixture rows into the same R6 batch receipts
            # that carry direct R6 groups. No duplicate source rows are allowed.
            member="r6-source-batch-3-receipt.json"
            prior_doc=json.loads(files[R6_PRIOR_INDEX][member])
            self.assertFalse(set(prior_doc["motion_bitmaps"]) & set(prior_rows))
            prior_doc["motion_bitmaps"].update(prior_rows)
            files[R6_PRIOR_INDEX][member]=json.dumps(prior_doc)
            member="r6-color-preview-receipt.json"
            prior_color_doc=json.loads(files[R6_PRIOR_INDEX][member])
            self.assertFalse(set(prior_color_doc["images"]) & set(prior_colors))
            prior_color_doc["images"].update(prior_colors)
            files[R6_PRIOR_INDEX][member]=json.dumps(prior_color_doc)
            for name,members in files.items():
                path=root/name
                with zipfile.ZipFile(path,"w") as z:
                    for member,raw in members.items():
                        z.writestr(member,raw)
                raw=path.read_bytes()
                pins[name]=(len(raw),hashlib.sha256(raw).hexdigest())
            with LateMotionAssets(root,pins=pins) as assets:
                self.assertIs(assets._receipt("r6b3a2"),assets._receipt("r6b3a23"))
                self.assertIsNot(assets._receipt("r6b3a2"),assets._receipt("r6b4a3"))
                self.assertIs(assets._color_receipt("r6b3a3"),assets._color_receipt("r6prior"))
                self.assertIsNot(assets._color_receipt("r6b3a3"),assets._color_receipt("r7reuse2"))
                for gid,tid,vid in [(15,913,1816),(18,914,1818),(364,719,1481),(395,720,1483),(414,718,1479),(417,401,2547)]:
                    _,graphic,spr=GROUPS[gid]
                    actor=NS(template_id=NS(value=tid),variant_id=NS(value=vid),state={"graphic_id":graphic})
                    template=NS(tempno=tid,graphic_id=graphic,name=None)
                    ref=atlas.runtime_visual_reference(self.data,source_version="recovered25",actor=actor,template=template)
                    args=dict(source="hf74",source_id=str(gid),spr_sha256=spr,sequence_index=0)
                    plan=assets.runtime_sequence(self.data,ref,**args)
                    self.assertEqual(plan["bitmaps"],[gid]*3)
                    self.assertEqual(plan["source_fields"][1],[0,0,10000])
                    self.assertEqual(plan["frame_grades"],[STRICT]*3)
                    self.assertEqual(assets.read_frame(plan,1),png(gid%256))
                    self.assertFalse(plan["original_timing_verified"])
                    with self.assertRaises(ValueError):
                        assets.runtime_sequence(self.data,ref,**{**args,"source_id":"999"})
                    with self.assertRaises(ValueError):
                        assets.read_frame({**plan,"source_fields":[]},0)
                    if gid==364:
                        with self.assertRaises(ValueError):
                            assets.runtime_sequence(self.data,ref,**{**args,"sequence_index":1})
                # All named groups must match the full source-qualified
                # atlas, not a hand-constructed name or numeric-only reference.
                self.assertEqual(len(R4_NAMED_GROUPS),27)
                self.assertEqual(sum(x[2] for x in R4_NAMED_GROUPS.values()),2451)
                self.assertEqual(sum(x[3] for x in R4_NAMED_GROUPS.values()),17370)
                self.assertEqual(len(R7_NAMED_GROUPS),7)
                self.assertEqual(sum(x[2] for x in R7_NAMED_GROUPS.values()),392)
                self.assertEqual(sum(x[3] for x in R7_NAMED_GROUPS.values()),2264)
                self.assertEqual(len(R9_NAMED_GROUPS),1)
                self.assertEqual(sum(x[2] for x in R9_NAMED_GROUPS.values()),56)
                self.assertEqual(sum(x[3] for x in R9_NAMED_GROUPS.values()),576)
                self.assertEqual(len(R8_NAMED_GROUPS),86)
                self.assertEqual(sum(x[2] for x in R8_NAMED_GROUPS.values()),2066)
                self.assertEqual(sum(x[3] for x in R8_NAMED_GROUPS.values()),12982)
                self.assertEqual(len(R8_EXTRA_NAMED_GROUPS),106)
                self.assertEqual(sum(x[2] for x in R8_EXTRA_NAMED_GROUPS.values()),4286)
                self.assertEqual(sum(x[3] for x in R8_EXTRA_NAMED_GROUPS.values()),23549)
                self.assertEqual(len(R7_EXTRA_NAMED_GROUPS),113)
                self.assertEqual(sum(x[2] for x in R7_EXTRA_NAMED_GROUPS.values()),6212)
                self.assertEqual(sum(x[3] for x in R7_EXTRA_NAMED_GROUPS.values()),27878)
                self.assertEqual(len(R7_PRIOR_NAMED_GROUPS),72)
                self.assertEqual(sum(x[2] for x in R7_PRIOR_NAMED_GROUPS.values()),7488)
                self.assertEqual(sum(x[3] for x in R7_PRIOR_NAMED_GROUPS.values()),31608)
                self.assertEqual(len(R6_NAMED_GROUPS),179)
                self.assertEqual(sum(x[2] for x in R6_NAMED_GROUPS.values()),14927)
                self.assertEqual(sum(x[3] for x in R6_NAMED_GROUPS.values()),92292)
                self.assertFalse(set(R6_NAMED_GROUPS) & {842,843,844,845,849,852,853,854,855,857,858,859,860})
                for gid,(graphic,spr,n,total) in NAMED_GROUPS.items():
                    # Controlled actor identity: this checks an atlas candidate,
                    # not an original released server template or ownership.
                    actor=NS(template_id=NS(value=0),variant_id=NS(value=0),state={"graphic_id":graphic})
                    template=NS(tempno=0,graphic_id=graphic,name=None)
                    ref=atlas.runtime_visual_reference(self.data,source_version="recovered25",actor=actor,template=template)
                    restricted=R10_BOUNDED_INDICES.get(gid,())
                    last_strict=next(i for i in reversed(range(n)) if i not in restricted)
                    args=dict(source="hf74",source_id=str(gid),spr_sha256=spr,sequence_index=last_strict)
                    plan=assets.runtime_sequence(self.data,ref,**args)
                    self.assertEqual(plan["graphic"],graphic)
                    self.assertEqual(assets.read_frame(plan,0),png(gid%256))
                    self.assertFalse(plan["original_palette_verified"])
                    with self.assertRaises(ValueError):
                        assets.runtime_sequence(self.data,ref,**{**args,"sequence_index":n})
                    forged={**ref,"candidates":[{**c,"references":[]} for c in ref["candidates"]]}
                    with self.assertRaises(ValueError):
                        assets.runtime_sequence(self.data,forged,**args)
                    if gid in R6_SENTINEL_GROUPS or gid in R10_SENTINEL_GROUPS:
                        for direction, index in enumerate((9,22,35,48,61,74,87,100)):
                            empty=assets.runtime_sequence(self.data,ref,**{**args,"sequence_index":index})
                            self.assertEqual((empty["scope"],empty["action"],empty["direction"]),
                                             (SENTINEL_ONLY,12,direction))
                            self.assertEqual(empty["paths"],[])
                            self.assertEqual(empty["bitmaps"],[None]*len(empty["source_fields"]))
                            self.assertEqual(empty["source_fields"][-3:],[[0,0,4],[0,0,10006],[0,0,0]])
                            with self.assertRaises(ValueError):
                                assets.read_frame(empty,0)
                            for neighbor in (index-1,index+1):
                                adjacent=assets.runtime_sequence(self.data,ref,**{**args,"sequence_index":neighbor})
                                self.assertEqual(adjacent["sequence_index"],neighbor)
                                self.assertEqual(assets.read_frame(adjacent,0),png(gid%256))
                    for index in restricted:
                        with self.assertRaisesRegex(ValueError,"opt-in"):
                            assets.runtime_sequence(self.data,ref,**{**args,"sequence_index":index})
                self.assertEqual((len(NAMED_GROUPS),sum(row[2] for row in NAMED_GROUPS.values()),
                                  sum(row[3] for row in NAMED_GROUPS.values())), (769,48614,302320))
                print("PET_NAMED_PROVIDER_PASS 769 groups, 48614 headers, 128 sentinel-only, 302320 drawable positions; synthetic assets")

                # Counts alone cannot detect an omitted neighbor and a fake image at its sentinel.
                def fetch(gid, index):
                    _,graphic,spr=GROUPS[gid]
                    return assets.sequence(source="hf74",source_id=str(gid),graphic=graphic,
                                           spr_sha256=spr,sequence_index=index)
                g=assets._receipt(GROUPS[842][0])["motion_groups"]["842"]
                row=next(v for v in g["sequences"] if v["index"]==10)
                with patch.dict(row,index=9):
                    with self.assertRaises(ValueError):
                        fetch(842,0)
                with patch.dict(row,index=True):
                    with self.assertRaises(ValueError):
                        fetch(842,0)
                with patch.dict(g,sequences=g["sequences"][:-1]):
                    with self.assertRaises(ValueError):
                        fetch(842,9)
                with patch.dict(g,sentinel_sequences=[_sentinel_header(842,9)]):
                    with self.assertRaises(ValueError):
                        fetch(842,9)
                old=fetch(842,9)
                self.assertEqual((old["duration_raw"],len(old["source_fields"])),(1500,14))
                changed={**old,"source_fields":[*old["source_fields"][:-1],[0,0,1]]}
                self.assertNotEqual(source_line(old),source_line(changed))
                self.assertNotEqual(source_line(old),source_line({**old,"duration_raw":1501}))
                g=assets._receipt(GROUPS[847][0])["motion_groups"]["847"]
                with patch.dict(g["sentinel_sequences"][0],action=0):
                    with self.assertRaisesRegex(ValueError,"sentinel rows"):
                        fetch(847,0)
                with patch.dict(g["bounded_sequences"][0],index=9):
                    with self.assertRaises(ValueError):
                        fetch(847,13)
                with patch.dict(g,unresolved_sequences=[{}]):
                    with self.assertRaises(ValueError):
                        fetch(847,9)
            with LateMotionAssets(root,pins=pins) as assets:
                _,graphic,spr=GROUPS[989]
                args=dict(source="hf74",source_id="989",graphic=graphic,spr_sha256=spr,sequence_index=0)
                self.assertTrue(assets.sequence(**args)["paths"][0].startswith("tw85-r6/"))
                # A direct R10 path must not be retried on another split. The
                # earlier R9 record must agree on every field except implicit grade.
                self.assertEqual(assets._frame_source("r10priorb3",{"path":"motion-1565.png"})[1],"tw85-r10")
                prior=assets._receipt("r9b3a1")["motion_bitmaps"]
                witness={"bitmap":350059,"path":"motion-350059.png","png_sha256":"a"*64}
                new={**witness,"grade":STRICT}
                with patch.dict(prior,{"350059":witness}):
                    self.assertEqual(assets._frame_source("r10priorb3",new)[1],"tw85-r9")
                    for bad in ({"grade":BOUNDED},{"png_sha256":"b"*64},{"offset":0}):
                        with self.assertRaisesRegex(ValueError,"R9 strict"):
                            assets._frame_source("r10priorb3",{**new,**bad})
                    with patch.dict(assets._receipt("r9b4a1")["motion_bitmaps"],{"350059":witness}):
                        with self.assertRaisesRegex(ValueError,"R9 strict"):
                            assets._frame_source("r10priorb3",new)
                with self.assertRaisesRegex(ValueError,"R9 strict"):
                    assets._frame_source("r10priorb3",new)
                meta=prior_rows["989"]
                with self.assertRaises(ValueError):
                    assets._frame_source("r7reuse2",{**meta,"png_sha256":"0"*64})
                self.assertEqual(assets._frame_source("r7reuse2",{"bitmap":252000})[1],"tw85-r7")
                with self.assertRaises(ValueError):
                    assets._frame_source("r7reuse2",{"bitmap":123456789})
            # A split route must reject duplicate or absent members, even with pinned archives.
            with LateMotionAssets(root,pins=pins) as assets:
                spec=ROUTES["r8split3"][2]
                a,b=(assets._archive(name) for name in spec)
                with patch.object(b,"_members",a._members):
                    with self.assertRaises(ValueError):
                        assets._frame_archive(spec,"tw85-r8/motion-1236.png")
                with self.assertRaises(ValueError):
                    assets._frame_archive(spec,"tw85-r8/motion-nonexistent.png")
            with LateMotionAssets(root,pins=pins,allow_bounded=True) as assets:
                _,graphic,spr=GROUPS[364]
                plan=assets.sequence(source="hf74",source_id="364",graphic=graphic,spr_sha256=spr,sequence_index=1)
                self.assertEqual(plan["frame_grades"],[BOUNDED])
                self.assertEqual(assets.read_frame(plan,0),png(1364%256))
                for gid,indices in R10_BOUNDED_INDICES.items():
                    for index in indices:
                        bounded=fetch(gid,index)
                        self.assertEqual(bounded["frame_grades"][0],BOUNDED)
                        self.assertEqual(assets.read_frame(bounded,0),png((gid+1000)%256))
                self.assertFalse(plan["original_palette_verified"])
            with patch("stoneage_pet_late_motion_assets.PREVIEW_PALETTE_SHA256",
                       hashlib.sha256(palette).hexdigest()):
                with LateMotionAssets(root,pins=pins,color_preview=True,allow_bounded=True) as assets:
                    for gid,index in ((414,0),(364,1),(842,8),(843,10),(850,78),(738,0),(774,0),(789,0),(838,0),(841,0),(889,0),(891,0),(892,0),(923,0),(924,0),(937,0),(989,0),(1037,0),(1061,0),(1085,0),(1126,0),(1127,0),(1134,0),(1182,0),(1236,0),(1237,0),(1248,0),(1280,0),(1712,0)):
                        _,graphic,spr=GROUPS[gid]
                        plan=assets.sequence(source="hf74",source_id=str(gid),graphic=graphic,spr_sha256=spr,sequence_index=index)
                        self.assertIn("CANDIDATE_COLOR",plan["scope"])
                        self.assertFalse(plan["original_palette_verified"])
                        bitmap=gid+1000 if BOUNDED in plan["frame_grades"] else gid
                        self.assertEqual(assets.read_frame(plan,0),color_png(bitmap%256))
                with LateMotionAssets(root,pins=pins,color_preview=True) as assets:
                    _,graphic,spr=GROUPS[364]
                    with self.assertRaises(ValueError):
                        assets.sequence(source="hf74",source_id="364",graphic=graphic,spr_sha256=spr,sequence_index=1)
            with LateMotionAssets(root,pins=pins,color_preview=True) as assets:
                _,graphic,spr=GROUPS[414]
                plan=assets.sequence(source="hf74",source_id="414",graphic=graphic,spr_sha256=spr,sequence_index=0)
                with self.assertRaises(ValueError):
                    assets.read_frame(plan,0)  # synthetic palette does not match production pin

            # Actual shared domain objects and persistent JSON, with synthetic
            # private packages, exercise the provider switch and stale plans.
            from dataclasses import replace
            from types import MappingProxyType
            from tools.stoneage_singleplayer_domain import (
                PersistentPlayerState, PetActor, PetSlot, PetTemplateId, EnemyVariantId,
            )
            from tools.stoneage_singleplayer_persistence import encode_persistent_state, decode_persistent_state
            from tools.stoneage_tw10_25_bridge_model import PetTemplateBridge
            from stoneage_pet_private_assets import R123Assets
            from stoneage_pet_roster_preview_assets import RuntimeRosterAssets
            tw10spr="0be2deee9bc390903efc8e6f5f600b4aaf3cac2f0ee140cdd4d590e2300d3ec9"
            tw10=root/"tw10-fixture.zip"
            raw=png(7)
            with zipfile.ZipFile(tw10,"w") as z:
                z.writestr("R66-tw10-all-actions-fields.json",json.dumps({"rows":[{
                    "id":"PET-000048","graphic":100297,"spr_sha256":tw10spr,
                    "sequences":[{"action":0,"direction":0,"duration_raw":800,"frames":[1,1]}]}],
                    "assets":{"images/1.png":{"sha256":hashlib.sha256(raw).hexdigest(),"size":[1,1]}}}))
                z.writestr("images/1.png",raw)
            tw10raw=tw10.read_bytes()
            templates={tid:PetTemplateBridge(tempno=tid,graphic_id=graphic,name=None,ai=0,earth=0,
                       water=0,fire=0,wind=0,skill_slots=0,skill_ids=())
                       for tid,graphic in ((113,100297),(718,100451))}
            def owned(slot,tid,vid,name):
                return PetActor(PetSlot(slot),EnemyVariantId(vid),PetTemplateId(tid),None,
                    MappingProxyType({"graphic_id":templates[tid].graphic_id,"name":name,"level":1}),())
            a,b,c=owned(0,113,119,"first"),owned(1,718,1479,"late"),owned(2,113,119,"second")
            player=PersistentPlayerState(pets={x.slot:x for x in (a,b,c)},default_pet_slot=c.slot)
            before=encode_persistent_state(player)
            with R123Assets(tw10,expected_bytes=len(tw10raw),expected_sha256=hashlib.sha256(tw10raw).hexdigest()) as early, LateMotionAssets(root,pins=pins) as late:
                roster=RuntimeRosterAssets(self.data,source_version="recovered25",player=player,
                                           templates=templates,providers={"tw10":early,"hf74":late})
                first=dict(source="tw10",source_id="PET-000048",spr_sha256=tw10spr,sequence_index=0)
                second=dict(source="hf74",source_id="414",spr_sha256=GROUPS[414][2],sequence_index=0)
                p0=roster.sequence_for_slot(slot=0,**first)
                p1=roster.sequence_for_slot(slot=1,**second)
                p2=roster.sequence_for_slot(slot=2,**first)
                self.assertEqual(roster.read_frame(p0,0),roster.read_frame(p2,0))
                self.assertNotEqual(p0["roster"],p2["roster"])
                self.assertEqual(roster.read_frame(p1,0),png(414%256))
                self.assertEqual(roster.reselect_sequence(p1,0),p1)
                self.assertEqual([r["default"] for r in roster.roster()],[False,False,True])
                with self.assertRaises(ValueError):
                    roster.sequence_for_slot(slot=0,**second)
                self.assertEqual(encode_persistent_state(player),before)
                changed=replace(player,pets={a.slot:replace(a,state=MappingProxyType(
                    {**a.state,"level":2,"name":"renamed"})),c.slot:c},default_pet_slot=a.slot)
                restored=decode_persistent_state(encode_persistent_state(changed))
                roster.replace_roster(restored,templates)
                self.assertEqual([r["slot"] for r in roster.roster()],[0,2])
                with self.assertRaises(ValueError):
                    roster.read_frame(p0,0)
                with self.assertRaises(ValueError):
                    roster.sequence_for_slot(slot=1,**second)
                new=roster.sequence_for_slot(slot=0,**first)
                self.assertEqual(new["roster"]["level"],2)
                self.assertEqual(new["roster"]["name"],"renamed")
                self.assertEqual(roster.read_frame(new,0),raw)
                self.assertEqual(encode_persistent_state(player),before)
            # Controlled runtime session with the full verified atlas projection,
            # real source-derived birth and two source-attested EXP thresholds.
            from stoneage_pet_roster_session import ControlledRosterSession, fixture_inputs
            from tools.stoneage_local_filesystem_persistence import LocalFilesystemPersistenceStore
            inputs=fixture_inputs()
            session=ControlledRosterSession(json.loads(json.dumps(inputs)),LocalFilesystemPersistenceStore(root/"saves"))
            session.save("initial")
            initial=encode_persistent_state(session.player)
            with R123Assets(tw10,expected_bytes=len(tw10raw),expected_sha256=hashlib.sha256(tw10raw).hexdigest()) as early, LateMotionAssets(root,pins=pins) as late:
                roster=RuntimeRosterAssets(session.atlas,source_version="recovered25",player=session.player,
                                           templates=session.templates,providers={"tw10":early,"hf74":late})
                plans=[roster.sequence_for_slot(slot=k,**v) for k,v in session.bindings().items()]
                self.assertEqual(roster.read_frame(plans[0],0),roster.read_frame(plans[2],0))
                self.assertEqual(roster.read_frame(plans[1],0),png(414%256))
                self.assertEqual(session.award_one(0).levels_gained,0)
                self.assertEqual(session.award_one(0).levels_gained,1)
                pet=session.player.pets[PetSlot(0)]
                self.assertEqual((pet.state["level"],pet.state["exp"],pet.state["max_exp"]),(2,0,6))
                session.save("grown")
                roster.replace_roster(session.player,session.templates)
                with self.assertRaises(ValueError):
                    roster.read_frame(plans[0],0)
                grown=roster.sequence_for_slot(slot=0,**session.bindings()[0])
                self.assertEqual(grown["roster"]["level"],2)
                self.assertEqual(roster.read_frame(grown,0),raw)
                session.remove(1)
                roster.replace_roster(session.player,session.templates)
                self.assertEqual([row["slot"] for row in roster.roster()],[0,2])
                session.restore("initial")
                self.assertEqual(encode_persistent_state(session.player),initial)
                roster.replace_roster(session.player,session.templates)
                self.assertEqual(roster.read_frame(roster.sequence_for_slot(slot=1,**session.bindings()[1]),0),png(414%256))
                session.restore("grown")
                self.assertEqual(session.player.pets[PetSlot(0)],pet)
                with self.assertRaises(ValueError):
                    session.award_one(0)
            print("PET_CONTROLLED_ROSTER_SESSION_PASS actual source birth, two EXP awards, disk save/restore, provider selection and stale rejection; synthetic image packages")
            print("PET_ROSTER_PROVIDER_PASS actual domain objects and persistence, two synthetic providers, duplicate model, refresh and stale plan refusal")
            # Fail closed on a changed archive, even if the requested member still exists.
            name=ROUTES["r4"][2]
            with (root/name).open("ab") as f:
                f.write(b"changed")
            with LateMotionAssets(root,pins=pins) as assets:
                _,graphic,spr=GROUPS[414]
                with self.assertRaises(ValueError):
                    assets.sequence(source="hf74",source_id="414",graphic=graphic,spr_sha256=spr,sequence_index=0)

    def test_source_qualified_preview_countdown(self):
        from stoneage_pet_preview_timing import tw10_countdown, preview_timing, R101_RECEIPT, R101_RECEIPT_BLOB
        raw=(atlas.lookup.ROOT/R101_RECEIPT).read_bytes()
        self.assertEqual(atlas.lookup.blob(raw),R101_RECEIPT_BLOB)
        receipt=json.loads(raw)
        self.assertFalse(receipt["compiled_contract"]["tick_milliseconds_proven"])
        for row in receipt["native_countdown_replays"]:
            self.assertEqual(tw10_countdown(row["duration"],row["frames"]),row["native_result"])
        for duration,count in ((-1,1),(True,1),(1,True),(1,0x10000000),(0x100000000,1)):
            with self.assertRaises(ValueError):
                tw10_countdown(duration,count)
        p={"source":"tw10","scope":"FULL_TW10_SOURCE_SEQUENCE","duration_raw":1000,"paths":["x"]*12}
        fixed=preview_timing(p,fixed_ms=160)
        self.assertEqual((fixed["interval_ms"],fixed["source_frame_ticks"],fixed["source_cycle_ticks"]),(160,5,60))
        derived=preview_timing(p,fixed_ms=160,tw10_tick_ms=20)
        self.assertEqual((derived["interval_ms"],derived["source_frame_ticks"],derived["source_cycle_ticks"]),(100,5,60))
        self.assertFalse(derived["native_wall_clock_verified"])
        for source,scope in (("hf74","TW85_STRICT_CANDIDATE_COLOR_SEQUENCE"),("tw85_grid","TW85_STORED_PREVIEW_ONLY"),
                             ("tw10","SYNTHETIC_UNKNOWN_SCOPE")):
            later=preview_timing({**p,"source":source,"scope":scope},fixed_ms=160,tw10_tick_ms=20)
            self.assertEqual(later["interval_ms"],160)
            self.assertIsNone(later["source_frame_ticks"])
        for bad in ({**p,"paths":[]},{**p,"duration_raw":0xffffffff,"paths":["x"]}):
            with self.assertRaises(ValueError):
                preview_timing(bad,fixed_ms=160,tw10_tick_ms=20)
        self.assertIsNone(preview_timing(p,fixed_ms=160)["user_tick_ms"])

    def test_authoritative_roster_presentation_changes(self):
        from dataclasses import replace
        from tempfile import TemporaryDirectory
        from stoneage_pet_roster_session import ControlledRosterSession, fixture_inputs
        from stoneage_pet_presentation_events import roster_snapshot, presentation_transition
        from tools.stoneage_local_filesystem_persistence import LocalFilesystemPersistenceStore
        from tools.stoneage_singleplayer_persistence import encode_persistent_state
        with TemporaryDirectory() as tmp:
            session=ControlledRosterSession(json.loads(json.dumps(fixture_inputs())),LocalFilesystemPersistenceStore(Path(tmp)))
            initial=roster_snapshot(session.player)
            session.save("initial")
            self.assertEqual(len(initial["slots"]),3)
            session.award_one(0)
            e=presentation_transition(initial,session.player,phase="fixture_exp")
            self.assertEqual([(c["slot"],c["kind"]) for c in e["changes"]],[(0,"slot_changed")])
            self.assertEqual(e["changes"][0]["after"]["exp"],1)
            self.assertIsNone(e["native_action_code"])
            self.assertFalse(e["native_action_mapping_verified"])
            old=roster_snapshot(session.player)
            session.award_one(0)
            e=presentation_transition(old,session.player,phase="fixture_exp")
            self.assertEqual((e["changes"][0]["before"]["level"],e["changes"][0]["after"]["level"]),(1,2))
            old=roster_snapshot(session.player)
            session.remove(1)
            e=presentation_transition(old,session.player,phase="fixture_remove")
            self.assertEqual([(c["slot"],c["kind"]) for c in e["changes"]],[(1,"slot_removed")])
            old=roster_snapshot(session.player)
            session.restore("initial")
            restored=presentation_transition(old,session.player,phase="fixture_restore")
            self.assertEqual([(c["slot"],c["kind"]) for c in restored["changes"]],[(0,"slot_changed"),(1,"slot_added")])
            self.assertEqual(roster_snapshot(session.player),initial)
            raw=encode_persistent_state(session.player)
            unchanged=presentation_transition(initial,session.player,phase="fixture_save")
            self.assertEqual(unchanged["changes"],[])
            self.assertEqual(encode_persistent_state(session.player),raw)
            with self.assertRaises(ValueError):
                presentation_transition(initial,session.player,phase="invented_attack_sprite")

    def test_safe_offline_serialization(self):
        hostile={"name":"</script><script>alert(1)</script>&"}
        encoded=atlas.safe_json(hostile)
        self.assertNotIn("<",encoded)
        self.assertEqual(json.loads(encoded),hostile)
        self.assertIn("connect-src 'none'",atlas.PAGE)
        self.assertEqual(atlas.PAGE.count("__DATA__"),1)

if __name__=="__main__":
    unittest.main()
