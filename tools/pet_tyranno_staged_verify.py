"""Independent replay for staged and compact Taiwan catalogue numeric evidence.
The current red snapshot is an explicitly verified prefix reference plus append-only
segments. This checks arithmetic and integrity, not official deployment or source truth.
"""
from collections import Counter
from decimal import Decimal, ROUND_HALF_UP
from functools import cache
from hashlib import sha256
from itertools import product
import json
from struct import pack, unpack
from pet_source_screen_query import (
    BRUTON_SAVED_JOIN, load, no_promotion, PREFIX, PERIOD_BRUTON_FORUM_DANA, PERIOD_CN_HORSE_HISTORY,
    PERIOD_CN_THUNDER_FROG, PERIOD_CN2003_SPIRIT_KING, PERIOD_CN2003_GOLD_BLACK,
    PERIOD_TW2006_ULI_KING, ULI_KING_TRADE_COMPARISON, ULI_KING_ACQUISITION_COMPARISON,
    PERIOD_SHEEP_HONOR,
)
from pet_native_evidence import read_local, require

BASE = ("TW-catalogue-25-tyranno.json", "41c766eb245ca04bd4f05b37c3ab6c9568f8d011")
RED_SEGMENTS = [("TW-catalogue-25-red-current-161-262.json", "9336fd5fb48cf6da2cb88423d59e43070d572656"),
                ("TW-catalogue-25-red-current-263-415.json", "cb4df808d9bdda680531f01ac6f67f73e9061632"),
                ("TW-catalogue-25-red-current-416-637.json", "63ed8cd7205d3ab5ab8b76fe545d738a08e99a53")]

def cents(v):
    return int((Decimal(str(v))*100).quantize(Decimal("1"), rounding=ROUND_HALF_UP))

@cache
def _birth_delta_counts():
    # Combine only the two template-independent integer terms. Keep the
    # multiplicity of each composition, including repeated panel results.
    splits = [(a,b,d,10-a-b-d) for a in range(11)
              for b in range(11-a) for d in range(11-a-b)]
    counts = Counter(
        (i+a, j+b, k+d, m+e)
        for i,j,k,m in product(range(-2,3),repeat=4)
        for a,b,d,e in splits
    )
    require(len(counts)==14270 and sum(counts.values())==178750, "birth delta counts")
    # Independent exhaustive offset + split enumeration, including each
    # multiplicity. A shifted weight can leave both totals above unchanged.
    raw = json.dumps(sorted(counts.items()), separators=(",",":")).encode()
    require(sha256(raw).hexdigest()=="ef05aaa40387d7585643bb8cfe3b21fd0b4d86735015fa01323719d5a48079ad",
            "birth delta distribution")
    return tuple(counts.items())

def replay(c):
    tally = Counter()
    base, scale = c["base"], c["initnum"]
    require(len(base)==4 and all(type(x) is int for x in base), "integer template base")
    for delta, weight in _birth_delta_counts():
        v,s,t,q = [(x+y)*scale for x,y in zip(base,delta)]
        # Preserve the original float32 HP round-trip and evaluation order.
        hp = unpack("<f",pack("<f",(4*v+s+t+q)*.01))[0]
        tally[(int(hp),int(s*.01+t*.01*.1+v*.01*.1+q*.01*.05),
               int(t*.01+s*.01*.1+v*.01*.1+q*.01*.05),int(q*.01))] += weight
    require(sum(tally.values()) == c.get("compositions",178750) == 178750 and len(tally) == c.get("distinct_panels",len(tally)), "composition count")
    require([[min(p[k] for p in tally),max(p[k] for p in tally)] for k in range(4)] == c["bounds"], "panel bounds")
    return tally

def numeric_tuple(w):
    return (w["rebirth"],w["level"],*w["panel"],*w["reported_growth"],w["reported_total"])

def verify():
    data = load(PREFIX+BASE[0],BASE[1],read_local)
    no_promotion(data)
    require([r["web_id"] for r in data["rows"]] == list(range(193,201)), "category index")
    ids = [[100,301],[105,302],[106,303,724],[304],[811,979],[812,1036],[813],[814]]
    total = Counter()
    red_tallies = None
    for i,row in enumerate(data["rows"]):
        candidates = row["candidate_comparisons"]
        require([c["template_id"] for c in candidates] == ids[i], "candidate set")
        require(all(c["master_blob"]==data["pins"]["master"] and c["conditional_blob"]==data["pins"]["conditional"] and c["counts_are_probabilities"] is False for c in candidates), "candidate pin")
        tallies = [replay(c) for c in candidates]
        if i==2:
            red_tallies=tallies
        source=row["source"]
        start,end=source["sample_lines"]
        require(start == source["first_sample_line"], "first sample")
        if i!=2:
            require(source["sample_coverage"] == "COMPLETE_DISPLAYED_NUMERIC_TABLE" and end == source["rendered_line_count"]-4, "complete table boundary")
        else:
            require(source["sample_coverage"]=="PARTIAL_CONTIGUOUS_PREFIX" and (start,end)==(70,157), "old red boundary")
        counts=Counter({k:0 for k in row["numeric_summary"]})
        seen=set()
        patterns=Counter()
        pos=start
        for w in row["sample_groups"]:
            lo,hi=w["lines"]
            n=hi-lo+1
            require(lo==pos and n>0 and n==w["multiplicity"], "line continuity")
            pos=hi+1
            seen.add(numeric_tuple(w))
            eligible=w["rebirth"]==0 and w["level"]==1
            zero=not any(w["reported_growth"])
            birth=[not l<=v<=h for v,(l,h) in zip(w["panel"],row["reported_birth_bounds"])] if eligible else None
            growth=[not cents(l)<=cents(v)<=cents(h) for v,(l,h) in zip(w["reported_growth"],row["reported_growth_bounds"])] if eligible and not zero else None
            matches=[{"template_id":c["template_id"],"compositions":t[tuple(w["panel"])]} for c,t in zip(candidates,tallies)] if eligible else None
            delta=sum(cents(v) for v in w["reported_growth"][1:])-cents(w["reported_total"])
            require((birth,growth,matches,zero,delta)==(w["birth_outside_fields"],w["growth_outside_rounded_fields"],w["conditional_candidate_matches"],w["zero_growth_unqualified"],w["total_delta_hundredths"]), "numeric replay: "+row["name"]+" line "+str(lo))
            positive=[m["template_id"] for m in matches or [] if m["compositions"]>0]
            if eligible:
                patterns["+".join(map(str,positive)) or "NONE"]+=n
            counts["sample_positions"]+=n
            counts["eligible_unreborn_level1"]+=n*eligible
            counts["any_candidate_matches"]+=n*(eligible and bool(positive))
            counts["all_candidate_exclusions"]+=n*(eligible and not positive)
            counts["multiple_candidate_matches"]+=n*(len(positive)>1)
            counts["birth_conflict_rows"]+=n*bool(birth and any(birth))
            counts["growth_conflict_rows"]+=n*bool(growth and any(growth))
            counts["zero_growth_rows"]+=n*zero
            counts["printed_total_differences"]+=n*(delta!=0)
            counts["non_level1_rows"]+=n*(w["level"]!=1)
        counts["group_count"]=len(row["sample_groups"])
        counts["distinct_numeric_tuples"]=len(seen)
        require(pos==end+1 and dict(counts)==row["numeric_summary"], "page counts: "+row["name"])
        if "eligible_candidate_match_patterns" in row:
            require(dict(patterns)==row["eligible_candidate_match_patterns"], "patterns: "+row["name"])
        total.update(counts)
    require(total["sample_positions"]==data["summary"]["numeric_sample_positions"]==1809 and total["group_count"]==data["summary"]["numeric_groups"]==1321 and data["summary"]["official_closures"]==0, "base totals")
    pos=161
    previous_segment=None
    red_segment_positions=0
    red=data["rows"][2]
    for name,pin in RED_SEGMENTS:
        part=load(PREFIX+name,pin,read_local)
        no_promotion(part)
        require(part["base_receipt"]=={"path":PREFIX+BASE[0],"blob":BASE[1],"pointer":["rows",2]}, "red base")
        prefix=part["prefix_reuse"]
        require(prefix["old_snapshot_lines"]==red["source"]["sample_lines"] and prefix["new_snapshot_lines"]==[73,160] and prefix["offset"]==3 and prefix["positions"]==88 and prefix["exact_numeric_tuples_verified"] is True, "prefix relation")
        require(part["source"]["rendered_line_count"]==641 and part["segment"]["lines"][0]==pos, "current snapshot")
        if previous_segment is not None:
            require(part["previous_segment"] == previous_segment, "segment predecessor and anchor")
        counts=Counter({k:0 for k in part["segment"]["counts"]})
        patterns=Counter()
        seen=set()
        for w in part["segment"]["groups"]:
            lo,hi=w["lines"]
            n=hi-lo+1
            v=w["values"]
            require(lo==pos and n>0 and len(v)==11, "segment continuity")
            pos=hi+1
            seen.add(tuple(v))
            eligible=v[0]==0 and v[1]==1
            matches=[[c["template_id"],t[tuple(v[2:6])]] for c,t in zip(red["candidate_comparisons"],red_tallies)] if eligible else None
            require(matches==w["conditional_candidate_matches"], "segment replay")
            pattern="+".join(str(x[0]) for x in matches or [] if x[1]>0) or "NONE"
            counts["positions"]+=n
            counts["eligible"]+=n*eligible
            counts["zero_panel"]+=n*(not any(v[2:6]))
            counts["non_level1"]+=n*(v[1]!=1)
            if eligible:
                patterns[pattern]+=n
                counts["any_match"]+=n*(pattern!="NONE")
                counts["no_match"]+=n*(pattern=="NONE")
        require(pos==part["segment"]["lines"][1]+1==part["source"]["next_sample_line"] and dict(counts)==part["segment"]["counts"] and dict(patterns)==part["segment"]["patterns"] and len(seen)==part["segment"]["distinct_tuples"] and part["official_closures"]==0, "segment totals")
        red_segment_positions+=counts["positions"]
        previous_segment={"path":PREFIX+name,"blob":pin,"last_line":pos-1,"anchor_values":part["segment"]["groups"][-1]["values"]}
    require(pos==638 and pos==part["source"]["rendered_line_count"]-3 and part["status"]=="DRAFT_COMPLETE_DISPLAYED_NUMERIC_TABLE", "final red coverage")
    require(red_segment_positions==477 and prefix["positions"]+red_segment_positions==565 and total["sample_positions"]+red_segment_positions==2286, "full family coverage")
    print("PET_TYRANNO_STAGED_REPLAY_PASS complete_tables=8 total_positions=2286 red_positions=565 official_closures=0")

def verify_birds():
    data=load(PREFIX+"TW-catalogue-24-birds.json","76c5a6c6b283ced6ccbfafe96e841cdf37e176d1",read_local)
    receipt=load(PREFIX+"TW-catalogue-24-independent-replay.json","d57b0681ecf10a8c81167b891c3e2e30c2052162",read_local)
    no_promotion(data)
    no_promotion(receipt)
    require(receipt["source_receipt"]["blob"]=="76c5a6c6b283ced6ccbfafe96e841cdf37e176d1" and receipt["pins"]==data["pins"], "bird provenance")
    require([r["web_id"] for r in data["rows"]]==list(range(185,193)), "bird index")
    ids=[[291],[292,558,590],[293],[294],[807],[808],[809],[810]]
    totals=Counter()
    for i,row in enumerate(data["rows"]):
        candidates=row["candidate_comparisons"]
        require([c["template_id"] for c in candidates]==ids[i], "bird candidate identities")
        tallies=[replay(c) for c in candidates]
        pos,end=row["source"]["sample_lines"]
        require(end==row["source"]["rendered_line_count"]-4 and row["source"]["sample_coverage"]=="COMPLETE_DISPLAYED_NUMERIC_TABLE", "bird table boundary")
        counts=Counter()
        seen=set()
        for group in row["sample_groups"]:
            lo,hi=group["lines"]
            v=group["values"]
            n=hi-lo+1
            require(lo==pos and n>0 and len(v)==11,"bird line continuity")
            pos=hi+1
            seen.add(tuple(v))
            zero=not any(v[6:10])
            counts["zero_growth"]+=n*zero
            counts["printed_total_difference"]+=n*(sum(cents(x) for x in v[7:10])!=cents(v[10]))
            counts["positions"]+=n
            if v[0]==0 and v[1]==1:
                matches=sum(t[tuple(v[2:6])]>0 for t in tallies)
                counts["eligible"]+=n
                counts["any_match"]+=n*(matches>0)
                counts["all_excluded"]+=n*(matches==0)
                counts["multiple_candidate_matches"]+=n*(matches>1)
                counts["birth_conflict"]+=n*any(not l<=x<=h for x,(l,h) in zip(v[2:6],row["reported_birth_bounds"]))
                counts["growth_conflict"]+=n*(not zero and any(not cents(l)<=cents(x)<=cents(h) for x,(l,h) in zip(v[6:10],row["reported_growth_bounds"])))
        counts["groups"]=len(row["sample_groups"])
        counts["distinct_within_label_tuples"]=len(seen)
        require(pos==end+1 and counts["positions"]==row["numeric_positions"],"bird page counts")
        cols=["positions","eligible","any_match","all_excluded","multiple_candidate_matches","birth_conflict","growth_conflict","printed_total_difference"]
        require([row["web_id"]]+[counts[k] for k in cols]==receipt["rows"][i],"bird independent per-page totals")
        totals.update(counts)
    require(all(totals[k]==v for k,v in receipt["summary"].items() if k!="official_closures"),"bird family totals")
    require(data["summary"]["official_closures"]==receipt["official_closures"]==0,"bird official boundary")
    print("PET_BIRDS_REPLAY_PASS complete_tables=8 total_positions=1245 official_closures=0")


def verify_compact_family(data, web_ids, candidate_ids, label):
    no_promotion(data)
    receipt=data["replay"]
    require([r["web_id"] for r in data["rows"]]==list(web_ids), label + " index")
    totals=Counter()
    for i,row in enumerate(data["rows"]):
        candidates = row["candidate_comparisons"]
        ids = [candidate["template_id"] for candidate in candidates]
        require(ids == candidate_ids[i], label + " candidate identity")
        tallies = [replay(candidate) for candidate in candidates]
        source = row["source"]
        empty = source["sample_coverage"] == "EMPTY_DISPLAYED_NUMERIC_TABLE"
        if source.get("position_basis") == "HTML_TABLE_DATA_ROW_1_BASED":
            group_range = "ordinals"
            pos, end = 1, source["html_data_rows"]
            require(source["sample_ordinals"] == (None if empty else [pos, end])
                    and empty == (end == 0), label + " HTML table boundary")
        else:
            group_range = "lines"
            if empty:
                require(source["sample_lines"] is None, label + " empty rendered table")
                end = source["table_header_line"]
                pos = end + 1
            else:
                pos, end = source["sample_lines"]
            blank_lines = source.get("blank_lines_before_footer", 0)
            require(end == source["rendered_line_count"] - 4 - blank_lines, label + " rendered table boundary")
        if empty:
            require(not row["sample_groups"] and row["numeric_positions"] == 0, label + " empty table")
        else:
            require(source["sample_coverage"] == "COMPLETE_DISPLAYED_NUMERIC_TABLE", label + " table coverage")
        patterns = Counter()
        counts=Counter()
        seen=set()
        for group in row["sample_groups"]:
            lo,hi=group[group_range]
            v=group["values"]
            n=hi-lo+1
            require(lo==pos and n>0 and len(v)==11,label + " line continuity")
            pos=hi+1
            seen.add(tuple(v))
            zg=not any(v[6:10])
            zp=not any(v[2:6])
            counts["positions"]+=n
            counts["zero_growth"]+=n*zg
            counts["printed_total_difference"]+=n*(sum(cents(x) for x in v[7:10])!=cents(v[10]))
            if v[0]==0 and v[1]==1:
                counts["zero_panel"]+=n*zp
                if not zp:
                    hits = [template_id for template_id, tally in zip(ids, tallies) if tally[tuple(v[2:6])]]
                    match = bool(hits)
                    patterns["+".join(map(str, hits)) or "NONE"] += n
                    counts["eligible"]+=n
                    counts["matches"]+=n*match
                    counts["exclusions"]+=n*(not match)
                    counts["birth_conflict"]+=n*any(not l<=x<=h for x,(l,h) in zip(v[2:6],row["reported_birth_bounds"]))
                    counts["growth_conflict"]+=n*(not zg and any(not cents(l)<=cents(x)<=cents(h) for x,(l,h) in zip(v[6:10],row["reported_growth_bounds"])))
        counts["groups"]=len(row["sample_groups"])
        counts["distinct"]=len(seen)
        counts["distinct_candidate_panels"] = sum(len(tally) for tally in tallies)
        if "eligible_candidate_match_patterns" in row:
            require(dict(patterns) == row["eligible_candidate_match_patterns"], label + " candidate patterns")
        require(pos==end+1 and counts["positions"]==row["numeric_positions"],label + " page counts")
        require([row["web_id"]]+[counts[k] for k in receipt["columns"][1:]]==receipt["rows"][i],label + " independent per-page totals")
        totals.update(counts)
    require(all(totals[k]==v for k,v in receipt["summary"].items()),label + " family totals")
    require(data["summary"]["official_closures"] == receipt["official_closures"] == 0, label + " official boundary")


def verify_flying_dragons():
    data = load(PREFIX+"TW-catalogue-23-flying-dragons.json","953a755fbbeb1e49ab4b7d1a11b0f3d9ecd1c94d",read_local)
    verify_compact_family(data, range(177, 185), [[271], [272], [273], [274], [803], [804], [805], [806]], "flying dragon")
    require(data["rows"][1]["sample_groups"][-1]["values"][0]==10,"literal rebirth sentinel")
    require(data["rows"][3]["reported_growth_bounds"][0][1]==1199,"literal HP growth maximum")
    require(data["rows"][6]["reported_growth_bounds"]==[[0,0]]*4,"zero reported growth range")
    print("PET_FLYING_DRAGON_REPLAY_PASS complete_tables=8 total_positions=196 eligible=132 zero_panel=9 official_closures=0")


def verify_rendered_line_readback(data, expected_positions):
    expected = []
    for row in data["rows"]:
        source = row["source"]
        sample_lines = source["sample_lines"]
        first, last = [line - 1 for line in sample_lines] if sample_lines else (None, None)
        expected.append([row["web_id"], source["rendered_line_count"] - 1,
                         first, last, row["numeric_positions"]])
    require(expected == data["source_readback"]["rows"], "shifted readback boundaries")
    require(sum(row[-1] for row in expected) == data["summary"]["numeric_positions"] == expected_positions,
            "shifted readback positions")


def verify_elephants():
    data = load(PREFIX+"TW-catalogue-22-elephants.json","7a61c7be5955e266d26147f01a6b724a6b5e380b",read_local)
    verify_compact_family(data, range(169, 177), [[261], [262], [263], [264], [799], [800], [801], [802]], "elephant")
    verify_rendered_line_readback(data, 167)
    require(data["replay"]["summary"]["zero_panel"] == 3, "elephant zero panels")
    for i in (4, 6):
        require(data["rows"][i]["reported_growth_bounds"] == [[0, 0]] * 4,
                "elephant literal zero growth bounds")
    require(data["rows"][6]["reported_level1_acquisition_context"] is None,
            "elephant missing acquisition preserved")
    print("PET_ELEPHANT_REPLAY_PASS complete_tables=8 total_positions=167 eligible=42 zero_panel=3 official_closures=0")


def verify_thunder_dragons():
    data = load(PREFIX + "TW-catalogue-21-thunder-dragons.json", "e3644d1922a486ef5f6a90d994c0bac9565b865d", read_local)
    verify_compact_family(data, range(161, 169), [[251], [252], [253], [254], [255], [796], [797], [798]], "thunder dragon")
    verify_rendered_line_readback(data, 652)
    limits = data["source_readback"]
    require(limits["two_rendering_numeric_matches"] == 479 and limits["page_163_overlap_positions"] == 215
            and limits["page_163_reopened_only_positions"] == 173, "thunder dragon overlap and completion")
    require(data["rows"][4]["reported_growth_bounds"][0] == [1.78, 1038], "literal thunder dragon HP growth")
    require(all(data["rows"][i]["reported_level1_acquisition_context"] is None for i in (5, 6)),
            "thunder dragon acquisition blanks")
    print("PET_THUNDER_DRAGON_REPLAY_PASS complete_tables=8 total_positions=652 eligible=393 official_closures=0")


def verify_sea_masters():
    data = load(PREFIX + "TW-catalogue-20-sea-masters.json", "fc8072bb767dd5ef490f626395f9d022ee602410", read_local)
    ids = [[241], [242], [243], [244], [792], [793, 908], [794], [795]]
    verify_compact_family(data, range(153, 161), ids, "sea master")
    limits = data["source_readback"]
    require(limits["page_153_overlap_positions"] == 265 and limits["page_153_reopened_only_positions"] == 85
            and data["rows"][0]["numeric_positions"] == 354, "sea master long table")
    row = data["rows"][5]
    require(row["reported_capacity"] == 5
            and [c["master_capacity"] for c in row["candidate_comparisons"]] == [5, 4]
            and len({c["master_graphic"] for c in row["candidate_comparisons"]}) == 1
            and row["eligible_candidate_match_patterns"] == {"908": 2}, "sea master conflicting matches")
    require(data["rows"][4]["source"]["sample_coverage"] == "EMPTY_DISPLAYED_NUMERIC_TABLE",
            "sea master empty source table")
    print("PET_SEA_MASTER_REPLAY_PASS complete_tables=8 total_positions=423 eligible=57 official_closures=0")


def verify_categories_16_to_19():
    families = (
        (('TW-catalogue-19-flying-frogs.json', '0d92efe01faa8c0c9e809022225624f977718505'),
         range(145, 153), [[231], [232], [233], [234], [788, 917], [789], [790], [791]], 869, (147, 76, 489)),
        (('TW-catalogue-18-sharks.json', '42d4bece1c2d03b9d495be9b5b192ab565c2b617'),
         range(137, 145), [[221], [222], [223], [224], [784], [785], [786], [787]], 859, (139, 88, 453)),
        (('TW-catalogue-17-rhinoceroses.json', 'eaebdf25592b82335f65781a10e38fa67906b86a'),
         range(129, 137), [[211, 559], [212], [213], [214], [780], [781], [782], [783]], 524, (135, 267, 118)),
        (('TW-catalogue-16-tigers.json', '4792578c3a2f7256e390c202fc3ce8444a2a8929'),
         [121, 122, 123, 124, 125, 127, 128, 1000], [[191], [192], [193], [194], [776], [778], [779], [524]], 1121, (122, 24, 353)),
    )
    for (name, blob), web_ids, candidates, positions, (long_page, overlap, reopened) in families:
        data = load(PREFIX + name, blob, read_local)
        verify_compact_family(data, web_ids, candidates, name)
        summary = data["summary"]
        require(summary["numeric_positions"] == data["replay"]["summary"]["positions"] == positions,
                name + " position count")
        require(summary["summary_pages"] == summary["complete_numeric_pages"] == len(data["rows"])
                and summary["empty_numeric_pages"] == sum(not r["sample_groups"] for r in data["rows"]),
                name + " empty table count")
        readback = [{"web_id": long_page, "overlap_numeric_positions": overlap,
                     "shifted_reopened_only_positions": reopened, "reopened_line_offset": -1}]
        require(data["source_readback"]["rows"] == readback, name + " shifted overlap readback")
        print(f"PET_COMPACT_CATALOGUE_REPLAY_PASS {name} positions={positions} official_closures=0")


def verify_categories_14_and_15():
    families = (
        (('TW-catalogue-15-kakels.json', '9abbc61968e0a9c68f88bb30408430f45c92097a'),
         range(113, 121), [[181], [182], [183], [184], [772], [773], [774], [775]], 103),
        (('TW-catalogue-14-buke.json', '205974fbd29a1c0ad92e5b36686ac34955905151'),
         range(105, 113), [[171], [172], [173], [174], [175], [769], [770], [771]], 332),
    )
    for (name, blob), web_ids, candidates, positions in families:
        data = load(PREFIX + name, blob, read_local)
        verify_compact_family(data, web_ids, candidates, name)
        verify_rendered_line_readback(data, positions)
        print(f"PET_COMPACT_CATALOGUE_READBACK_PASS {name} positions={positions} official_closures=0")


def verify_category_13():
    data = load(PREFIX + "TW-catalogue-13-gorillas.json", "0f5d200d79c9ddc88284ac9e19d0a2d961455563", read_local)
    verify_compact_family(data, range(97, 105), [[141], [142], [143], [144], [765], [766], [767], [768]], "gorilla")
    require(data["summary"]["numeric_positions"] == 548 and data["source_readback"]["full_numeric_positions"] == 548
            and data["source_readback"]["full_numeric_pages"] == 8, "gorilla source scope")
    require(data["source_readback"]["rows"] == [[r["web_id"], r["source"]["rendered_line_count"], *r["source"]["sample_lines"], r["numeric_positions"]] for r in data["rows"]], "gorilla readback boundaries")
    row = data["rows"][6]
    require(row["carrier_name_conflict"]["tw_original_label"] == "梅爾頓 "
            and all(x["name"] == "梅爾頓 " for x in row["tw_compiled_positions"])
            and all(x["name"] == "梅尔顿 " for x in row["cn_compiled_positions"])
            and row["candidate_comparisons"][0]["master_client_join_status"] == "NO_QUALIFIED_NAME_GRAPHIC_LINK",
            "gorilla whitespace variant must not become exact name/graphic match")
    require(data["replay"]["summary"]["matches"] == 205 and data["replay"]["summary"]["exclusions"] == 109, "gorilla panel replay totals")
    print("PET_GORILLA_REPLAY_PASS positions=548 matches=205 exclusions=109 official_closures=0")


def verify_category_12():
    data = load(PREFIX + "TW-catalogue-12-kebit.json", "9b2beb1d52427d7b55dc93ec98fb2f33060d5ef3", read_local)
    verify_compact_family(data, range(89, 97), [[111], [112, 1062], [113], [114], [761], [762], [763], [764]], "kebi")
    require(data["summary"]["numeric_positions"] == 433 and data["source_readback"]["full_numeric_positions"] == 433
            and data["source_readback"]["full_numeric_pages"] == 8, "kebi source scope")
    require(data["source_readback"]["rows"] == [[r["web_id"], r["source"]["rendered_line_count"], *(r["source"]["sample_lines"] or [None, None]), r["numeric_positions"]] for r in data["rows"]], "kebi readback boundaries")
    require([data["rows"][i]["source"]["independent_suffix_readback"]["positions"] for i in (2, 3)] == [71, 156], "kebi suffix readback")
    dual = data["rows"][1]
    require(dual["eligible_candidate_match_patterns"] == {"112+1062": 11, "NONE": 1}
            and replay(dual["candidate_comparisons"][0]) == replay(dual["candidate_comparisons"][1]), "kebi dual conditional equivalence")
    require(data["rows"][5]["source"]["sample_coverage"] == "EMPTY_DISPLAYED_NUMERIC_TABLE", "kebi empty table")
    require(any(g["lines"] == [181, 191] and g["values"][6] == 1.76 for g in data["rows"][3]["sample_groups"]), "kebi literal HP growth outlier")
    require(data["replay"]["summary"]["matches"] == 149 and data["replay"]["summary"]["exclusions"] == 252, "kebi panel replay totals")
    print("PET_KEBI_REPLAY_PASS positions=433 matches=149 exclusions=252 official_closures=0")


def verify_category_11():
    data = load(PREFIX + "TW-catalogue-11-rabbits.json", "bee1ab7082b9aeb4c12ca8fc6c74040dff205799", read_local)
    verify_compact_family(data, range(81, 89), [[101], [102, 1063], [103], [104, 589], [757], [758], [759], [760]], "rabbits")
    require(data["summary"]["numeric_positions"] == 961 and data["source_readback"]["full_numeric_positions"] == 961
            and data["source_readback"]["full_numeric_pages"] == 8, "rabbit source scope")
    require(data["source_readback"]["rows"] == [[r["web_id"], r["source"]["rendered_line_count"], *r["source"]["sample_lines"], r["numeric_positions"]] for r in data["rows"]], "rabbit readback boundaries")
    for row in (data["rows"][1], data["rows"][3]):
        require(replay(row["candidate_comparisons"][0]) == replay(row["candidate_comparisons"][1]), "rabbit dual conditional equivalence")
    row = data["rows"][3]
    require(row["source"]["independent_suffix_readback"]["positions"] == 401 and row["source"]["independent_prefix_readback"]["positions"] == 449, "rabbit split readback")
    require(row["reported_element_points"] == [2, 9, 0, 0] and all(c["master_elements"] == [20, 80, 0, 0] and not c["element_agreement"] for c in row["candidate_comparisons"]), "rabbit element conflict")
    require(row["source"]["boundary_corrections"][0]["lines"] == [475, 476] and any(g["lines"] == [475, 503] and g["values"][6] == 9 for g in row["sample_groups"]), "rabbit boundary correction")
    require(data["replay"]["summary"]["matches"] == 838 and data["replay"]["summary"]["exclusions"] == 26, "rabbit panel replay totals")
    print("PET_RABBITS_REPLAY_PASS positions=961 matches=838 exclusions=26 official_closures=0")



def verify_category_10():
    data = load(PREFIX + "TW-catalogue-10-human-dragons.json", "6b6fa54ab2b7c036b2a3c7afb9fa8b829cfd70e0", read_local)
    no_promotion(data)
    require(data["summary"]["traceable_pending_positions"] == 0, "cat10 source gate")
    ids = [91, 92, 93, 94, 95, 754, 755, 756, 203, None, None, None, None, None]
    web_ids = [73, 74, 75, 76, 77, 78, 79, 80, 410, 411, 412, 413, 414, 423]
    require([r["web_id"] for r in data["rows"]] == web_ids, "cat10 index")
    audit = data["source_readback"]["traceable_audit"]
    receipt = data["replay"]
    total = Counter()
    for row, tid, expected in zip(data["rows"], ids, receipt["rows"]):
        source = row["source"]
        start, end = source["sample_lines"]
        require(end == source["rendered_line_count"] - 4 and start == source["table_header_line"] + 1,
                "cat10 source bounds")
        values = {}
        pos = start
        groups = row["sample_groups"]
        for group in groups:
            lo, hi = group["lines"]
            value = tuple(group["values"])
            require(lo == pos and hi >= lo and len(value) == 11, "cat10 numeric continuity")
            for n in range(lo, hi + 1):
                values[n] = value
            pos = hi + 1
        require(pos == end + 1 and len(values) == row["numeric_positions"], "cat10 row count")
        covered = set()
        for proof in audit["receipts"]:
            if proof["web_id"] != row["web_id"]:
                continue
            lo, hi = proof["range"]
            lines = set(range(lo, hi + 1))
            require(lines <= values.keys() and not (lines & covered)
                    and len(lines) == proof["positions"]
                    and proof["matched_before_correction"] + len(proof["corrections"]) == len(lines),
                    "cat10 readback receipt")
            covered.update(lines)
            for correction in proof["corrections"]:
                require(correction["line"] in lines and tuple(correction["new"]) == values[correction["line"]]
                        and correction["old"] != correction["new"], "cat10 correction")
        require(covered == values.keys(), "cat10 full readback")
        candidates = row["master_exact_label_candidates"]
        require([c["template_id"] for c in candidates] == ([] if tid is None else [tid]), "cat10 exact candidates")
        tally = replay(candidates[0]) if tid is not None else None
        eligible = matched = zero = zg = delta = 0
        excluded = []
        for group in groups:
            lo, hi = group["lines"]
            n = hi - lo + 1
            value = group["values"]
            zg += n * (not any(value[6:10]))
            delta += n * (sum(cents(x) for x in value[7:10]) != cents(value[10]))
            if value[0:2] == [0, 1]:
                if not any(value[2:6]):
                    zero += n
                else:
                    eligible += n
                    if tally is not None:
                        if tally[tuple(value[2:6])]:
                            matched += n
                        else:
                            excluded.append([lo, hi])
        row_counts = {"web_id": row["web_id"], "template_id": tid, "positions": len(values),
                      "distinct": len(set(values.values())), "zero_panel_label0_level1": zero,
                      "zero_growth": zg, "printed_total_difference": delta,
                      "level1_label0_nonzero": eligible,
                      "conditional_matches": matched if tally is not None else None,
                      "conditional_exclusions": eligible - matched if tally is not None else None,
                      "excluded_line_ranges": excluded if tally is not None else None,
                      "candidate_panel_count": len(tally) if tally is not None else None,
                      "compositions": 178750 if tally is not None else 0}
        require(all(expected[k] == val for k, val in row_counts.items()), "cat10 replay " + row["name"])
        if tid == 95:
            verify_bruton_guardian_panel_comparison(row, tally)
        total.update({"positions": len(values), "distinct_tuples_within_labels": row_counts["distinct"],
                      "zero_panels": zero, "zero_growth": zg, "printed_total_difference": delta})
        if tally is not None:
            total.update({"ordinary_eligible": eligible, "ordinary_matches": matched,
                          "ordinary_exclusions": eligible - matched, "enumerated_compositions": 178750})
        else:
            require(not row["cn_exact_label_positions"] and not row["tw_exact_label_positions"]
                    and row["base_name_candidate_web_id"] in web_ids[:9], "cat10 modified identity boundary")
            total.update({"modified_positions": len(values), "modified_level1_label0": eligible})
    require(dict(total) == receipt["summary"], "cat10 replay totals")
    require(total["positions"] == audit["verified_positions"] == 2546
            and data["summary"]["official_closures"] == receipt["official_closures"] == 0,
            "cat10 scope and official boundary")
    require(sum(len(r["cn_exact_label_positions"]) for r in data["rows"]) == 28
            and sum(len(r["tw_exact_label_positions"]) for r in data["rows"]) == 45, "cat10 portrait scope")
    print("PET_HUMAN_DRAGON_REPLAY_PASS positions=2546 eligible=1386 matches=1076 exclusions=310 official_closures=0")


def verify_bruton_guardian_panel_comparison(row, primary_tally):
    record = load(PREFIX + BRUTON_SAVED_JOIN[0], BRUTON_SAVED_JOIN[1], read_local)
    no_promotion(record)
    comparison = record["player_catalogue_panel_comparison"]
    require(row["web_id"] == 77 and comparison["candidate_template_ids"] == [95, 696], "Bruton comparison scope")
    guardian_tally = replay(comparison["guardian_model"])
    overlap = {"primary_only": 0, "guardian_only": 0, "both": 0, "neither": 0}
    outcomes = {(True, False): "primary_only", (False, True): "guardian_only",
                (True, True): "both", (False, False): "neither"}
    guardian_matches = []
    for group in row["sample_groups"]:
        lo, hi = group["lines"]
        values = group["values"]
        panel = tuple(values[2:6])
        if values[:2] != [0, 1] or not any(panel):
            continue
        guardian_match = bool(guardian_tally[panel])
        overlap[outcomes[bool(primary_tally[panel]), guardian_match]] += hi - lo + 1
        if guardian_match:
            guardian_matches.append([lo, hi])
    require(overlap == comparison["overlap"]
            and sum(overlap.values()) == comparison["complete_level_one_rebirth_zero_positions"]
            and guardian_matches == comparison["guardian_match_line_groups"], "Bruton guardian comparison replay")
    forum = load(PREFIX + PERIOD_BRUTON_FORUM_DANA[0], PERIOD_BRUTON_FORUM_DANA[1], read_local)
    no_promotion(forum)
    panels = forum["index_context"][0]["panels"]
    require(len({panel["post_id"] for panel in panels}) == len(panels) == 14, "Bruton forum post references")
    for panel in panels:
        numbers = panel["displayed_numbers"]
        require(panel["actual_level"] is None and panel["actual_rebirth_count"] is None
                and panel["conditional_matching_compositions"]
                    == {"95": primary_tally[tuple(numbers)], "696": guardian_tally[tuple(numbers)]}
                and panel["same_numeric_tuple_catalogue_line_groups"]
                    == [group["lines"] for group in row["sample_groups"] if group["values"][2:6] == numbers],
                "Bruton forum caption conditional result and catalogue tuple comparison")



def verify_category_9():
    data = load(PREFIX + "TW-catalogue-09-skateboards.json", "789c4565e840ceaa278a51b2bea97db057cf9ab0", read_local)
    verify_compact_family(data, range(65, 73), [[n] for n in range(81, 89)], "skateboards")
    audit = data["source_readback"]["traceable_audit"]
    full = count = 0
    for row in data["rows"]:
        source = row["source"]
        bounds = source["sample_lines"]
        expected = set(range(bounds[0], bounds[1] + 1)) if bounds else set()
        covered = set()
        receipts = [p for p in audit["receipts"] if p["web_id"] == row["web_id"]]
        require(bool(receipts), "cat9 missing source receipt")
        for proof in receipts:
            span = proof["range"]
            positions = set(range(span[0], span[1] + 1)) if span else set()
            require(not (covered & positions) and positions <= expected
                    and len(positions) == proof["positions"] == proof["matched_before_correction"]
                    and not proof["corrections"] and proof["source_line_count"] == source["rendered_line_count"],
                    "cat9 receipt coverage")
            covered.update(positions)
        require(covered == expected and len(covered) == row["numeric_positions"]
                and source["traceable_full_numeric_readback"]["positions"] == len(expected)
                and receipts[-1]["footer_confirmed"], "cat9 full readback")
        count += len(covered)
        full += 1
        require(len(row["cn_compiled_positions"]) == 2 and len(row["tw_compiled_positions"]) == 4,
                "cat9 portrait scope")
        require(len({r["portrait_alias"] for r in row["cn_compiled_positions"] + row["tw_compiled_positions"]}) == 1,
                "cat9 portrait alias")
    require(count == audit["verified_positions"] == data["summary"]["traceable_verified_positions"] == 1955
            and full == data["summary"]["traceable_verified_full_pages"] == 8
            and data["summary"]["traceable_pending_positions"] == 0, "cat9 cumulative scope")
    require([r["web_id"] for r in data["rows"] if not r["numeric_positions"]] == [70, 72],
            "cat9 literal empty tables")
    row = data["rows"][-1]
    require(row["reported_element_points"] == [2, 0, 8, 0]
            and row["candidate_comparisons"][0]["master_elements"] == [20, 0, 0, 80]
            and not row["candidate_comparisons"][0]["element_agreement"], "cat9 element conflict")
    require(any(g["lines"] == [1376, 1385] and g["values"][8] == 6.98 for g in data["rows"][1]["sample_groups"]),
            "cat9 literal high defense growth")
    summary = data["replay"]["summary"]
    require(summary["eligible"] == 994 and summary["matches"] == 881 and summary["exclusions"] == 113
            and summary["growth_conflict"] == 927 and summary["printed_total_difference"] == 625,
            "cat9 replay totals")
    print("PET_SKATEBOARD_REPLAY_PASS positions=1955 eligible=994 matches=881 exclusions=113 official_closures=0")



def verify_category_8():
    data = load(PREFIX + "TW-catalogue-08-dogs.json", "ba11c988b29e717789e94278f383a97f42298bfb", read_local)
    verify_compact_family(data, range(57, 65), [[71, 99], [72], [73], [74], [750], [751], [752], [753]], "dogs")
    audit = data["source_readback"]["traceable_audit"]
    require(len(audit["receipts"]) == 8, "cat8 receipt count")
    total = 0
    for row, proof in zip(data["rows"], audit["receipts"]):
        source = row["source"]
        lo, hi = source["sample_lines"]
        offset = 1 if row["web_id"] == 57 else 0
        require(proof["web_id"] == row["web_id"] and proof["range"] == [lo, hi]
                and proof["live_range"] == [lo - offset, hi - offset]
                and proof["live_line_count"] == source["rendered_line_count"] - offset
                and proof["stored_line_offset"] == offset
                and proof["positions"] == proof["matched_before_correction"] == hi - lo + 1 == row["numeric_positions"]
                and proof["footer_confirmed"] and proof["summary_matches"] and not proof["corrections"],
                "cat8 independent source receipt")
        require(source["traceable_full_numeric_readback"]["positions"] == row["numeric_positions"],
                "cat8 row receipt")
        require(len(row["cn_compiled_positions"]) == 2 and len(row["tw_compiled_positions"]) == 4
                and len({r["portrait_alias"] for r in row["cn_compiled_positions"] + row["tw_compiled_positions"]}) == 1,
                "cat8 portrait scope")
        total += row["numeric_positions"]
    require(total == audit["verified_positions"] == data["summary"]["traceable_verified_positions"] == 285
            and data["summary"]["traceable_pending_positions"] == 0
            and data["summary"]["traceable_verified_full_pages"] == 8 and audit["corrected_positions"] == 0,
            "cat8 cumulative source scope")
    first = data["rows"][0]
    a, b = first["candidate_comparisons"]
    require(replay(a) == replay(b) and first["candidate_panel_union_count"] == 473
            and first["eligible_candidate_match_patterns"] == {"71+99": 22, "NONE": 35}, "cat8 same-label dual identity")
    alias = data["rows"][2]
    c = alias["candidate_comparisons"][0]
    require(alias["name"] == "薩多金格" and c["master_name"] == "多薩金格"
            and c["label_relation"] == "EXPLICIT_NAME_ORDER_VARIANT_CANDIDATE"
            and alias["identity_boundary"]["exact_name_candidates"] == 0
            and c["element_agreement"] and c["capacity_agreement"]
            and alias["reported_initial_skills"] == ["攻擊", "防禦", "一擊必殺"]
            and all(x["name"] == "多薩金格" for x in alias["tw_compiled_positions"]),
            "cat8 non-exact identity boundary")
    require(all(row["reported_growth_bounds"] == [[0, 0]] * 4 for row in data["rows"][4:]),
            "cat8 literal zero summary growth")
    require(data["rows"][6]["source"]["blank_lines_before_footer"] == 1
            and data["rows"][6]["reported_habitat"] is None
            and data["rows"][6]["reported_level1_acquisition_context"] is None, "cat8 literal blank source fields")
    require(any(g["lines"] == [146, 151] and g["values"][9] == 1.51 for g in data["rows"][4]["sample_groups"]),
            "cat8 agility growth unchanged")
    summary = data["replay"]["summary"]
    require(summary["eligible"] == 106 and summary["matches"] == 52 and summary["exclusions"] == 54
            and summary["growth_conflict"] == 72 and summary["printed_total_difference"] == 99,
            "cat8 replay totals")
    print("PET_DOG_REPLAY_PASS positions=285 eligible=106 matches=52 exclusions=54 official_closures=0")


def verify_category_7():
    data = load(PREFIX + "TW-catalogue-07-telokun.json", "c13d688bc6f1f9db0001a4d1b7e96e86054e45cb", read_local)
    verify_compact_family(data, range(49, 57), [[61], [62], [63], [64], [65], [747], [748], [749]], "telokun")
    audit = data["source_readback"]["traceable_audit"]
    require(len(audit["receipts"]) == 8, "cat7 readback receipt count")
    total = 0
    for row, proof in zip(data["rows"], audit["receipts"]):
        source = row["source"]
        offset = -1 if row["web_id"] in (50, 51, 52, 53) else 0
        stored = source["sample_lines"]
        live = [x - offset for x in stored] if stored is not None else None
        require(proof["web_id"] == row["web_id"] and proof["range"] == stored
                and proof["live_range"] == live and proof["stored_line_offset"] == offset
                and proof["live_line_count"] == source["rendered_line_count"] - offset
                and proof["positions"] == proof["matched_before_correction"] == row["numeric_positions"]
                and proof["summary_matches"] and proof["footer_confirmed"] and not proof["corrections"],
                "cat7 source readback")
        require(source["traceable_full_numeric_readback"] == proof, "cat7 row receipt")
        require(len(row["cn_compiled_positions"]) == 2 and len(row["tw_compiled_positions"]) == 4
                and len({x["portrait_alias"] for x in row["cn_compiled_positions"] + row["tw_compiled_positions"]}) == 1,
                "cat7 carrier scope")
        require(row["candidate_comparisons"][0]["label_relation"] == "EXACT_WRITTEN_LABEL", "cat7 label")
        total += row["numeric_positions"]
    require(total == audit["verified_positions"] == data["summary"]["traceable_verified_positions"] == 59
            and audit["corrected_positions"] == 0 and data["summary"]["traceable_verified_full_pages"] == 8
            and data["summary"]["traceable_pending_positions"] == 0, "cat7 cumulative source scope")
    require(data["rows"][1]["reported_element_points"] == [4, 5, 0, 0]
            and not data["rows"][1]["candidate_comparisons"][0]["element_agreement"]
            and data["rows"][4]["reported_birth_bounds"][0] == [6538, 25], "cat7 anomalies")
    require(all(row["reported_growth_bounds"] == [[0, 0]] * 4 for row in data["rows"][4:])
            and data["rows"][-1]["source"]["sample_coverage"] == "EMPTY_DISPLAYED_NUMERIC_TABLE"
            and data["rows"][-1]["reported_habitat"] is None
            and data["rows"][-1]["reported_level1_acquisition_context"] is None, "cat7 empty and zero summaries")
    summary = data["replay"]["summary"]
    require(summary["eligible"] == 41 and summary["matches"] == 10 and summary["exclusions"] == 31
            and summary["birth_conflict"] == 32 and summary["growth_conflict"] == 39
            and summary["printed_total_difference"] == 8, "cat7 replay totals")
    print("PET_TELOKUN_REPLAY_PASS positions=59 eligible=41 matches=10 exclusions=31 official_closures=0")


def verify_category_6():
    data = load(PREFIX + "TW-catalogue-06-turtles.json", "d9f3ebf4ac2ec027796f3b38e98983d1be550706", read_local)
    verify_compact_family(data, range(41, 49), [[51, 560], [52], [53, 588], [54], [743], [744], [745], [746]], "turtles")
    audit = data["source_readback"]["traceable_audit"]
    require(len(audit["receipts"]) == 8, "cat6 readback receipt count")
    total = 0
    for row, proof in zip(data["rows"], audit["receipts"]):
        source = row["source"]
        lo, hi = source["sample_lines"]
        covered = set()
        for start, end in proof["verified_ranges"]:
            positions = set(range(start, end + 1))
            require(start <= end and not covered.intersection(positions), "cat6 readback overlap")
            covered.update(positions)
        require(proof["web_id"] == row["web_id"] and proof["url"] == source["url"]
                and proof["live_line_count"] == source["rendered_line_count"]
                and proof["stored_line_offset"] == 0 and not proof["corrections"]
                and covered == set(range(lo, hi + 1))
                and proof["positions"] == row["numeric_positions"] == len(covered)
                and proof["remaining_positions"] == 0 and source["independent_readback"] == proof,
                "cat6 source coverage")
        require(len(row["cn_compiled_positions"]) == 2 and len(row["tw_compiled_positions"]) == 4
                and len({x["portrait_alias"] for x in row["cn_compiled_positions"] + row["tw_compiled_positions"]}) == 1,
                "cat6 carrier scope")
        require(all(c["label_relation"] == "EXACT_WRITTEN_LABEL" for c in row["candidate_comparisons"]), "cat6 label")
        total += len(covered)
    require(total == audit["verified_positions"] == data["summary"]["traceable_verified_positions"] == 1435
            and audit["corrected_positions"] == 0 and data["summary"]["traceable_verified_full_pages"] == 8
            and data["summary"]["traceable_pending_positions"] == 0, "cat6 cumulative source scope")
    for row in (data["rows"][0], data["rows"][2]):
        a, b = row["candidate_comparisons"]
        require(a["row_sha256"] != b["row_sha256"] and replay(a) == replay(b), "cat6 separate identical-panel candidates")
    kalagel = data["rows"][5]
    require(kalagel["reported_growth_bounds"] == [[0, 0]] * 4
            and any(g["lines"] == [73, 73] and g["values"][9] == -1.08 for g in kalagel["sample_groups"])
            and any(g["lines"] == [171, 171] and g["values"][6] == 222.02 for g in kalagel["sample_groups"])
            and any(g["lines"] == [210, 210] and g["values"][2] == 65 and g["values"][6] == 82.63 for g in kalagel["sample_groups"]),
            "cat6 literal Kalagel anomalies")
    require(data["rows"][6]["numeric_positions"] == 1047 and data["rows"][6]["sample_groups"][0]["values"][1] == 8,
            "cat6 Steel Turtle literal level and count")
    summary = data["replay"]["summary"]
    require(summary["eligible"] == 117 and summary["matches"] == 67 and summary["exclusions"] == 50
            and summary["birth_conflict"] == 49 and summary["growth_conflict"] == 61
            and summary["printed_total_difference"] == 415, "cat6 replay totals")
    print("PET_TURTLE_REPLAY_PASS positions=1435 eligible=117 matches=67 exclusions=50 official_closures=0")


def verify_category_5():
    data = load(PREFIX + "TW-catalogue-05-belo.json", "161d17ee28905a1fe86db33636749babb68e7dd6", read_local)
    verify_compact_family(data, range(33, 41), [[41], [42], [43], [44], [739], [740], [741], [742]], "belo")
    audit = data["source_readback"]["traceable_audit"]
    require(len(audit["receipts"]) == 8, "cat5 readback receipt count")
    total = 0
    for row, proof in zip(data["rows"], audit["receipts"]):
        source = row["source"]
        stored = source["sample_lines"]
        require(proof["web_id"] == row["web_id"] and proof["url"] == source["url"]
                and proof["range"] == proof["live_range"] == stored
                and proof["stored_line_offset"] == 0
                and proof["live_line_count"] == source["rendered_line_count"]
                and proof["positions"] == proof["matched_before_correction"] == row["numeric_positions"]
                and proof["summary_matches"] and proof["footer_confirmed"] and not proof["corrections"]
                and source["traceable_full_numeric_readback"] == proof, "cat5 source coverage")
        require(len(row["cn_compiled_positions"]) == 2 and len(row["tw_compiled_positions"]) == 4
                and len({x["portrait_alias"] for x in row["cn_compiled_positions"] + row["tw_compiled_positions"]}) == 1,
                "cat5 carrier scope")
        require(row["candidate_comparisons"][0]["label_relation"] == "EXACT_WRITTEN_LABEL", "cat5 label")
        total += row["numeric_positions"]
    require(total == audit["verified_positions"] == data["summary"]["traceable_verified_positions"] == 365
            and audit["corrected_positions"] == 0 and data["summary"]["traceable_verified_full_pages"] == 8
            and data["summary"]["traceable_pending_positions"] == 0, "cat5 cumulative source scope")
    rows = data["rows"]
    require(rows[1]["reported_capacity"] is None and rows[1]["candidate_comparisons"][0]["capacity_agreement"] is None,
            "cat5 literal blank capacity")
    require(rows[4]["reported_element_points"] == [0, 0, 5, 6]
            and not rows[4]["candidate_comparisons"][0]["element_agreement"], "cat5 elemental conflict")
    require(rows[5]["source"]["sample_coverage"] == "EMPTY_DISPLAYED_NUMERIC_TABLE"
            and rows[5]["source"]["blank_lines_before_footer"] == 1
            and rows[5]["reported_level1_acquisition_context"] is None
            and rows[5]["reported_growth_bounds"] == [[0, 0]] * 4, "cat5 empty source")
    require(any(g["lines"] == [306, 306] and g["values"][2:6] == [0, 0, 0, 0] for g in rows[0]["sample_groups"])
            and any(g["lines"] == [319, 319] and g["values"][8] == 4.96 for g in rows[0]["sample_groups"]),
            "cat5 literal Belo anomalies")
    summary = data["replay"]["summary"]
    require(summary["eligible"] == 167 and summary["matches"] == 21 and summary["exclusions"] == 146
            and summary["zero_panel"] == 1 and summary["zero_growth"] == 2
            and summary["birth_conflict"] == 73 and summary["growth_conflict"] == 150
            and summary["printed_total_difference"] == 142, "cat5 replay totals")
    print("PET_BELO_REPLAY_PASS positions=365 eligible=167 matches=21 exclusions=146 official_closures=0")


def verify_category_4():
    data = load(PREFIX + "TW-catalogue-04-wubaby.json", "32c81c316fc1960a28c2ef48ae6cffc3c07e3a60", read_local)
    verify_compact_family(data, range(25, 33), [[31], [32], [33], [34, 1064], [735], [736], [737], [738]], "Wubaby")
    readback = data["source_readback"]
    audit = readback["traceable_audit"]
    require(readback["staged_input"]["git_blob"] == "c0069efbb9c8d4ff49ad7b0fe538a3785c1045ec"
            and len(audit["receipts"]) == len(data["rows"]), "Wubaby staged receipt and page coverage")
    counts = Counter()
    for row, proof in zip(data["rows"], audit["receipts"]):
        source = row["source"]
        start, end = source["sample_lines"]
        staged_start, staged_end = proof["staged_prefix_range"]
        values = [group["values"] for group in row["sample_groups"]
                  for _ in range(group["lines"][0], group["lines"][1] + 1)]
        prefix_count = staged_end - staged_start + 1
        require(start == staged_start and staged_end <= end
                and row["web_id"] == proof["web_id"] and source["url"] == proof["url"]
                and proof["range"] == proof["live_range"] == [start, end]
                and proof["live_line_count"] == source["rendered_line_count"] and proof["stored_line_offset"] == 0
                and proof["positions"] == len(values) and proof["staged_prefix_positions"] == prefix_count
                and proof["summary_matches"] and proof["footer_confirmed"] and not proof["corrections"]
                and source["traceable_full_numeric_readback"] == proof, "Wubaby readback positions")
        for key, records in (("staged_numeric_sha256", values[:prefix_count]), ("verified_numeric_sha256", values)):
            digest = sha256(json.dumps(records, separators=(",", ":")).encode()).hexdigest()
            require(digest == proof[key], "Wubaby numeric receipt digest")
        cn, tw = row["cn_compiled_positions"], row["tw_compiled_positions"]
        require(len(cn) == 2 and len(tw) == 4
                and all(c["blob"] == data["pins"]["cn_album"] for c in cn)
                and all(c["blob"] == data["pins"]["tw_album"] for c in tw)
                and len({c["portrait_alias"] for c in cn + tw}) == 1, "Wubaby compiled carrier scope")
        counts.update(positions=len(values), staged=prefix_count, cn=len(cn), tw=len(tw))
    require(counts == {"positions": 945, "staged": 223, "cn": 16, "tw": 32}
            and audit["verified_positions"] == counts["positions"]
            and audit["corrected_positions"] == 0
            and readback["staged_input"]["verified_positions"] == counts["staged"],
            "Wubaby cumulative readback scope")
    rows = data["rows"]
    require(rows[0]["sample_groups"][0]["values"] == [0] * 11
            and any(g["lines"] == [75, 77] and g["values"][3] == 77 for g in rows[2]["sample_groups"])
            and any(g["lines"] == [78, 80] and g["values"][4] == 45 for g in rows[2]["sample_groups"]),
            "Wubaby literal sentinel and Ukalu anomalies")
    two_templates = rows[3]["candidate_comparisons"]
    require(two_templates[0]["row_sha256"] != two_templates[1]["row_sha256"]
            and rows[3]["eligible_candidate_match_patterns"] == {"34+1064": 2},
            "Wubaby same-label master ambiguity")
    summary = data["replay"]["summary"]
    require(summary["eligible"] == 160 and summary["matches"] == 34 and summary["exclusions"] == 126
            and summary["zero_growth"] == 3 and summary["printed_total_difference"] == 267,
            "Wubaby replay totals")
    print("PET_WUBABY_REPLAY_PASS positions=945 eligible=160 matches=34 exclusions=126 official_closures=0")


def verify_html_family_readback(data, carrier_counts, label):
    rows = data["rows"]
    readback = data["source_readback"]
    require(len(readback["receipts"]) == len(rows) == len(carrier_counts), label + " readback page coverage")
    total = 0
    for row, proof, expected in zip(rows, readback["receipts"], carrier_counts):
        source = row["source"]
        values = [group["values"] for group in row["sample_groups"]
                  for _ in range(group["ordinals"][0], group["ordinals"][1] + 1)]
        digest = sha256(json.dumps(values, separators=(",", ":")).encode()).hexdigest()
        require(proof == source["independent_html_readback"]
                and source["position_basis"] == "HTML_TABLE_DATA_ROW_1_BASED"
                and proof["web_id"] == row["web_id"] and proof["url"] == source["url"]
                and proof["positions"] == len(values) == source["html_data_rows"]
                and proof["verified_numeric_sha256"] == digest and proof["summary_matches"]
                and proof["table_header_verified"] and proof["footer_confirmed"], label + " HTML readback")
        cn, tw = row["cn_compiled_positions"], row["tw_compiled_positions"]
        require((len(cn), len(tw)) == expected
                and all(c["blob"] == data["pins"]["cn_album"] for c in cn)
                and all(c["blob"] == data["pins"]["tw_album"] for c in tw)
                and len({c["portrait_alias"] for c in cn + tw}) == 1, label + " compiled carrier scope")
        total += len(values)
    require(total == readback["verified_positions"] == data["summary"]["numeric_positions"], label + " readback total")
    return total


def verify_category_3():
    data = load(PREFIX + "TW-catalogue-03-kami.json", "9a6fbfeb6d75a7e6217413e8e85ebc5aa24ceacd", read_local)
    verify_compact_family(data, range(17, 25), [[21], [22], [23], [24], [731], [732], [733], [734]], "Kami")
    total = verify_html_family_readback(data, [(2, 4)] * 8, "Kami")
    rows = data["rows"]
    empty = [r for r in rows if r["source"]["sample_coverage"] == "EMPTY_DISPLAYED_NUMERIC_TABLE"]
    require(total == 174
            and [r["web_id"] for r in empty] == [21, 22, 23]
            and all(r["reported_growth_bounds"] == [[0, 0]] * 4 for r in empty)
            and rows[4]["reported_level1_acquisition_context"] == rows[7]["reported_level1_acquisition_context"] == ["占卜婆婆簽筒"]
            and all(r["reported_level1_acquisition_context"] is None for r in rows[5:7]),
            "Kami empty tables and acquisition context")
    require(rows[0]["sample_groups"][-1]["values"][2:6] == [9, 11, 10, 10], "Kami literal outlying panel")
    summary = data["replay"]["summary"]
    require(summary["eligible"] == 28 and summary["matches"] == 11 and summary["exclusions"] == 17
            and summary["printed_total_difference"] == 28, "Kami replay totals")
    print("PET_KAMI_REPLAY_PASS positions=174 eligible=28 matches=11 exclusions=17 official_closures=0")


def verify_category_2():
    data = load(PREFIX + "TW-catalogue-02-bui.json", "33a4e5b95b627f65c89cc31c09aa013f8a3a5560", read_local)
    verify_compact_family(data, [*range(9, 17), 425], [[11, 587], [12], [13], [14], [15], [728], [729], [730], [1182]], "Bui")
    require(verify_html_family_readback(data, [(2, 4)] * 8 + [(2, 3)], "Bui") == 434, "Bui readback positions")
    first, last = data["rows"][0], data["rows"][-1]
    require(first["candidate_comparisons"][0]["row_sha256"] != first["candidate_comparisons"][1]["row_sha256"]
            and first["eligible_candidate_match_patterns"] == {"11+587": 1, "NONE": 13}, "Bui same-label ambiguity")
    proof = last["source"]["independent_html_readback"]
    require(proof["staged_rendered_range"] == [74, 80] and proof["positions"] == 7
            and proof["staged_rendered_numeric_sha256"] == proof["verified_numeric_sha256"]
            and data["source_readback"]["staged_position_corrections"] == 0
            and last["reported_capacity"] is None and last["candidate_comparisons"][0]["capacity_agreement"] is None
            and last["eligible_candidate_match_patterns"] == {"NONE": 6}, "Bu Yi Ku original readback and uncertainty")
    prior = last["prior_context"]
    require(prior["master_graphic"] == 101876
            and set(prior["master_graphic_client_other_names"].values()) == {"懷沃夫"}
            and {p["program"] for p in last["tw_compiled_positions"]} == {"sa.exe", "sb.exe", "sd.exe"},
            "Bu Yi Ku original graphic and carrier conflict")
    summary = data["replay"]["summary"]
    require(summary["eligible"] == 125 and summary["matches"] == 96 and summary["exclusions"] == 29
            and summary["printed_total_difference"] == 154, "Bui replay totals")
    print("PET_BUI_REPLAY_PASS positions=434 eligible=125 matches=96 exclusions=29 official_closures=0")


def verify_category_1():
    data = load(PREFIX + "TW-catalogue-01-uribo.json", "912ac438bd7a8501f83043a4b2d606b34b6a976e", read_local)
    ids = [[1], [2, 1061], [3, 6, 586], [4], [5], [725], [727], [726], [170]]
    verify_compact_family(data, [*range(1, 9), 399], ids, "Uribo")
    require(verify_html_family_readback(data, [(2, 4)] * 9, "Uribo") == 515, "Uribo readback positions")
    rows = data["rows"]
    legacy = rows[0]["legacy_catalogue_context"]
    accepted = load(legacy["path"], legacy["git_blob"], read_local)
    for row in rows[:8]:
        ref = row["legacy_catalogue_context"]
        prior = accepted["rows"][ref["pointer"][1]]
        require(ref["path"] == legacy["path"] and ref["git_blob"] == legacy["git_blob"]
                and ref["pointer"][0] == "rows" and prior["number"] == row["web_id"]
                and prior["family"] == "uribo" and prior["source_observation"]["name"] == ref["source_name"],
                "Uribo previous catalogue context")
    require("legacy_catalogue_context" not in rows[8], "Uribo King has no legacy row link")
    stan = rows[2]
    require(stan["eligible_candidate_match_patterns"] == {"3+586": 156, "6": 4, "NONE": 12}
            and not stan["candidate_comparisons"][1]["element_agreement"]
            and not stan["candidate_comparisons"][1]["capacity_agreement"]
            and stan["reported_level1_acquisition_context"] == ["瑪麗娜斯漁村外", "轉生寵物(地5風5)"],
            "Uribo Stan catalogue and rebirth candidate differences")
    require(rows[1]["eligible_candidate_match_patterns"] == {"2+1061": 90, "NONE": 43}
            and rows[1]["candidate_comparisons"][0]["master_skill_slots"]
                != rows[1]["candidate_comparisons"][1]["master_skill_slots"]
            and not rows[3]["candidate_comparisons"][0]["element_agreement"]
            and not rows[3]["candidate_comparisons"][0]["capacity_agreement"],
            "Uribo same-name and source field conflicts")
    require(any(g["ordinals"] == [19, 100] and g["values"][:6] == [1, 0, 1, 1, 1, 1]
                for g in rows[0]["sample_groups"])
            and any(g["ordinals"] == [149, 168] and g["values"][:6] == [1, 0, 1, 1, 1, 1]
                for g in rows[1]["sample_groups"])
            and rows[6]["reported_capacity"] is None and rows[6]["reported_growth_bounds"] == [[0, 0]] * 4,
            "Uribo repeated level-zero positions and unfilled capacity")
    summary = data["replay"]["summary"]
    require(summary["eligible"] == 360 and summary["matches"] == 287 and summary["exclusions"] == 73
            and summary["printed_total_difference"] == 162, "Uribo replay totals")
    print("PET_URIBO_REPLAY_PASS positions=515 eligible=360 matches=287 exclusions=73 official_closures=0")


def verify_category_28_full_table():
    label = "Locks current page 217"
    data = load(PREFIX + "TW-catalogue-28-217-full-sample-delta.json", "d0a7aea2534f7f951dc7efe442598a714ce92758", read_local)
    no_promotion(data)
    prior_ref = data["prior"]
    require(prior_ref["row_pointer"] == ["rows", 0], label + " prior row")
    prior = load(prior_ref["path"], prior_ref["git_blob"], read_local)
    old = prior["rows"][0]
    source = data["source"]
    require(old["web_id"] == data["web_id"] == 217 and old["name"] == data["name"]
            and prior_ref["source_url"] == old["source"]["url"] and source["summary_fields_match_prior"]
            and source["footer_confirmed"] and source["sample_ordinals"] == [1, 2508]
            and source["position_basis"] == "HTML_TABLE_DATA_ROW_1_BASED"
            and source["sample_coverage"] == "COMPLETE_DISPLAYED_NUMERIC_TABLE", label + " provenance")
    selected = {}
    require(len(prior_ref["selected_positions"]) == len(old["samples"]) == 10, label + " prior sample count")
    for i, mapping in enumerate(prior_ref["selected_positions"]):
        old_sample = old["samples"][i]
        ordinal = mapping["ordinal"]
        require(mapping["prior_sample_index"] == i and mapping["prior_line"] == old_sample["line"]
                and ordinal == old_sample["line"] + prior_ref["previous_line_to_ordinal_offset"]
                and ordinal not in selected, label + " prior sample position")
        selected[ordinal] = numeric_tuple(old_sample)
    added = {}
    for group in data["added_sample_groups"]:
        lo, hi = group["ordinals"]
        require(1 <= lo <= hi <= 2508 and len(group["values"]) == 11, label + " sample run")
        for ordinal in range(lo, hi + 1):
            require(ordinal not in selected and ordinal not in added, label + " overlapping positions")
            added[ordinal] = tuple(group["values"])
    positions = selected | added
    require(set(positions) == set(range(1, 2509)) and len(added) == 2498, label + " complete table")
    ordered = [positions[i] for i in range(1, 2509)]
    require(source["numeric_sha256"] == sha256(json.dumps(ordered, separators=(",", ":")).encode()).hexdigest(),
            label + " complete table digest")
    candidate, = old["candidate_comparisons"]
    require(candidate["template_id"] == 331 and candidate["tw10_names_at_graphic"] == ["巴洛洛克斯"],
            label + " exact conditional candidate and graphic conflict")
    tally = replay(candidate)
    for values, expected in ((ordered, data["replay"]["all_positions"]), (list(added.values()), data["replay"]["added_positions"])):
        eligible = [v for v in values if v[:2] == (0, 1) and any(v[2:6])]
        matches = sum(bool(tally[v[2:6]]) for v in eligible)
        actual = {
            "positions": len(values),
            "distinct": len(set(values)),
            "eligible": len(eligible),
            "zero_panel": sum(v[:2] == (0, 1) and not any(v[2:6]) for v in values),
            "matches": matches,
            "exclusions": len(eligible) - matches,
            "birth_conflict": sum(any(not lo <= v <= hi for v, (lo, hi) in zip(row[2:6], old["reported_birth_bounds"]))
                                  for row in eligible),
            "growth_conflict": sum(any(row[6:10]) and
                                   any(not cents(lo) <= cents(v) <= cents(hi)
                                       for v, (lo, hi) in zip(row[6:10], old["reported_growth_bounds"]))
                                   for row in eligible),
            "zero_growth": sum(not any(v[6:10]) for v in values),
            "printed_total_difference": sum(sum(map(cents, v[7:10])) != cents(v[10]) for v in values),
        }
        require(actual == expected, label + " arithmetic replay")
    family = data["family_coverage"]
    require(family["display_positions"] == len(ordered) + sum(len(r["samples"]) for r in prior["rows"][1:]) == 2525
            and family["complete_tables"] == 8 and family["selected_positions_reused"] == 10
            and family["added_positions"] == 2498 and data["replay"]["official_closures"] == 0,
            label + " family coverage")
    seen = set(ordered)
    overlaps = {}
    for r in prior["rows"][1:]:
        overlap = seen.intersection(map(numeric_tuple, r["samples"]))
        if overlap:
            overlaps[str(r["web_id"])] = len(overlap)
    require(overlaps == family["same_numeric_tuples_by_other_page"] == {"219": 1},
            label + " overlap remains source-scoped")
    index = data["catalogue_index_reconciliation"]
    require(len({row["category"] for row in index["categories"]}) == index["category_count"] == 48
            and sum(row["page_links"] for row in index["categories"]) == index["page_links"]
            == index["referenced_page_links"] == 404 and not index["unmatched_page_links"],
            label + " separate current index census")
    print("PET_LOCKS_FULL_REPLAY_PASS positions=2508 reused=10 added=2498 eligible=163 matches=4 exclusions=159")


def verify_mainland_horse_panels():
    filename, blob = PERIOD_CN_HORSE_HISTORY
    data = load(PREFIX + filename, blob, read_local)
    no_promotion(data)
    catalogues = {}
    for key in ("tw_part1", "tw_part2"):
        pin = data["prior_context"][key]
        catalogues[key] = load(pin["path"], pin["git_blob"], read_local)
    templates = {}
    for profile in data["profile_rows"]:
        ref = profile["accepted_tw_catalogue"]
        field, index = ref["pointer"]
        candidate, = catalogues[ref["source_id"]][field][index]["candidate_comparisons"]
        templates[profile["name"]] = (candidate, replay(candidate))
    fields = ("max_hp", "attack", "defense", "agility")
    images = set()
    outcomes = Counter()
    for row in data["panel_rows"]:
        candidate, tally = templates[row["name"]]
        panel = tuple(row[key] for key in fields)
        outside = [key for key, value, (low, high) in zip(fields, panel, candidate["bounds"])
                   if not low <= value <= high]
        require(row["level"] == 1 and row["current_hp"] == panel[0] and row["rebirth_count"] is None
                and tally[panel] == row["saved_model_joint_match_count"]
                and outside == row["saved_model_marginal_exclusions"], "mainland horse specimen replay")
        require(row["image"]["sha256"] not in images, "mainland horse image repeated")
        images.add(row["image"]["sha256"])
        outcome = "outside_marginal" if outside else "joint_match" if tally[panel] else "joint_only_exclusion"
        outcomes[row["source_id"], outcome] += 1
    require(len(images) == 8 and outcomes == {("2010", "outside_marginal"): 4,
            ("jun05", "joint_match"): 3, ("jun05", "joint_only_exclusion"): 1}, "mainland horse cohort totals")
    print("PET_MAINLAND_HORSE_PANEL_REPLAY_PASS panels=8 joint_matches=3 marginal_exclusions=4 joint_only_exclusions=1")


def verify_sheep_honor_panels():
    filename, blob = PERIOD_SHEEP_HONOR
    data = load(PREFIX + filename, blob, read_local)
    no_promotion(data)
    tallies = {}
    for i, row in enumerate(data["legacy_rows"]):
        tally = replay(row["saved_level1_model"])
        require(row["candidate_reference"]["template_id"] == 1056 + i
                and tally[tuple(row["panel"])] == row["matching_compositions"] > 0,
                "sheep catalogue example replay")
        tallies[row["name"]] = tally
    require(len(tallies) == 4, "four sheep candidates")
    rows = data["panel_rows"]
    require([r["level"] for r in rows] == [1, 140, 1, 1]
            and [len(r["candidate_references"]) for r in rows] == [1, 1, 0, 0]
            and len({r["image"]["sha256"] for r in rows}) == 4
            and all(r["current_hp"] == r["max_hp"] and r["rebirth_count"] is None for r in rows),
            "February 24 promotion panels and scope")
    water, *other = rows
    panel = tuple(water[key] for key in ("max_hp", "attack", "defense", "agility"))
    require(water["name"] == "查洛可利" and tallies[water["name"]][panel] == water["matching_compositions"] == 1304
            and all(r["matching_compositions"] is None and not r["initial_growth_calculated"] for r in other),
            "February 24 water sheep joint match and remaining model limits")
    print("PET_SHEEP_HONOR_PANEL_REPLAY_PASS catalogue=4 matched=4 promotional_panels=4 comparable=1 matched=1")


def verify_evolution_panels():
    data = load(PREFIX + "CN2003-2004-evolution-panel-conflicts.json", "994220513a8fa9b5e28b676e42bbad8642a3c6a6", read_local)
    no_promotion(data)
    rows = data["rows"]
    require(len(rows) == 12 and sum(r["duplicate_older_panel"] for r in rows) == 1, "new versus repeated panels")
    require(sum(not r["candidate_references"][0]["element_exact"] for r in rows) == 3, "element conflicts")
    for row in rows:
        tally = replay(row["model"])
        require(tally[tuple(row["panel"])] == row["matching_compositions"] > 0, "evolution panel replay")
    require([rows[i]["candidate_references"][0]["template_id"] for i in (0,11)] == [995,121], "same-name distinct templates")
    print("PET_EVOLUTION_PANEL_REPLAY_PASS panels=12 new_source_panels=11 repeated=1 element_conflicts=3 official_closures=0")


def verify_cn_thunder_frog_discussions():
    data = load(PREFIX + PERIOD_CN_THUNDER_FROG[0], PERIOD_CN_THUNDER_FROG[1], read_local)
    no_promotion(data)
    gold, frog = [load(data["pins"][key]["path"], data["pins"][key]["git_blob"], read_local)["rows"][i]
                  for key, i in (("gold_catalogue", 4), ("frog_catalogue", 7))]
    gold_model, = gold["candidate_comparisons"]
    frog_model, = frog["candidate_comparisons"]
    gold_tally, frog_tally = replay(gold_model), replay(frog_model)
    for row in data["trajectories"]:
        birth, end = row["initial"], row["endpoint"]
        steps = end["level"] - birth["level"]
        gain = [b - a for a, b in zip(birth["panel"], end["panel"])]
        values = [format((Decimal(value) / steps).quantize(Decimal(".001"), rounding=ROUND_HALF_UP), "f")
                  for value in (*gain, sum(gain[1:]))]
        comparison = row["conditional_initial_panel_fit"]
        require(row["rebirth_count"] is None and row["level_intervals"] == steps and row["panel_gain"] == gain
                and values == [*row["reported_per_level"], row["reported_combat_growth_total"]]
                and comparison["template_id"] == gold_model["template_id"]
                and comparison["matching_compositions"] == gold_tally[tuple(birth["panel"])]
                and comparison["same_numeric_panel_catalogue_lines"] == [
                    g["lines"] for g in gold["sample_groups"] if g["values"][2:6] == birth["panel"]],
                "Gold thunder dragon arithmetic and conditional initial-panel comparison")
    frog_panel = data["encounter_contexts"][1]["one_reported_lv1_panel"]
    require(frog_panel["conditional_template_id"] == frog_model["template_id"]
            and frog_panel["matching_compositions"] == frog_tally[tuple(frog_panel["panel"])]
            and data["summary"]["official_closures"] == 0,
            "Lion frog conditional match and official boundary")


def verify_spirit_king_acquisition():
    data = load(PREFIX + PERIOD_CN2003_SPIRIT_KING[0], PERIOD_CN2003_SPIRIT_KING[1], read_local)
    no_promotion(data)
    reward, = data["reward_rows"]
    model = reward["conditional_model"]
    catpin = data["pins"]["catalogue"]
    legpin = data["pins"]["legacy"]
    cat = load(catpin["path"], catpin["git_blob"], read_local)["rows"][4]
    legacy = load(legpin["path"], legpin["git_blob"], read_local)["rows"][4]
    candidate, = cat["candidate_comparisons"]
    require(candidate["template_id"] == reward["identity_context"]["template_id"] == 315
            and candidate["row_sha256"] == reward["identity_context"]["row_sha256"]
            and candidate["base"] == model["template_base"]
            and candidate["initnum"] == model["init_num"]
            and candidate["bounds"] == model["bounds"]
            and candidate["distinct_panels"] == model["distinct_panels"], "Spirit King model pin")
    tally = replay(candidate)
    hp = reward["hp_inferred"]
    from itertools import permutations
    possibilities = {(hp, *p) for p in permutations(reward["printed_panel"][:3])}
    observed = {tuple(x["panel"]): x["matching_compositions"] for x in model["all_distinct_plausible_panels"]}
    require(possibilities == set(observed)
            and all(tally[p] == n > 0 for p, n in observed.items())
            and sum(tally.values()) == model["enumerated_offset_allocation_combinations"]
            and not model["original_field_order_verified"] and not model["probability_computed"], "Spirit King independent panel replay")
    groups = cat["sample_groups"]
    legacy_panel = tuple(v[0] for v in legacy["birth_bounds"])
    dedup = reward["panel_dedup"]
    require(len(groups) == dedup["checked_catalogue_positions"] == 11
            and [g["lines"] for g in groups if tuple(g["panel"]) in possibilities] == dedup["matching_catalogue_lines"] == []
            and (legacy_panel in possibilities) == dedup["matching_legacy_panel"] == False
            and not dedup["independent_individual_verified"]
            and data["summary"]["official_closures"] == 0, "Spirit King bounded panel dedup")
    print("PET_SPIRIT_KING_ACQUISITION_REPLAY_PASS compositions=178750 plausible_orders=3 distinct_panel_in_checked_scope=1 official_closures=0")


def verify_gold_flight_black_tyranno_context():
    data = load(PREFIX + PERIOD_CN2003_GOLD_BLACK[0], PERIOD_CN2003_GOLD_BLACK[1], read_local)
    no_promotion(data)
    black, gold = data["context_rows"]
    bc, gc = data["comparison"]["black"], data["comparison"]["gold"]
    bp, gp = data["pins"]["black_catalogue"], data["pins"]["gold_catalogue"]
    br = load(bp["path"], bp["git_blob"], read_local)["rows"][4]
    gr = load(gp["path"], gp["git_blob"], read_local)["rows"][3]
    candidates = br["candidate_comparisons"]
    require([x["template_id"] for x in candidates] == bc["template_ids"] == [811,979]
            and [x["row_sha256"] for x in candidates] == bc["row_hashes"]
            and [x["master_skill_ids"] for x in candidates] == bc["skills"] == [[1,2],[1,2,541]]
            and all(x["bounds"] == bc["conditional_birth_bounds"] for x in candidates),
            "Black tyranno exact candidate references")
    t0, t1 = [replay(x) for x in candidates]
    require(t0 == t1, "Black tyranno same birth model not same skill")
    groups = br["sample_groups"]
    eligible = [g for g in groups if g["rebirth"] == 0 and g["level"] == 1]
    matches = sum(g["multiplicity"] for g in eligible if t0[tuple(g["panel"])] > 0)
    excluded = sum(g["multiplicity"] for g in eligible if t0[tuple(g["panel"])] == 0)
    require(sum(g["multiplicity"] for g in groups) == bc["source_numeric_positions_reused"] == 570
            and (matches,excluded) == (bc["matched_both"],bc["excluded_both"]) == (84,63),
            "Black tyranno prior catalogue reuse")
    candidate, = gr["candidate_comparisons"]
    require(candidate["template_id"] == gc["template_id"] == 274
            and candidate["row_sha256"] == gc["row_sha256"]
            and candidate["bounds"] == gc["conditional_birth_bounds"], "Gold flight candidate pin")
    require([lo <= a <= b <= hi for (lo,hi),(a,b) in zip(candidate["bounds"],gold["reported_birth_bounds"])]
            == gc["reported_marginal_intervals_contained"] == [True]*4, "Gold flight marginal containment")
    tally = replay(candidate)
    recommendations = [tuple(x["panel"]) for x in gold["recommendations_not_observed_panels"]]
    require(all(tally[p] > 0 for p in recommendations), "Gold flight conditional recommendations")
    groups = gr["sample_groups"]
    endpoint, = data["partial_numeric_rows"]
    require(sum(g["lines"][1]-g["lines"][0]+1 for g in groups) == endpoint["checked_catalogue_positions"] == 116
            and not [g for g in groups if g["values"][1] == 120 or g["values"][2] == 1209]
            and [g["lines"] for g in groups if tuple(g["values"][2:6]) in recommendations] == [[111,111]]
            and endpoint["panel"] == [1209,None,None,None] and endpoint["initial_panel"] is None,
            "Gold flight partial endpoint and recommendation dedup")
    h = endpoint["conditional_hp_growth_if_reported_birth_range_applies"]
    require(h["level_intervals"] == endpoint["level"]-1 == 119
            and h["assumed_birth_hp_range"] == gold["reported_birth_bounds"][0]
            and h["derived_range"] == [round((endpoint["hp"]-v)/119,6) for v in reversed(h["assumed_birth_hp_range"])]
            and not h["same_individual_birth_verified"] and h["not_observed_growth"]
            and data["summary"]["official_closures"] == 0, "Gold flight conditional HP arithmetic")
    print("PET_GOLD_BLACK_CONTEXT_REPLAY_PASS reused=686 black_matches=84 black_exclusions=63 partial_endpoints=1 complete_new_trajectories=0 official_closures=0")


def verify_uli_king_quest_context():
    data = load(PREFIX + PERIOD_TW2006_ULI_KING[0], PERIOD_TW2006_ULI_KING[1], read_local)
    no_promotion(data)
    reward, = data["reward_rows"]
    comparison = data["reward_comparison"]
    catpin = data["pins"]["catalogue"]
    cat = load(catpin["path"], catpin["git_blob"], read_local)["rows"][8]
    candidate, = cat["candidate_comparisons"]
    prior = comparison["catalogue"]
    require(cat["web_id"] == 399 and cat["name"] == reward["name"] == "烏力王"
            and candidate["template_id"] == comparison["template_id"] == 170
            and candidate["row_sha256"] == comparison["source_row_sha256"]
            and candidate["bounds"] == comparison["conditional_birth_bounds"]
            and candidate["master_skill_slots"][:3] == comparison["configured_skill_ids"] == [1,2,631]
            and candidate["master_elements"] == [10*v for v in reward["reported_elements"]]
            and cat["reported_initial_skills"] == prior["matched_skill_labels"]
            and cat["reported_birth_bounds"] == prior["reported_birth_bounds"]
            and cat["reported_growth_bounds"] == prior["reported_growth_bounds"],
            "Uli King pinned catalogue and conditional model")
    tally = replay(candidate)
    groups = cat["sample_groups"]
    count = lambda g: g["ordinals"][1] - g["ordinals"][0] + 1
    eligible = [g for g in groups if g["values"][:2] == [0,1] and any(g["values"][2:6])]
    matches = sum(count(g) for g in eligible if tally[tuple(g["values"][2:6])] > 0)
    excluded = sum(count(g) for g in eligible if tally[tuple(g["values"][2:6])] == 0)
    require(sum(count(g) for g in groups) == prior["positions_reused"] == 23
            and sum(count(g) for g in eligible) == prior["eligible_unreborn_level1"] == 11
            and (matches,excluded) == (prior["conditional_matches"],prior["conditional_exclusions"]) == (10,1)
            and prior["new_numeric_positions"] == 0, "Uli King independent prior numeric replay")
    trade_comparison = load(PREFIX + ULI_KING_TRADE_COMPARISON[0], ULI_KING_TRADE_COMPARISON[1], read_local)
    no_promotion(trade_comparison)
    trade_pin = trade_comparison["trade_panel"]
    trade_source = load(trade_pin["path"], trade_pin["git_blob"], read_local)
    key, index = trade_pin["pointer"]
    trade = trade_source[key][index]
    fields = ("hp", "attack", "defense", "agility")
    panel = tuple(trade["panel"][field] for field in fields)
    trade_replay = trade_comparison["trade_panel_comparison"]
    require(trade_source["source"]["post_date"] == "2007-05-31" and trade["line"] == 98
            and trade["source_name"] == cat["name"] and (trade["rebirth"], trade["level"]) == (0, 1)
            and trade["reported_skill_label"] == reward["reported_skill"]["name"]
            and trade["template_join"] is None and panel == (65, 12, 10, 8), "Uli King dated trade panel source")
    outside = [field for field, value, bounds in zip(fields, panel, cat["reported_birth_bounds"])
               if not bounds[0] <= value <= bounds[1]]
    matched_ordinals = [ordinal for g in eligible if tuple(g["values"][2:6]) == panel
                        for ordinal in range(g["ordinals"][0], g["ordinals"][1] + 1)]
    require(trade_replay["template_id"] == candidate["template_id"]
            and sum(tally.values()) == trade_replay["model_compositions"]
            and tally[panel] == trade_replay["matching_compositions"] == 594
            and outside == trade_replay["catalogue_headline_exceeded_fields"] == ["hp"]
            and matched_ordinals == trade_replay["matching_catalogue_level1_ordinals"] == []
            and not trade_replay["counts_are_probabilities"] and trade_replay["new_numeric_positions"] == 0,
            "Uli King same-panel model support and separate catalogue comparison")
    cap = data["capture_comparison"]
    expected = [
        ([97,640], [1,1], 28, [104,107], [140,143]),
        ([92,566], [2,3], 64, [105,108], [141,144]),
        ([338,549], [3,5], 31, [106,109], [142,145]),
        ([604,363], [15,20], 54, [169,170], [255,256]),
    ]
    require([(r["point"],r["level"],r["area"],r["groups"],r["instances"]) for r in cap["rows"]]
            == expected and cap["floor"] == 100 and cap["template_ids"] == [1,3],
            "Uli King captured input coordinates and levels")
    overlap = cap["mapwide_overlap"]
    require(overlap["area"] == 36 and overlap["raw_rate_fields"] == [0, 0]
            and overlap["positive_routes_for_compared_templates_in_projection"] == 0
            and not cap["native_overlapping_area_resolution_verified"], "Uli King mapwide overlap boundary")
    first, second = cap["rows"][:2]
    other = first["other_level_comparison_at_same_point"]
    x, y = first["point"]
    x1, y1, x2, y2 = second["rectangle"]
    require(other["area"] == second["area"] and other["area_pointer"] == second["area_pointer"]
            and other["level"] == second["level"] != first["level"]
            and x1 <= x <= x2 and y1 <= y <= y2, "Uli King first reported location overlaps a different level range")
    wide_x1, wide_y1, wide_x2, wide_y2 = overlap["raw_rectangle"]
    for row in cap["rows"]:
        x,y = row["point"]
        x1,y1,x2,y2 = row["rectangle"]
        require(x1 <= x <= x2 and y1 <= y <= y2 and row["reported_level"] == row["level"],
                "Uli King coordinate inside saved area")
        require(wide_x1 <= x <= wide_x2 and wide_y1 <= y <= wide_y2,
                "Uli King coordinate inside mapwide overlap")
        for i, e in enumerate(row["route_evidence"]):
            route, inst = e["route"], e["instance"]
            require(len(route) == 7 and route[0] == row["area"] and route[2] == row["groups"][i]
                    and route[4] == row["instances"][i] == inst["id"]
                    and route[5] > 0 and route[6] > 0
                    and e["template_id"] == inst["template_id"] == cap["template_ids"][i]
                    and inst["level"] == row["level"] and inst["pet_flag"] == 1
                    and e["route_pointer"][:3] == ["projection","mixed25_template_routes",2*i]
                    and e["instance_pointer"][:2] == ["projection","instance_metadata"],
                    "Uli King pinned positive route receipt")
    require(not data["prior_source"]["independent_from_reprint_verified"]
            and data["summary"]["new_independent_original_authors"] == 0
            and data["summary"]["official_closures"] == 0 and not cap["official_capture_verified"]
            and not reward["official_reward_verified"], "Uli King source independence and grant boundary")
    print("PET_ULI_KING_QUEST_REPLAY_PASS prior_positions=23 eligible=11 matches=10 exclusions=1 trade_panel_compositions=594 coordinate_pairs=8 official_closures=0")


def verify_uli_king_acquisition_comparison():
    pin = ULI_KING_ACQUISITION_COMPARISON
    data = load(PREFIX + pin[0], pin[1], read_local)
    no_promotion(data)
    route = data["bracelet_route"]
    actor = route["actor"]
    require((actor["floor_id"], actor["born_corner"], actor["graphic_alias"]) == (31205, [12,12,12,12], 100252)
            and [(r["event"], r["ending_flag"]) for r in route["event_end_controls"]] == [(25,25),(26,26)]
            and route["source_block"]["condition_token_groups"] == [["ENDEV=25","ITEM=2414"],["ENDEV=26","ITEM=2414"]]
            and route["source_block"]["grant_command"] == "GetItem" and route["source_block"]["explicit_quantity"] is None,
            "Uli King bracelet item source controls")
    for key, ident in (("required_item", 2414), ("issued_item", 2883)):
        item = route[key]
        require(item["item_id"] == ident and sha256(item["name"].encode()).hexdigest() == item["source_name_sha256"],
                "Uli King exact item identity")
    require(route["already_held_block"]["literal_header_key"] == "EvebtNo"
            and not route["already_held_block"]["has_grant_command"]
            and not route["source_branch_priority_verified"] and not route["condition_parser_execution_verified"],
            "Uli King retained malformed header and static dispatch boundary")
    talk = data["pet_talk_comparison"]
    require(talk["item_id"] == 2848 and [(r["pet_template_id"], r["required_character_bbi_literal"], r["item_id"])
            for r in talk["template_rules"]] == [(170,100250,2848),(1147,100388,2848)]
            and not talk["native_cure_effect_verified"], "Distinct pet-talk profiles share the Uli pill item")
    search = data["anniversary_search"]
    captures = [row for index in search["indexes"] for row in index["rows"]]
    require(len(captures) == 4 and len({r["digest"] for r in captures}) == 3
            and len(search["html_replays"]) == 3 and not any(r["payload_digest_verified"] for r in search["html_replays"])
            and not search["gift_box_link_to_dated_event_verified"] and not data["summary"]["final_scroll_or_pet_grant_verified"],
            "Uli King bounded anniversary search and final reward boundary")
    print("PET_ULI_KING_ACQUISITION_COMPARISON_PASS bracelet_item=2883 tablet_item=2848 verified_anniversary_html=0 official_closures=0")


if __name__ == "__main__":
    verify()
    verify_birds()
    verify_flying_dragons()
    verify_elephants()
    verify_thunder_dragons()
    verify_sea_masters()
    verify_categories_16_to_19()
    verify_categories_14_and_15()
    verify_category_13()
    verify_category_12()
    verify_category_11()
    verify_category_10()
    verify_category_9()
    verify_category_8()
    verify_category_7()
    verify_category_6()
    verify_category_5()
    verify_category_4()
    verify_category_3()
    verify_category_2()
    verify_category_1()
    verify_category_28_full_table()
    verify_mainland_horse_panels()
    verify_sheep_honor_panels()
    verify_evolution_panels()
    verify_cn_thunder_frog_discussions()
    verify_spirit_king_acquisition()
    verify_gold_flight_black_tyranno_context()
    verify_uli_king_quest_context()
    verify_uli_king_acquisition_comparison()
