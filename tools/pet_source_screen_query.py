"""Read-only catalogue and skill evidence lookup; no field promotion.

This adapter reads already accepted source receipts by Git blob. It never
rewrites historic evidence, joins deployments, or counts unique species.
"""
import argparse
from collections import Counter
import json
import re
from pathlib import PurePosixPath
from pet_native_evidence import read_local, git_blob, require

PREFIX = "evidence/source-screen/"
RECON = ("legacy-catalogue-coverage-reconciliation.json",
         "7c75f4681b3e5fdfe4c06b715c1c2ed5b9b4f2f7")
EXTRA = (
    ("legacy-residual-70-period-panels.json", "538a62864cd30980ba62be692ed7d2cdd4065107", "ALTERNATE_PERIOD", 4),
    ("legacy-residual-bird-field-delta.json", "b7e32904cc6039b869328e2aab49c652c1e497ef", "ALTERNATE_LATER", 2),
    ("HF89-2007-skill-training-index-delta.json", "e3aff3b40bf6fde6c101656d3d9ad918eb4ae639", "SKILL_INDEX", 9),
    ("HF89-dated-skill-operator-delta.json", "060bd2094fe23af364eb9bfe28384e7f484a2a4d", "SKILL_DATED", 5),
    ("HF89-training-fee-inheritance-delta.json", "14b860085790346b001153f65c4bcb8f56a25415", "SKILL_MIXED", 5),
)
MASTER = "fec03646d7c7e4e287f9347c306119cc626d6abf"
QUAL = "REFERENCE_ONLY_NOT_OFFICIAL_SAME_DEPLOYMENT"
BRAWL_REWARDS = ("TW2012-brawl-operator-rewards.json", "6dd0b6618c9ef593463433f7a37c41a968d5989e")
DADI_LOST_SEA = ("TW2017-2020-dadi-lost-sea-positions.json", "be46ac4591a85944ec560e8ea03c6bbddcf2eab3")
DADI_LAUNCH = ("TW2017-dadi-launch-pet-routes.json", "643b2683cffdcf6ce9391808befcdde431764767")
SHENGSI_GOLD = ("CN2011-2012-gold-tyranno-operator-panels.json", "00279c7bbf9c666905e2c8fdb0e330b689ebc48f")
GOLD_EARLY_ROUTE = ("CN2003-2006-gold-tyranno-capture-route.json", "b84b159a9039c530eff0e578cea28ba1634e7263")


def load(path, expected, read):
    p = PurePosixPath(path)
    require(str(p) == path and path.startswith(PREFIX) and len(p.parts) == 3
            and p.suffix == ".json", "unexpected receipt path")
    raw = read(path)
    require(git_blob(raw) == expected, "receipt blob mismatch: " + path)
    obj = json.loads(raw)
    require(obj.get("original_assets_published") is False, "asset boundary")
    return obj


def refs(row, kind):
    if kind.startswith("SKILL_"):
        seq = row.get("positions", row.get("configured_positions"))
    elif kind.startswith("ALTERNATE_"):
        seq = [row]
    else:
        seq = row.get("candidates", row.get("candidate_templates"))
        if seq is None:
            single = row.get("candidate", row.get("template"))
            seq = [] if single is None else [single]
    require(isinstance(seq, list), "invalid candidate array")
    output = []
    for i, c in enumerate(seq):
        tid = c.get("template_id", c.get("id"))
        name = c.get("master_name", c.get("name"))
        sha = c.get("row_sha256", c.get("master_row_sha256", c.get("template_sha256")))
        ptr = c.get("master_pointer", c.get("pointer"))
        if ptr is None and "position" in c:
            ptr = ["pet_flag_1_field_projections", c["position"]]
        require(type(tid) is int and isinstance(name, str) and name
                and isinstance(sha, str) and re.fullmatch("[0-9a-f]{64}", sha),
                "invalid source-scoped reference")
        require(isinstance(ptr, list) and len(ptr) == 2
                and ptr[0] == "pet_flag_1_field_projections"
                and type(ptr[1]) is int and 0 <= ptr[1] < 467,
                "invalid master pointer")
        role = c.get("role", "CONFIGURED_SKILL_CONTEXT" if kind.startswith("SKILL_") else "NAME_OR_SOURCE_CANDIDATE")
        output.append({"template_id":tid,"name":name,"row_sha256":sha,
                       "master_blob":MASTER,"master_pointer":ptr,"role":role})
    return output


def no_promotion(value):
    if isinstance(value, dict):
        for k, v in value.items():
            if (k.startswith("official_") and isinstance(v, bool)) or k == "same_deployment_verified":
                require(v is False, "official promotion in context receipt: " + k)
            no_promotion(v)
    elif isinstance(value, list):
        for v in value:
            no_promotion(v)


def build(read=read_local):
    recon_path = PREFIX + RECON[0]
    recon = load(recon_path, RECON[1], read)
    require(recon["master"]["blob"] == MASTER, "master changed")
    out, detail, only, seen = [], set(), set(), set()
    # Global identity is source-scoped. Distinct names on an identical graphic
    # are NOT treated as the same pet.
    keys_by_pointer = {}
    def add(path, blob, array, rows, kind):
        for i, row in enumerate(rows):
            ptr = (blob, array, i)
            require(ptr not in seen, "duplicate source position")
            seen.add(ptr)
            no_promotion(row)
            candidates = refs(row, kind)
            for c in candidates:
                key = tuple(c["master_pointer"])
                identity = (c["template_id"], c["row_sha256"])
                require(keys_by_pointer.setdefault(key, identity) == identity,
                        "conflicting source-scoped template key")
            if kind.startswith("SKILL_"):
                number = None
                skill = row.get("skill_id", row.get("id"))
                require(type(skill) is int, "missing skill ID")
                name = row.get("master_skill_name", row.get("name", row.get("source_skill_label")))
            else:
                number = row.get("number", row.get("catalogue_number"))
                require(type(number) is int and 1 <= number <= 370, "invalid catalogue number")
                skill = None
                name = row.get("index_name") or row.get("name") or row.get("source_observation", {}).get("name") or row.get("source", {}).get("name")
                if name is None:
                    # Two accepted rows deliberately reference an earlier sample;
                    # do not invent a printed catalogue name from a master name.
                    require(kind == "DETAIL" and number in (191,222) and len(candidates) == 1,
                            "unexpected missing catalogue name")
                else:
                    require(isinstance(name, str) and bool(name), "invalid catalogue name")
                if kind in ("DETAIL", "INDEX_ONLY"):
                    target = detail if kind == "DETAIL" else only
                    require(number not in detail and number not in only, "duplicate catalogue position")
                    target.add(number)
                else:
                    require(number in only, "alternate context not index-only")
            out.append({"kind":kind,"catalogue_number":number,"skill_id":skill,"name":name,
                        "qualification":QUAL,"source":{"path":path,"git_blob":blob,"pointer":[array,i]},
                        "candidates":candidates,"record":row})
    require(len(recon["accepted_receipts"]) == 16, "unexpected legacy receipt count")
    for e in recon["accepted_receipts"]:
        obj = load(e["path"], e["blob"], read)
        rows = obj["rows"]
        require(len(rows) == e["rows"] and [r.get("number", r.get("catalogue_number")) for r in rows] == e["positions"],
                "legacy receipt positions mismatch")
        add(e["path"], e["blob"], "rows", rows, "DETAIL")
    add(recon_path, RECON[1], "index_only_rows", recon["index_only_rows"], "INDEX_ONLY")
    require(len(detail) == 355 and len(only) == 11 and
            detail | only == set(range(1,371)) - {365,366,367,369},
            "legacy position reconciliation failed")
    for filename, blob, kind, count in EXTRA:
        path = PREFIX + filename
        rows = load(path, blob, read)["rows"]
        require(len(rows) == count, "supplement count mismatch")
        add(path, blob, "rows", rows, kind)
    out.extend(recent_context_rows(out, read))
    return out


# Recent source screens are read by immutable blob and original row pointer.
# They supplement existing index positions; never replace a missing detail page.
RECENT_CONTEXT = (
    ("legacy-363-364-bird-acquisition-context.json", "19c198462ac2d5e24e9c718b8cf88f1cd09b2142",
     "RECENT_LEGACY_FIELDS", (363, 364)),
    ("legacy-359-360-snake-acquisition-context.json", "90aaee2f65cb9fe9369c33c76d91dc21f549c29a",
     "RECENT_LEGACY_FIELDS", (359, 360)),
    ("legacy-368-370-identity-boundary.json", "55df446d21942863f5212968a85712185bae1ea1",
     "RECENT_IDENTITY_GAP", (368, 370)),
    ("R124-TW2005-2016-skill-acquisition-context.json", "7ed8c7b7ffced430f4ae6a14653ba700e8aec337",
     "RECENT_NAMED_SKILL_CONTEXT", ()),
    ("R124-CINS-2011-2012-boss-context.json", "06e10269038cedb166ef041c684d77e84d6e83ed",
     "RECENT_NAMED_ROLE_CONTEXT", ()),
)


def recent_context_rows(existing, read=read_local):
    index = {r["catalogue_number"]: r for r in existing if r["kind"] == "INDEX_ONLY"}
    require(len(index) == 11, "recent context index baseline")
    seen = {(r["source"]["git_blob"], tuple(r["source"]["pointer"])) for r in existing}
    output = []
    for filename, blob, kind, numbers in RECENT_CONTEXT:
        path = PREFIX + filename
        obj = load(path, blob, read)
        no_promotion(obj)
        if kind in ("RECENT_LEGACY_FIELDS", "RECENT_IDENTITY_GAP"):
            require(obj["verification"]["legacy_detail_positions_covered"] == 355,
                    "recent context cannot recover a missing legacy page")
            rows = obj["rows"]
            number_key = "legacy_number" if kind == "RECENT_LEGACY_FIELDS" else "number"
            require(tuple(r[number_key] for r in rows) == numbers, "recent catalogue positions")
            for i, row in enumerate(rows):
                number = row[number_key]
                old = index[number]
                candidates = []
                if kind == "RECENT_LEGACY_FIELDS":
                    require(row["legacy_label"] == old["name"]
                            and row["original_legacy_detail_status"] == "NOT_RECOVERED",
                            "recent field label or missing page changed")
                    matches = [c for c in old["candidates"]
                               if (c["template_id"], c["row_sha256"], c["master_pointer"], c["name"])
                               == (row["template_id"], row["source_row_sha256"], row["master_pointer"], row["label"])]
                    require(len(matches) == 1, "recent field candidate must match pinned legacy reference")
                    candidates = matches
                    labels = [row["legacy_label"], row["label"]]
                    require(row["official_birth_verified"] is False
                            and row["official_growth_verified"] is False
                            and row["official_skill_verified"] is False,
                            "conditional fields remain unverified")
                else:
                    require(row["label"] == old["name"] and row["original_detail"] == "NOT_RECOVERED"
                            and not old["candidates"] and row["exact_or_screened_alias_matches"] == 0
                            and all(row[k] is None for k in ("official_identity", "graphic", "birth", "growth", "acquisition")),
                            "unresolved identity cannot be joined")
                    labels = [row["label"]]
                output.append({"kind":kind,"catalogue_number":number,"skill_id":None,"name":labels[0],
                               "source_labels":list(dict.fromkeys(labels)),"qualification":QUAL,
                               "source":{"path":path,"git_blob":blob,"pointer":["rows",i]},
                               "candidates":candidates,"record":row,
                               "receipt_context":{k:obj[k] for k in ("source_screens","reported_capture_procedure",
                                   "reported_2016_event","source_screen","collision_control","next","stop") if k in obj}})
        elif kind == "RECENT_NAMED_SKILL_CONTEXT":
            require(len(obj["rows"]) == 3 and obj["counts"]["official_closures"] == 0,
                    "named skill context scope")
            for i, row in enumerate(obj["rows"]):
                labels = row.get("labels") or [row["label"]]
                require(row["native_skill_verified"] is False and all(isinstance(x,str) and x for x in labels),
                        "named skill context is not a native skill ID")
                output.append({"kind":kind,"catalogue_number":None,"skill_id":None,"name":labels[0],
                               "source_labels":labels,"qualification":QUAL,
                               "source":{"path":path,"git_blob":blob,"pointer":["rows",i]},
                               "candidates":[],"record":row,"receipt_context":{"sources":obj["sources"],"next":obj["next"]}})
        else:
            row = obj["comparison"]
            require(obj["parent"]["actor"] == "艾斯卓恩" and row["selected_graphic"] is None
                    and obj["counts"]["official_closures"] == 0, "named role context is not a graphic binding")
            output.append({"kind":kind,"catalogue_number":None,"skill_id":None,"name":obj["parent"]["actor"],
                           "source_labels":[obj["parent"]["actor"]],"qualification":QUAL,
                           "source":{"path":path,"git_blob":blob,"pointer":["comparison"]},
                           "candidates":[],"record":row,"receipt_context":{"source_screens":obj["source_screens"],
                               "retained_gaps":obj["retained_gaps"],"next":obj["next"]}})
    for r in output:
        key = (r["source"]["git_blob"], tuple(r["source"]["pointer"]))
        require(key not in seen, "duplicate recent source pointer")
        seen.add(key)
    require(len(output) == 10, "recent receipt position count")
    return output


def select(rows, catalogue=None, template=None, name=None, skill=None):
    hits = []
    for r in rows:
        if catalogue is not None and r["catalogue_number"] != catalogue:
            continue
        if skill is not None and r["skill_id"] != skill:
            continue
        candidates = r["candidates"]
        if template is not None:
            candidates = [c for c in candidates if c["template_id"] == template]
            if not candidates:
                continue
        if name is not None and r["name"] != name and name not in r.get("source_labels", ()):
            candidates = [c for c in candidates if c["name"] == name]
            if not candidates:
                continue
        # Keep complete evidence record (including conflicting candidates), but
        # expose precisely which candidate(s) satisfied the requested identity.
        hits.append({**r, "matching_candidates":candidates})
    return hits


def summary(rows):
    return {"source_positions":len(rows),"by_kind":dict(Counter(r["kind"] for r in rows)),
            "candidate_references":sum(len(r["candidates"]) for r in rows),
            "unique_claimed_template_keys":len({(c["template_id"],c["row_sha256"]) for r in rows for c in r["candidates"]}),
            "official_species_count":None,"official_closures":0}


def verify(rows):
    require(len(rows) == 401, "unexpected total evidence positions")
    require([r["kind"] for r in select(rows,catalogue=351)] == ["INDEX_ONLY","ALTERNATE_PERIOD"], "351 lookup")
    require([r["kind"] for r in select(rows,catalogue=363)] == ["INDEX_ONLY","ALTERNATE_LATER","RECENT_LEGACY_FIELDS"], "363 lookup")
    require(len(select(rows,catalogue=365)) == 0, "blank catalogue position")
    for number in (368,370):
        hits = select(rows,catalogue=number)
        require([r["kind"] for r in hits] == ["INDEX_ONLY","RECENT_IDENTITY_GAP"]
                and not any(r["candidates"] for r in hits), "unresolved identity")
    for number, template, name in ((359,55,"巴羅多"),(360,56,"巴羅特"),
                                    (363,90,"畢可斯"),(364,96,"畢卡斯")):
        hits = [r for r in select(rows,catalogue=number,template=template,name=name)
                if r["kind"] == "RECENT_LEGACY_FIELDS"]
        require(len(hits) == 1 and len(hits[0]["record"]["conditional_level1_panel_marginals"]) == 4,
                "recent conditional field query")
    require(len([r for r in select(rows,name="卡沃裴特") if r["kind"] == "RECENT_NAMED_SKILL_CONTEXT"]) == 1,
            "paired source label query")
    require({r["kind"] for r in select(rows,name="艾斯卓恩") if r["kind"].startswith("RECENT_")}
            == {"RECENT_NAMED_SKILL_CONTEXT","RECENT_NAMED_ROLE_CONTEXT"}, "named contexts stay distinct")
    require(not [r for r in select(rows,catalogue=467) if r["kind"].startswith("RECENT_")],
            "later source catalogue number is not a legacy position")
    require(not [r for r in select(rows,template=135,name="史内克") if r["kind"].startswith("RECENT_")],
            "unresolved alias cannot inherit another pet")
    require(len(select(rows,skill=625,template=148)) == 3, "skill reference lookup")
    require(all(r["qualification"] == QUAL for r in rows), "qualification")
    print("PET_SCREEN_QUERY_PASS " + json.dumps(summary(rows),sort_keys=True))



# Separate Korean source namespace: no inferred join to the claimed TW master.
NOEL_PARENT = ("KR-noel-2013-2015-growth-revisions.json", "74f8196f57f2fedb10537e7ece5996dda72f05af")
NOEL_SUPPLEMENT = ("KR-noel-2013-2015-revision-supplement.json", "912373c7f5b8962f63d5c99435a8db60996b901f")
NOEL_2012 = ("KR-noel-2012-selected-observations.json", "db94a31f6ff2951b9e29b3b8599147480d8c5987")
NOEL_SEMANTICS = "CALCULATOR_REFERENCE_VALUE_NOT_RAW_MAXIMUM"


def noel_rows(read=read_local):
    parent = load(PREFIX + NOEL_PARENT[0], NOEL_PARENT[1], read)
    supplement = load(PREFIX + NOEL_SUPPLEMENT[0], NOEL_SUPPLEMENT[1], read)
    require(supplement["parent"]["blob"] == NOEL_PARENT[1], "Noel parent changed")
    early = load(PREFIX + NOEL_2012[0], NOEL_2012[1], read)
    out, keys = [], set()
    for (filename, blob), receipt, count in (
        (NOEL_PARENT, parent, 28), (NOEL_SUPPLEMENT, supplement, 78), (NOEL_2012, early, 29)
    ):
        require(len(receipt["rows"]) == count, "Noel row count")
        for i, r in enumerate(receipt["rows"]):
            no_promotion(r)
            require(r["template_join"] is None, "unproved KR identity join")
            field = r["field"].removesuffix("_GRADE_S")
            key = (r["date"], r["source_name"], field)
            require(key not in keys, "duplicate Noel revision")
            keys.add(key)
            require(type(r["before"]) in (int, float) and type(r["after"]) in (int, float),
                    "invalid reference values")
            out.append({**r, "normalized_field":field,
                        "value_semantics":NOEL_SEMANTICS,
                        "source":{"path":PREFIX+filename, "git_blob":blob, "pointer":["rows",i]}})
    return sorted(out, key=lambda r:(r["date"],r["source_name"],r["normalized_field"]))


def noel_observations(read=read_local):
    receipt = load(PREFIX + NOEL_2012[0], NOEL_2012[1], read)
    out = []
    for i, r in enumerate(receipt["observations"]):
        no_promotion(r)
        require(r["template_join"] is None, "unproved observation join")
        require(r["qualification"]=="REPORTED_INDIVIDUAL_OBSERVATION_NOT_RAW_PANEL", "observation qualification")
        out.append({**r,"source":{"path":PREFIX+NOEL_2012[0],"git_blob":NOEL_2012[1],"pointer":["observations",i]}})
    require(len(out)==3, "observation count")
    g = [r for r in out if r["source_name"]=="가루다"]
    require(len(g)==1 and g[0]["level"]==70 and g[0]["hp_growth"]==11.39 and g[0]["reported_normalized_hp_growth"]==11.37, "sample versus reference")
    return out


def verify_noel(rows):
    require(len(rows) == 135, "Noel counts")
    later = [r for r in rows if r["date"] >= "2013"]
    require(len(later)==106 and len({r["source_name"] for r in later})==68, "prior Noel scope")
    early = [r for r in rows if r["date"].startswith("2012")]
    require(len(early)==29 and len({r["source_name"] for r in early})==22, "2012 scope")
    garuda = [r for r in early if r["source_name"]=="가루다" and r["normalized_field"]=="HP_GROWTH"]
    require([r["after"] for r in garuda]==[11.24,11.33,11.37], "Garuda dated reference chain")
    require(all(r["reported_observed_max"] is None for r in garuda), "no inferred sample maximum")
    ring = [r for r in rows if r["source_name"] == "링코링"]
    require(len(ring)==1 and ring[0]["after"]==47 and ring[0]["reported_observed_max"]==49,
            "reference versus measured maximum")
    require(all(r["value_semantics"]==NOEL_SEMANTICS and r["template_join"] is None for r in rows),
            "Noel qualification")
    require(len([r for r in rows if r["source_name"]=="블루문"])==2, "dated chain")
    require(not any(r["source_name"]=="흑기린" for r in rows), "no old/new conflation")
    print("PET_KR_NOEL_QUERY_PASS", len(rows), "reference revisions;", len(noel_observations()), "reported observations; official closures=0")


# Period numeric evidence is a distinct lane. Candidate template IDs are
# source-scoped references, never resolved historical pet identities.
PERIOD_RANGES = ("CN2002-2004-growth-range-comparison.json", "470092c2fff8a7b30c1638cfbe5de782c3c796f5")
PERIOD_PANELS = ("R124-2007-nakuz-panel-reference.json", "95f77e95de472e3a573346a0c9845492252c5b9c")

PERIOD_GROWTH_REFERENCE = ("CN2002-2003-growth-reference.json", "de7001316ba34c963bfee3e6acc951d37ef7746b")
PERIOD_RIDING = ("CN2003-riding-growth-reference.json", "852ad6985c1efa5edeb700491815076e5dbaae4a")

PERIOD_WILD_CAPTURE = ("CN2002-wild-capture-growth.json", "339e120d1aeedbe8fa92464fcbd72cd1666403f2")

PERIOD_WOKEBI = ("CN85-20121025-wokebi-event-panel.json", "bad34d2cb3cc14181c7eee146f53a2eba633e4cd")

PERIOD_CN2011_PROMO = ("CN2011-operator-promo-panels.json", "356b8ad1e8dbac2647604f67208693e50e1de315")
PERIOD_CN2011_VIP = ("CN85-2011-vip-points-shop-panels.json", "ed4cad533dabd11face900f012d2f3154c0554be")
PERIOD_CN2011_VIP_LIST = ("CN85-2011-vip-shop-listing-delta.json", "acd6c9984e89222feb937b291a4c197415aad554")
PERIOD_CN85_PANDA_HONOR = ("CN85-2012-panda-honor-panels.json", "91152d6a4b15680ca3fc43a0ec72760ba255a6f2")
PERIOD_CN85_WHALE_HONOR = ("CN85-2012-whale-honor-and-panel-comparison.json", "b17fe65a184b9784d11436891183b8c3791665d7")
PERIOD_CN85_SNAKE_WATER = ("CN85-2011-2012-snake-water-pet-panels.json", "7870c145a888b7bcb659c4feea29d8a14ae09323")
PERIOD_CN2011_VIP_IMAGES = ("evidence/asset-comparison/CN85-2011-vip-shop-image-decode-receipt.json", "eab20e887da4b5b419623a17fbfee22c84f89a75")

PERIOD_CN2012_FAMILY = ("CN2012-family-attribute-acquisition.json", "5ce97d711f306a5768b836cf2c5532c92a7085ed")

PERIOD_CN2011_2012_EVENTS = ("CN2011-2012-event-reward-context.json", "ed920fac2227a918567ccbf9e541f4b35b4424cc")
PERIOD_CN_TRAINING = ("CN2011-2012-training-reward-context.json", "b2a2f3e3dec278ebd7995c97b6d254afc8ef18e2")
CHICKEN_REWARD_DELTA = ("CN2011-2012-circus-reward-threshold-delta.json", "be8518acea84c46a38e1fa7acafa64413eb64bff")

CHICKEN_SOURCE_READBACK = ("CN2011-2012-circus-chicken-source-readback.json", "121fb663d42190eeb8a4101c1b6681b832f49827")


def chicken_source_readback(chicken, read):
    r = load(PREFIX + CHICKEN_SOURCE_READBACK[0], CHICKEN_SOURCE_READBACK[1], read)
    require(r["parent"] == {"path": PREFIX + CHICKEN_REWARD_DELTA[0], "blob": CHICKEN_REWARD_DELTA[1]},
            "chicken readback parent pin")
    require(r["summary"] == {"direct_existing_source_readbacks":6,"comparison_relay_readbacks":2,
                             "new_independent_sources":0,"new_threshold_conflicts":0,"new_pet_records":0,"official_closures":0},
            "readback is not new source intake")
    no_promotion(r)
    require([(s["id"],s["url"]) for s in r["sources"]] == [(s["id"],s["url"]) for s in chicken["sources"]],
            "readback covers all existing source identities")
    require(all(s["access"] == "DIRECT_RENDERED_TEXT_READ_2026_12_04" and s["raw_html_sha256"] is None
                and s["actual_grant_verified"] is False for s in r["sources"]), "rendered text only")
    require(all(x["core_claims_agree"] and not x["independence_verified"] for x in r["comparison_relays"]),
            "relay not independent evidence")
    return {"path": PREFIX + CHICKEN_SOURCE_READBACK[0], "git_blob": CHICKEN_SOURCE_READBACK[1], "record": r}

PERIOD_CN_TRAINING_IMAGES = (
    "evidence/asset-comparison/CN2011-2012-training-image-decode-receipt.json",
    "61c9100bbffa4222a1755d8123fdec3609e92298",
)


PERIOD_CN_CHILDREN = ("CN2012-childrens-day-reward-context.json", "5dfa5bce619109d06bf1fa4d6ec18fd3702f750a")


PERIOD_CN_NATIONAL = ("CN2011-national-day-reward-conflict.json", "28825e1de20f68004e4426219e05da1233884a22")
PERIOD_CN_SEASONAL = ("CN2011-2012-seasonal-pet-routes.json", "6c6b0dea276bd71553cc12c243f1efcbc0628bbc")
PERIOD_CN_HORSE_HISTORY = ("CN2002-2012-horse-year-history.json", "5200b54457cd19cdc5e32f89adf2aed164e1bf6a")
PERIOD_SHEEP_HONOR = ("TW-CN-sheep-year-and-honor-shop.json", "4ab41131f1172fd3836f184bab366a4bccb913d8")


PERIOD_TW_GOAT = ("TW2015-goat-growth-witness.json", "b8948c7189a33dea5f3ef5e3f65138ba7ed6e954")


def replay_goat_birth(candidate, initial):
    # Independent exact enumeration of the pinned conditional work-panel model.
    from itertools import product
    from struct import pack, unpack
    c = candidate["conditional_birth"]
    base, scale = c["base"], c["initnum"]
    allocs = [(a,b,d,10-a-b-d) for a in range(11) for b in range(11-a)
              for d in range(11-a-b)]
    panels, matches, count = set(), 0, 0
    for offsets in product(range(-2,3), repeat=4):
        for alloc in allocs:
            v,s,t,q = [(x+y+z)*scale for x,y,z in zip(base,offsets,alloc)]
            hp = unpack("<f",pack("<f",(4*v+s+t+q)*0.01))[0]
            panel = (int(hp),int(s*.01+t*.01*.1+v*.01*.1+q*.01*.05),
                     int(t*.01+s*.01*.1+v*.01*.1+q*.01*.05),int(q*.01))
            count += 1
            panels.add(panel)
            matches += panel == tuple(initial)
    bounds = [[min(p[i] for p in panels),max(p[i] for p in panels)] for i in range(4)]
    require((count,len(panels),matches,bounds) ==
            (c["compositions"],c["distinct_panels"],c["matching_compositions"],c["bounds"]),
            "goat independent joint birth replay")


PERIOD_TW_LATE = ("TW2015-robot-dragon-chicken-trajectories.json", "c43714753c9c7b41d4a2b6a6d841df05905c73cd")


PERIOD_TW_FAIRY_PHOENIX = ("TW2015-wind-fairy-phoenix-trajectories.json", "e8421374edef4a450d0aa2def01b50aead165695")


PERIOD_TW_WOLF_RUDOLPH = ("TW2016-fire-wolf-rudolph-endpoint-scope.json", "fb63e2d72ee305c7ab7c72b4c2d3ede7f9aa2d3b")


PERIOD_TW_HALLOWEEN = ("TW-catalogue-halloween-family-batch.json", "78a11d438fd99fb40e81caa094c54f362108a18d")


PERIOD_TW_LAND_BIRD = ("TW-catalogue-land-bird-family-batch.json", "726a233d99c3ac5e75b9c75fb0270f720fcef1c1")


PERIOD_TW_MERMAID = ("TW-catalogue-mermaid-family-batch.json", "a59000f7fc621ede6b7670a890c0dd52e44a7f9b")


PERIOD_TW_CAT54 = ("TW-catalogue-54-summary-conflicts.json", "b01b8981ccaa46b682e96b4c5d0e228e2f63295c")


PERIOD_TW_KANE = ("TW-catalogue-54-kane-full-sample-delta.json", "eabdd8866caa6929985ccc8b40d275906f84d2a5")


PERIOD_TW_PHOENIX = ("TW-catalogue-54-phoenix-full-sample-delta.json", "1b93968092ef541e9cdcfbedae68e581ba7c8b56")


PERIOD_TW_ICE_DRAGON = ("TW-catalogue-54-ice-dragon-full-sample-delta.json", "18785b15978cf75bb9bfc895354d58879c6ee32a")


PERIOD_TW_WHITE_TIGER = ("TW-catalogue-54-white-tiger-full-sample-delta.json", "318c220324f109acbb21d9368aa548860109fdbe")


PERIOD_CN_ZOO_CAVE = ("CN2012-zoo-cave-acquisition-candidate.json", "91c6c9d24f3d88c28dc5320eea33e0db4e35b4d6")
BRUTON_SAVED_JOIN = ("bruton-saved-config-visual-join.json", "78996041a7984d5855aa90f57f1b25387247832b")


PERIOD_BRUTON_REBIRTH = ("TW2012-bruton-rebirth-trajectory-candidate.json", "74392949c191fa65d5ac7df24f2b1b5dfed5ac4f")
PERIOD_BRUTON_FORUM_DANA = ("CN-bruton-forum-and-dana-actor-candidate.json", "954d8feaf97e78c0a698ee69bc729d3eeb0af39e")
PERIOD_CN_THUNDER_FROG = ("CN2003-bangen-thunder-and-lion-frog-candidate.json", "3dcacf61acf5338fe9a091df648a796b58fd2f34")
PERIOD_CN2001_BANGEN = ("CN2001-bangen-capture-context-candidate.json", "4b6885bdc99c728b946752812be812c00ecfafad")
PERIOD_CN2003_SPIRIT_KING = ("CN2003-spirit-king-acquisition-candidate.json", "ecb4d2bd5729e450d4db5b022469b43e1531681b")
PERIOD_CN2002_YANGGESI = ("CN2002-yanggesi-capture-candidate.json", "fd685558c5ecbbd65a3b06e548efb0b9fa64b888")
PERIOD_CN2003_GOLD_BLACK = ("CN2003-gold-flight-black-tyranno-candidate.json", "2b136bbeefcea69b37b2a2eae54c0afbaddf6f27")
PERIOD_TW2006_ULI_KING = ("TW2006-uli-king-quest-candidate.json", "cbb35c66e2e20942e36afd04774143e93c95033d")
ULI_KING_TRADE_COMPARISON = ("uli-king-reported-birth-comparison.json", "90bd2f49ee0d75eefd35ace025e9fa681f1fa50e")
ULI_KING_ACQUISITION_COMPARISON = ("uli-king-acquisition-source-comparison.json", "a952c30dabf37e7510e6480582d8366bc088e8c7")
BLACK_ULI_KING_SAVED_ROUTES = ("black-uli-king-saved-route-comparison.json", "9cd3096fb8f2821940c7c4582120bf8ea462e69b")


def period_numeric_rows(read=read_local):
    ranges = load(PREFIX + PERIOD_RANGES[0], PERIOD_RANGES[1], read)
    panels = load(PREFIX + PERIOD_PANELS[0], PERIOD_PANELS[1], read)
    require(ranges["pins"]["master"] == MASTER, "period candidate master mismatch")
    require(ranges["pins"]["prior_gold_panel"] == PERIOD_PANELS[1], "cross-source panel pin")
    require(ranges["panel_order"] == ["hp","attack","defense","agility"], "period panel order")
    require(ranges["element_order"] == ["earth","water","fire","wind"], "period element order")
    sources = {r["id"]:r for r in ranges["sources"]}
    require(len(sources)==3, "period source ids")
    out, seen = [], set()
    def add(pin, array, i, row, source, kind, name, candidates=()):
        no_promotion(row)
        key=(pin[1],array,i)
        require(key not in seen, "duplicate numeric evidence pointer")
        seen.add(key)
        require(isinstance(name,str) and bool(name), "period name missing")
        out.append({"kind":kind,"name":name,
                    "source":{"path":PREFIX+pin[0],"git_blob":pin[1],"pointer":[array,i],
                              "url":source["url"],"date":source.get("date",source.get("post_date"))},
                    "qualification":row["qualification"],"candidate_references":list(candidates),
                    "official_identity_verified":False,"record":row})
    for i,r in enumerate(ranges["rows"]):
        c=r["candidate_comparisons"]
        require(bool(c), "missing numeric candidate references")
        require(len(r["initial"])==4 and all(len(x)==2 and x[0]<=x[1] for x in r["initial"]), "bad reported interval")
        require(r["growth"] is None or (len(r["growth"])==4 and all(len(x)==2 and x[0]<=x[1] for x in r["growth"])), "bad growth interval")
        refs=[]
        for v in c:
            require(type(v["template_id"]) is int and re.fullmatch("[0-9a-f]{64}",v["row_sha256"]), "period template fingerprint")
            require(v["element_exact"]==(v["elements"]==r["elements"]), "element conflict lost")
            expected=[[max(a[0],b[0]),min(a[1],b[1])] for a,b in zip(r["initial"],v["conditional_initial_marginals"])]
            require(v["intersection"]==expected, "bad marginal intersection")
            require(v["joint_compatibility_verified"] is False, "marginal versus joint")
            refs.append({"template_id":v["template_id"],"row_sha256":v["row_sha256"],
                         "master_blob":MASTER,"role":"CONDITIONAL_RANGE_COMPARISON_NOT_IDENTITY",
                         "element_exact":v["element_exact"]})
        add(PERIOD_RANGES,"rows",i,r,sources[ranges["range_source"]],"REPORTED_RANGE",r["name"],refs)
    skill_delta_pin = ("CN2002-2004-growth-field-candidate.json", "0aaaba93b847c683e9f110ce99dfbecb84ddc83f")
    skill_delta = load(PREFIX + skill_delta_pin[0], skill_delta_pin[1], read)
    no_promotion(skill_delta)
    require(skill_delta["prior"]["ranges"]["git_blob"] == PERIOD_RANGES[1]
            and skill_delta["prior"]["wild"]["git_blob"] == PERIOD_WILD_CAPTURE[1]
            and skill_delta["source"]["url"] == sources[ranges["range_source"]]["url"]
            and skill_delta["summary"]["new_query_rows"] == skill_delta["summary"]["distinct_new_url_references"] == 0,
            "2004 skill overlay existing source only")
    for i, detail in enumerate(skill_delta["rows"]):
        target = [r for r in out if r["source"]["git_blob"] == PERIOD_RANGES[1]
                  and r["source"]["pointer"] == detail["prior_pointer"]]
        require(len(target) == 1 and target[0]["name"] == detail["name"]
                and target[0]["kind"] == "REPORTED_RANGE", "exact skill overlay pointer")
        target[0]["reported_skill_context"] = {"receipt": {"path": PREFIX + skill_delta_pin[0],
            "git_blob": skill_delta_pin[1], "pointer": ["rows", i]}, "record": detail}
    for i,r in enumerate(ranges["trajectories"]):
        require(r["template_join"] is None and r["endpoint_panel"] is None, "unverified trajectory pairing")
        add(PERIOD_RANGES,"trajectories",i,r,sources[r["source_id"]],"REPORTED_TRAJECTORY",r["source_name"])
    for i,r in enumerate(panels["rows"]):
        require(r["template_join"] is None, "unverified panel identity")
        require(type(r["level"]) is int and r["level"]>=1 and type(r["rebirth"]) is int and r["rebirth"]>=0, "invalid panel context")
        require(set(r["panel"])=={"hp","attack","defense","agility"} and all(type(v) is int and v>0 for v in r["panel"].values()), "invalid panel stats")
        require(r["reported_skill_label"] is not None or r["skill_null_semantics"]=="NOT_REPORTED_NOT_NO_SKILL", "missing skill misinterpretation")
        add(PERIOD_PANELS,"rows",i,r,panels["source"],"REPORTED_PANEL",r["source_name"])
    ref=load(PREFIX+PERIOD_GROWTH_REFERENCE[0],PERIOD_GROWTH_REFERENCE[1],read)
    riding=load(PREFIX+PERIOD_RIDING[0],PERIOD_RIDING[1],read)
    require(ref["panel_order"]==ranges["panel_order"] and ref["element_order"]==ranges["element_order"], "reference field order")
    src={r["id"]:r for r in ref["sources"]}
    require(len(src)==3, "growth reference source IDs")
    require(riding["parent_receipt"]["blob"]==PERIOD_GROWTH_REFERENCE[1] and riding["source"]["url"]==src["CN20030102"]["url"],"riding source provenance")
    no_promotion(ref["conflict"])
    require(ref["conflict"]["source_2004_receipt_blob"]==PERIOD_RANGES[1], "cross-source conflict pin")
    require(ref["conflict"]["source_2003_elements"]==[50,50,0,0] and ref["conflict"]["source_2004_elements"]==[50,0,0,50], "element conflict retained")
    def valid_interval(v):
        return isinstance(v,list) and len(v)==2 and all(type(x) in (int,float) for x in v) and 0<=v[0]<=v[1]
    for i,r in enumerate(ref["rows"]):
        require(r["template_join"] is None and valid_interval(r["reported_growth_interval"]), "unqualified benchmark join or range")
        require(r["panel_semantics"]=="AUTHOR_RECOMMENDED_FAVORABLE_PANEL_NOT_INDIVIDUAL_OBSERVATION", "benchmark mislabelled")
        require(len(r["suggested_level1_panel"])==4 and all(type(v) is int and v>0 for v in r["suggested_level1_panel"]), "invalid favorable panel")
        add(PERIOD_GROWTH_REFERENCE,"rows",i,{**r,"qualification":"AUTHOR_RECOMMENDED_PANEL_AND_REPORTED_GROWTH_NOT_RAW_SAMPLE"},src[r["source_id"]],"REPORTED_BENCHMARK",r["name"])
    for i,r in enumerate(ref["rebirth_claims"]):
        require(r["template_join"] is None and r["rebirth_count"] is None, "unverified rebirth or identity")
        require(valid_interval(r["unreborn_growth"]) and (r["reborn_growth"] is None or valid_interval(r["reborn_growth"])), "bad rebirth reference interval")
        add(PERIOD_GROWTH_REFERENCE,"rebirth_claims",i,r,src[r["source_id"]],"REPORTED_REBIRTH",r["name"])
    for i,r in enumerate(ref["panels"]):
        require(r["template_join"] is None and r["rebirth_count"] is None and r["initial_panel"] is None, "unproved historic endpoint context")
        require(len(r["panel"])==4 and any(v is not None for v in r["panel"]) and all(v is None or (type(v) is int and v>0) for v in r["panel"]), "partial panel")
        add(PERIOD_GROWTH_REFERENCE,"panels",i,r,src[r["source_id"]],"REPORTED_PARTIAL_PANEL",r["name"])
    for i,r in enumerate(riding["rows"]):
        v=r["reported_unreborn_growth"]
        require(r["template_join"] is None and r["riding_eligibility_verified"] is False, "unverified riding identity")
        require(type(v["upper"]) in (int,float) and v["upper"]>0, "riding upper limit")
        require((v["lower"] is None and v["bound_semantics"]=="UPPER_ONLY_BELOW_OR_AT_NOT_DISAMBIGUATED") or (valid_interval([v["lower"],v["upper"]]) and v["bound_semantics"]=="REPORTED_RANGE"), "riding range meaning")
        add(PERIOD_RIDING,"rows",i,r,riding["source"],"REPORTED_RIDING",r["name"])
    wild=load(PREFIX+PERIOD_WILD_CAPTURE[0],PERIOD_WILD_CAPTURE[1],read)
    require(wild["panel_order"]==ranges["panel_order"],"wild capture panel order")
    ws={v["id"]:v for v in wild["sources"]}
    require(len(ws)==3,"wild source count")
    for i,r in enumerate(wild["capture_rows"]):
        require(r["template_join"] is None and r["joint_panel_verified"] is False,"wild marginal maxima cannot be joined")
        require(valid_interval(r["encounter_levels"]) and all(type(v) is int for v in r["encounter_levels"]) and r["encounter_levels"][0]<=r["maxima_level"]<=r["encounter_levels"][1],"wild level window")
        require(len(r["reported_marginal_maxima"])==4 and all(type(v) is int and v>0 for v in r["reported_marginal_maxima"]),"wild maxima")
        require(r["location_precision"] in ("RELATIVE_UNRESOLVED_REFERENCE","NAMED_AREA_NO_COORDINATES"),"wild location precision")
        add(PERIOD_WILD_CAPTURE,"capture_rows",i,r,ws[r["source_id"]],"REPORTED_WILD_CAPTURE",r["name"])
    for i,r in enumerate(wild["growth_rows"]):
        require(r["template_join"] is None and r["endpoint_panel"] is None and r["rebirth_count"] is None,"unverified endpoint or identity")
        require(r["initial_panel"] is None or (len(r["initial_panel"])==4 and all(type(v) is int and v>0 for v in r["initial_panel"])),"historic initial panel")
        require("calculation_reference_panel" not in r or (r["initial_panel"] is None and "calculation_reference_semantics" in r),"reference panel misrepresented")
        add(PERIOD_WILD_CAPTURE,"growth_rows",i,r,ws[r["source_id"]],"REPORTED_GROWTH_CONTEXT",r["name"])
    tiger_dragon_path = PREFIX + "CN2002-tiger-red-dragon-growth-candidate.json"
    tiger_dragon_blob = "f11d340ebf323d73c1a1c5c0ad46e14706831a9c"
    comparison = load(tiger_dragon_path, tiger_dragon_blob, read)
    no_promotion(comparison)
    require(comparison["prior"]["wild"]["git_blob"] == PERIOD_WILD_CAPTURE[1]
            and comparison["prior"]["guide"]["git_blob"] == PERIOD_GROWTH_REFERENCE[1]
            and comparison["preflight"]["active_hits"] == [2,1]
            and comparison["summary"]["new_numeric_positions"] == comparison["summary"]["new_query_rows"]
            == comparison["summary"]["new_independent_sources"] == 0, "existing 2002 sources reused")
    for i, detail in enumerate(comparison["rows"]):
        array, index = detail["prior_pointer"]
        prior_row = wild[array][index]
        ga, gi = detail["guide_pointer"]
        guide = ref[ga][gi]
        require(prior_row["name"] == guide["name"] == detail["name"]
                and prior_row["reported_growth"] >= guide["reported_growth_interval"][0]
                and prior_row["reported_growth"] <= guide["reported_growth_interval"][1],
                "2002 observation and guide kept as distinct prior pointers")
        lp = comparison["pins"][detail["legacy_pin"]]
        legacy = load(lp["path"], lp["git_blob"], read)
        require(legacy["pins"]["master"] == MASTER, "2002 pinned candidate master")
        lc = legacy[lp["pointer"][0]][lp["pointer"][1]]["candidates"]
        require([x["template_id"] for x in lc] == [x["template_id"] for x in detail["candidates"]],
                "same graphic alternatives not omitted")
        for prior_candidate, result in zip(lc, detail["candidates"]):
            conditional = prior_candidate["conditional"]
            require(conditional["distinct_panels"] == result["distinct_panels"]
                    and conditional["bounds"] == result["bounds"]
                    and conditional["combinations"] == comparison["model"]["compositions_per_candidate"],
                    "reused conditional bounds")
            replay_goat_birth({"conditional_birth":{
                "base":prior_candidate["base"], "initnum":prior_candidate["initnum"],
                "compositions":conditional["combinations"], "distinct_panels":result["distinct_panels"],
                "matching_compositions":result["matching_compositions"], "bounds":result["bounds"]}},
                prior_row["initial_panel"])
        cp = detail["catalogue"]
        cat = load(cp["path"], cp["git_blob"], read)
        cr = cat[cp["pointer"][0]][cp["pointer"][1]]
        groups = cr["sample_groups"]
        def positions(gs):
            return sum(g["lines"][1]-g["lines"][0]+1 for g in gs)
        level1 = [g for g in groups if g["values"][1] == 1]
        matched = [g for g in level1 if g["values"][2:6] == prior_row["initial_panel"]]
        require(positions(groups) == cp["positions"] and positions(level1) == cp["level1"]
                and positions([g for g in level1 if g["values"][0] == 0]) == cp["zero_rebirth_level1"]
                and [{"line":ln,"total":g["values"][10]} for g in matched
                    for ln in range(g["lines"][0],g["lines"][1]+1)] == cp["matching_level1_positions"]
                and positions([g for g in matched if g["values"][10] == prior_row["reported_growth"]])
                == cp["joint_panel_and_growth_matches"], "2002 versus later catalogue exact position comparison")
        target = [r for r in out if r["source"]["git_blob"] == PERIOD_WILD_CAPTURE[1]
                  and r["source"]["pointer"] == detail["prior_pointer"]]
        require(len(target) == 1 and target[0]["kind"] == "REPORTED_GROWTH_CONTEXT"
                and not target[0]["candidate_references"], "2002 overlay only, no identity join")
        target[0]["historical_birth_comparison"] = {
            "receipt":{"path":tiger_dragon_path,"git_blob":tiger_dragon_blob,"pointer":["rows",i]},
            "record":detail, "mechanic_conflict":comparison["mechanic_conflict"]}
    rebirth_pin = ("CN2002-2003-rebirth-trajectories-candidate.json", "a4426f5c593398bfb6a97b117f6502a2568eaa40")
    rebirth = load(PREFIX + rebirth_pin[0], rebirth_pin[1], read)
    no_promotion(rebirth)
    from decimal import Decimal
    rs = {s["id"]:s for s in rebirth["sources"]}
    require(rebirth["preflight"]["active_hits"] == rebirth["preflight"]["historical_hits"] == [0,0,0]
            and len(rs) == 2 and rebirth["summary"]["raw_paired_stat_endpoints"] == 0,
            "source preflight and growth-only boundary")
    for i, r in enumerate(rebirth["rows"]):
        require(r["before_panel"] is None and r["after_panel"] is None
                and r["template_join"] is None and r["rebirth_count"] is None,
                "reported growth pair is not a raw panel trajectory")
        if r["recomputed_delta"] is not None:
            computed = [Decimal(b)-Decimal(a) for a,b in zip(r["before_growth"],r["after_growth"])]
            require(computed == [Decimal(x) for x in r["recomputed_delta"]]
                    and r["delta_agrees"] == (computed == [Decimal(x) for x in r["author_delta"]]),
                    "independent exact decimal growth delta")
        else:
            require(r["before_growth"] == [None,"6.0X"] and r["rebirth_at_level"] is None
                    and r["delta_agrees"] is None, "approximate growth retained")
        add(rebirth_pin,"rows",i,r,rs[r["source_id"]],"REPORTED_REBIRTH_GROWTH_PAIR",r["name"])
    mare_pin = ("CN2002-2012-mare-panel-progression.json", "ae0104801f27925cc580bd1f994c4f8d69046ce8")
    mare = load(PREFIX + mare_pin[0], mare_pin[1], read)
    require(mare["official_closures"] == 0 and mare["same_official_deployment_verified"] is False
            and mare["second_generation_numeric_panel_available"] is False, "Mare source boundaries")
    for i, source in enumerate(mare["contemporary_sources"]):
        if source.get("existing_same_text"):
            mirror = source["existing_same_text"]
            require(mirror["independent_witness"] is False
                    and mirror["blob"] == "763e933c49a20faa7f168ad2a5abc86d9a86f424"
                    and len(mirror["matched_paragraph_sha256"]) == 4, "duplicate Mare press context")
            continue
        record = {"qualification": source["grade"], "source_observation": source["observation"]}
        if source["id"] == "CN20020217":
            record["level_report"] = mare["level_report"]
            record["descendant_comparison"] = mare["descendant_comparison"]
        if source["id"] == "CN20030220":
            record["illustrative_level_1_panels"] = mare["descendant_comparison"]["level_1_panels"][1:]
        name = "瑪蕾菲雅" if source["id"] == "TW2011_SECOND_QUEST" else "玛蕾菲雅"
        add(mare_pin, "contemporary_sources", i, record, source, "MARE_PERIOD_EVIDENCE", name)
    guide = mare["undated_area_guide_panels"]
    for i, frame in enumerate(guide["images"]):
        if "panel" in frame:
            add(mare_pin, "undated_area_guide_panels.images", i,
                {"qualification": guide["grade"], **frame}, guide, "MARE_PERIOD_EVIDENCE", "玛蕾菲雅")
    second_mare_pin = ("TW2011-second-mare-reward-panel.json", "8a6161accc6d533c42650529158b516b2c6f85e8")
    second_mare = load(PREFIX + second_mare_pin[0], second_mare_pin[1], read)
    require(second_mare["source"]["independent_numeric_panel_count"] == 1
            and second_mare["same_official_deployment_verified"] is False
            and second_mare["official_closures"] == 0, "second Mare screenshot scope")
    observed = second_mare["panel"]
    add(second_mare_pin, "panel", 0, {
        "qualification": observed["qualification"], "generation": observed["generation"], "level": observed["level"],
        "panel": [observed[k] for k in second_mare["conditional_birth_comparison"]["panel_order"]],
        "experience": observed["experience"], "loyalty": observed["loyalty"], "image": observed["image"],
        "descendant_comparison": second_mare["conditional_birth_comparison"],
    }, second_mare["source"], "MARE_PERIOD_EVIDENCE", observed["name"])
    kirin_pin = ("TW2004-CN2011-kirin-acquisition-context.json", "9f0e5a73c805a7ef9258b2b75753277dbd37e05e")
    kirin = load(PREFIX + kirin_pin[0], kirin_pin[1], read)
    require(kirin["boundaries"]["official_closures"] == 0
            and kirin["boundaries"]["same_identity_across_name_variants_verified"] is False
            and kirin["boundaries"]["actual_reward_verified"] is False, "Kirin context boundary")
    require([r["name"] for r in kirin["rows"]] == ["麒麟", "摩洛索思", "摩洛索斯", "摩洛索恩", "摩洛索思"]
            and [r["existing_source"] for r in kirin["rows"]] == [True, True, True, None, None],
            "Kirin printed names and reused sources")
    require([r["event"]["label"] for r in kirin["rows"][3:]] == ["预充排行榜", "贺岁排行榜"]
            and all(r["actual_grant_verified"] is False for r in kirin["rows"] if "event" in r),
            "Kirin two separate announced events")
    for i, row in enumerate(kirin["rows"]):
        add(kirin_pin, "rows", i, row, row, "KIRIN_PERIOD_EVIDENCE", row["name"])
    beetle_pin = ("TW2005-2016-beetle-period-fields.json", "c8d868f0146e0e90e1471467115fd140388ae8ed")
    beetle = load(PREFIX + beetle_pin[0], beetle_pin[1], read)
    require(beetle["boundaries"]["official_closures"] == 0
            and beetle["boundaries"]["same_deployment_verified"] is False
            and beetle["boundaries"]["official_acquisition_verified"] is False
            and beetle["source_scope"]["new_independent_source_count"] == 0,
            "beetle evidence scope")
    require([r["name"] for r in beetle["rows"]] == ["卡沃寇恩", "卡沃裴特", "甲蟲", "卡沃寇恩", "卡沃裴特"]
            and [r["reported_fee_stone_coins"] for r in beetle["rows"][:2]] == [30000, 30000]
            and beetle["rows"][2]["skill"] == "擒拿改"
            and [x["name"] for x in beetle["rows"][3]["reported_skills"]] == ["繳械", "卸裝"],
            "beetle printed scope and period skill distinctions")
    require([r["template_id"] for r in beetle["candidate_master"]["rows"]] == [1197, 1198, 1310, 1311, 4000, 4001]
            and all(r["same_residual_graphic"] is False for r in beetle["candidate_master"]["rows"])
            and [r["skill_slots"][2] for r in beetle["candidate_master"]["rows"]] == [None, None, None, None, 662, 660],
            "beetle source-scoped candidate variants")
    for i, row in enumerate(beetle["rows"]):
        add(beetle_pin, "rows", i, row, row, "BEETLE_PERIOD_EVIDENCE", row["name"])
    ice_pin = ("TW2016-aizhuoen-paired-growth-witness.json", "0ff26dbaa6f8f6f3dcb6c3a0ed1afbf4caf29d06")
    ice = load(PREFIX + ice_pin[0], ice_pin[1], read)
    require(ice["summary"]["official_closures"] == 0
            and ice["summary"]["same_individual_across_rebirths_verified"] is False
            and ice["source"]["independent_post_count"] == 1
            and ice["source"]["original_parent_image_retrieved"] is False
            and ice["panel_order"] == ["hp", "attack", "defense", "agility"],
            "ice dragon reported endpoints only")
    for pin in ice["prior_refs"]:
        require(git_blob(read(pin["path"])) == pin["blob"], "ice dragon prior source pin")
    require([row["rebirth"] for row in ice["rows"]] == [0, 1, 2], "ice dragon state separation")
    for i, row in enumerate(ice["rows"]):
        n = row["end_level"] - row["start_level"]
        delta = [b-a for a,b in zip(row["start_panel"], row["end_panel"])]
        require(n == row["level_intervals"] == 139 and len(delta) == 4
                and delta == row["delta"] and sum(delta[1:]) == row["total_numerator"]
                and sum(row["start_panel"][1:]) == row["initial_combat_total"]
                and sum(row["end_panel"][1:]) == row["final_combat_total"],
                "ice dragon exact integer endpoint differences")
        require([round(d/n, 2) for d in delta] == row["recomputed_growth"] == row["reported_growth"]
                and round(sum(delta[1:])/n, 2) == row["recomputed_combat_total_growth"] == row["reported_total_growth"],
                "ice dragon recomputed reported growth")
        require(row["template_join"] is None and row["original_screenshot_verified"] is False
                and row["same_individual_across_rebirths_verified"] is False,
                "ice dragon no inferred identity or unobserved trajectory")
        add(ice_pin, "rows", i, row, ice["source"], "ICE_DRAGON_PAIRED_ENDPOINT", row["name"])
    gold_pin = ("CN2003-TW2011-gold-tyranno-growth-witness.json", "0cdbb0a4b0dc0233bc0c158b5f825419bbf2c005")
    gold = load(PREFIX + gold_pin[0], gold_pin[1], read)
    require(gold["summary"]["official_closures"] == 0 and gold["sources"][0]["repost"] is True
            and gold["sources"][0]["original_source_retrieved"] is False,
            "gold tyranno source boundary")
    for pin in gold["prior_refs"]:
        require(git_blob(read(pin["path"])) == pin["blob"], "gold tyranno prior source pin")
    require([(r["group"],r["rebirth"]) for r in gold["rows"]] ==
            [(g,s) for g in range(1,7) for s in (0,1)], "gold tyranno six paired groups")
    require(sum(r["end_panel"] is not None for r in gold["rows"]) == 2,
            "gold tyranno two complete endpoint records")
    for i, row in enumerate(gold["rows"]):
        require(row["initial_level_explicitly_printed"] is False
                and row["template_join"] is None and row["same_individual_across_rebirths_verified"] is False,
                "gold tyranno no inferred individual linkage")
        if row["end_panel"] is not None:
            n = row["end_level"] - row["assumed_initial_level"]
            delta = [b-a for a,b in zip(row["initial_panel"],row["end_panel"])]
            require(n == 139 and delta == row["delta"] and
                    [round(d/n,2) for d in delta] == row["recomputed_growth"] == row["reported_growth"]
                    and round(sum(delta[1:])/n,2) == row["recomputed_total"] == row["reported_total"],
                    "gold tyranno conditional endpoint arithmetic")
        else:
            require(row["recomputed_growth"] is None and row["recomputed_total"] is None,
                    "gold tyranno missing endpoint not fabricated")
        add(gold_pin, "rows", i, row, gold["sources"][0], "GOLD_TYRANNO_PERIOD_GROWTH", row["name"])
    replay_path = PREFIX + "gold-tyranno-joint-birth-replay.json"
    replay_blob = "b3e24235cc4fd7538f2c2d07fa6dd01a1528682d"
    replay = load(replay_path, replay_blob, read)
    no_promotion(replay)
    require(replay["pins"]["parent"]["blob"] == gold_pin[1]
            and replay["summary"]["new_independent_samples"] == replay["summary"]["new_sources"] == 0,
            "gold birth replay is an overlay, not a new observation")
    catpin = replay["pins"]["catalogue"]
    catalogue = load(catpin["path"], catpin["blob"], read)
    candidates = next(r for r in catalogue["rows"] if r["web_id"] == catpin["web_id"])["candidate_comparisons"]
    require([r["template_id"] for r in replay["rows"]] == [812,1036], "gold joint candidate order")
    for model in replay["rows"]:
        original = next(r for r in candidates if r["template_id"] == model["template_id"])
        require((model["base"],model["initnum"],model["row_sha256"],model["marginals"],model["distinct_panels"]) ==
                (original["base"],original["initnum"],original["row_sha256"],original["bounds"],original["distinct_panels"]),
                "gold joint replay source candidate pin")
    for target in out:
        if target["source"]["git_blob"] != gold_pin[1] or target["record"].get("rebirth") != 0:
            continue
        row = target["record"]
        checks = []
        for i, model in enumerate(replay["rows"]):
            hit = model["hits"][row["group"]-1]
            require(hit["group"] == row["group"] and hit["panel"] == row["initial_panel"],
                    "gold joint replay source sample")
            checks.append({"template_id": model["template_id"], "record": hit,
                           "source": {"path": replay_path, "git_blob": replay_blob,
                                      "pointer": ["rows",i,"hits",row["group"]-1]}})
        target["conditional_joint_birth_replay"] = checks
    for comp in gold["comparison"]:
        require(comp["joint_verified"] is False and comp["inside_all_marginals"] ==
                [{"group": r["group"], "inside": all(lo <= v <= hi for v,(lo,hi) in zip(r["initial_panel"],comp["marginals"]))}
                 for r in gold["rows"] if r["rebirth"] == 0], "gold tyranno marginal comparison")
    capture = gold["capture_context"]
    require(capture["reported_capture"]["reported_specimen_level"] is None
            and capture["reported_specimen_outside_printed_birth_bounds"] ==
            [not lo <= v <= hi for v,(lo,hi) in zip(capture["reported_capture"]["reported_specimen"],capture["reported_birth_bounds"])],
            "gold tyranno capture level unresolved")
    add(gold_pin, "capture_context", 0, capture, gold["sources"][1], "GOLD_TYRANNO_PERIOD_GROWTH", capture["name"])
    wolf_pin = ("CN2011-TW2012-2024-double-wolf-capture-context.json", "01922179331508e4d029872220178312b4476556")
    wolf = load(PREFIX + wolf_pin[0], wolf_pin[1], read)
    no_promotion(wolf)
    require(wolf["summary"]["official_closures"] == 0 and
            wolf["summary"]["actual_capture_runtime_verified"] is False and
            wolf["summary"]["new_independent_samples"] == 0,
            "double wolf documentary role boundary")
    cn,tw,guide,video,later = wolf["sources"]
    require((cn["minimum_rebirth"],cn["minimum_level"],cn["previously_recorded"]) == (5,140,True)
            and (tw["minimum_level"],tw["adult_rite_required"],tw["repeatable_reported"],tw["axe_consumption_on_capture_reported"]) == (30,True,True,True)
            and video["video_frames_verified"] is False,
            "double wolf regional and access distinctions")
    require(wolf["shared_item"]["id"] == 2236
            and wolf["shared_item"]["item_consumption_runtime_verified"] is False
            and wolf["shared_item"]["label_equivalence_verified"] is False,
            "double wolf candidate axe not runtime consumption proof")
    require([(r["template_id"],r["instance_id"],r["group_id"]) for r in wolf["rows"]]
            == [(145,2455,1297),(146,2456,1298)], "double wolf pinned source references")
    for i,row in enumerate(wolf["rows"]):
        t = row["reported_time"].lower()
        require(row["instance_level"] == [1,1] and row["instance_pet_flag"] == 1
                and row["group_member_weight"] == 1 and row["positive_area_slots"] == []
                and row["candidate_required_item_id"] == wolf["shared_item"]["id"]
                and row["reported_coords_2012"] == tw["reported_coordinates"][t] == guide["reported_coordinates"][t]
                and row["reported_coords_2024"] == later["reported_coordinates"][t]
                and row["reported_coords_2024"] != row["reported_coords_2012"],
                "double wolf no positive area route and separate period coordinates")
        add(wolf_pin, "rows", i, row, tw, "DOUBLE_WOLF_CAPTURE_CONTEXT", row["name"])
    bovine_pin = ("TW2016-bovine-crocodile-paired-growth-context.json", "8f119af8596aa1f0e5c7a8bed79e92f310bc8719")
    bovine = load(PREFIX + bovine_pin[0], bovine_pin[1], read)
    no_promotion(bovine)
    require(bovine["summary"]["zero_rebirth_verified_records"] == 0
            and bovine["summary"]["official_closures"] == 0
            and bovine["sources"][1]["independent_numeric_source"] is False,
            "bovine crocodile source boundaries")
    for pin in bovine["prior_pins"]:
        require(git_blob(read(pin["path"])) == pin["blob"], "bovine prior source pin")
    require([r["name"] for r in bovine["rows"]] == ["水鱷魚","風牛人"],
            "bovine crocodile nickname rows")
    for i,row in enumerate(bovine["rows"]):
        n = row["end_level"] - row["initial_level"]
        delta = [b-a for a,b in zip(row["initial_panel"],row["end_panel"])]
        total = sum(delta[1:])
        require(n == row["intervals"] == 139 and row["rebirth"] == 2
                and delta == row["delta"]
                and row["component_rates"] == [{"numerator":d,"denominator":n} for d in delta]
                and row["total_rate"] == {"numerator":total,"denominator":n}
                and round(total/n,2) == row["rounded_total"] == row["reported_total"]
                and row["total_matches"] is True
                and row["template_join"] is None and row["exact_species_name"] is None,
                "bovine crocodile endpoint arithmetic and no inferred identity")
        add(bovine_pin,"rows",i,row,bovine["sources"][0],"BOVINE_CROCODILE_PERIOD_GROWTH",row["name"])
    require([(r["name"],r["reported_total"]) for r in bovine["named_reports"]]
            == [("琥珀齊格",5.88),("羅特萊恩",5.65)], "named reports separate")
    for i,row in enumerate(bovine["named_reports"]):
        require(row["level"] is None and row["rebirth"] is None and row["panel"] is None
                and row["exact_nickname_join"] is None, "named total has no endpoint")
        add(bovine_pin,"named_reports",i,row,bovine["sources"][0],"BOVINE_CROCODILE_PERIOD_GROWTH",row["name"])
    yaqier_pin = ("TW2015-yaqier-zero-rebirth-field-delta.json", "56de5bcdd5aadc1307b238c4013a24edc2653a5d")
    yaqier = load(PREFIX + yaqier_pin[0], yaqier_pin[1], read)
    no_promotion(yaqier)
    require(yaqier["summary"]["new_independent_sources"] == 0 and
            yaqier["summary"]["official_closures"] == 0 and yaqier["source"]["floor"] == 13
            and yaqier["source"]["original_author_verified"] is False,
            "yaqier same thread repost boundary")
    for pin in yaqier["prior_pins"]:
        require(git_blob(read(pin["path"])) == pin["blob"], "yaqier prior source pin")
    require(len(yaqier["rows"]) == 1, "yaqier distinct field count")
    row = yaqier["rows"][0]
    n = row["end_level"] - row["initial_level"]
    delta = [b-a for a,b in zip(row["initial_panel"],row["end_panel"])]
    require(row["name"] == "亞奇兒" and row["rebirth"] == 0 and n == row["intervals"] == 139
            and delta == row["delta"]
            and row["component_rates"] == [{"numerator":d,"denominator":n} for d in delta]
            and row["total_rate"] == {"numerator":sum(delta[1:]),"denominator":n}
            and sum(delta[1:])/n == row["recomputed_total"] == row["reported_total"] == 6
            and row["template_join"] is None and row["innate_skill_verified"] is False,
            "yaqier exact unreborn arithmetic without inferred join")
    add(yaqier_pin,"rows",0,row,yaqier["source"],"YAQIER_ZERO_REBIRTH_CONTEXT",row["name"])
    human_pin = ("TW2015-human-dragon-evolution-trajectories.json", "55232b55b64efd3c65bf2b1498fd1ae6027d8ad3")
    human = load(PREFIX + human_pin[0], human_pin[1], read)
    no_promotion(human)
    require(len(human["rows"]) == 9 and len(human["evolution_outcomes"]) == 2
            and human["summary"]["official_closures"] == human["summary"]["new_independent_sources"] == 0
            and human["source"]["original_panel_image_verified"] is False, "human dragon context boundary")
    for i, row in enumerate(human["rows"]):
        n = row["end_level"] - row["initial_level"]
        d = [b-a for a,b in zip(row["initial_panel"], row["end_panel"])]
        total = sum(d[1:])
        metric = row["reported_metric"]
        num = total if metric == "total" else d[{"attack":1,"agility":3}[metric]]
        require(n == row["intervals"] > 0 and len(d) == 4 and d == row["delta"]
                and row["component_rates"] == [{"numerator":v,"denominator":n} for v in d]
                and row["total_rate"] == {"numerator":total,"denominator":n}
                and num == row["reported_metric_numerator"] and round(num/n,2) == row["reported_rate"]
                and row["template_join"] is None and (row["rebirth"] > 0 or row["initial_level"] > 1),
                "human dragon endpoint arithmetic; no birth range or identity join")
        add(human_pin,"rows",i,row,human["source"],"HUMAN_DRAGON_EVOLUTION_TRAJECTORY",row["name"])
    require(len({(r["role"],r["rebirth"]) for r in human["rows"]}) == 9
            and all(r["explicit_level"] is None for r in human["evolution_outcomes"]),
            "distinct material stages and incomplete evolved outcomes")
    promo=load(PREFIX+PERIOD_WOKEBI[0],PERIOD_WOKEBI[1],read)
    require(len(promo["rows"])==1 and promo["summary"]["new_independent_sources"]==0,"operator source delta")
    for i,r in enumerate(promo["rows"]):
        c=r["candidate"]
        require(c["master_blob"]==MASTER and c["template_id"]==1178,"candidate pin")
        require(r["source_text_name"]=="沃比克" and r["source_picture_name"]==r["name"]=="沃克比","text-image name conflict")
        require(r["reported_skill_label"]=="群蜂乱舞改" and c["comparison_skill_name"]=="群蜂亂舞" and c["skill_name_exact"] is False,"skill suffix conflict")
        v=[r["panel"][k] for k in ranges["panel_order"]]
        require(c["panel_inside_all_marginals"]==all(lo<=x<=hi for x,(lo,hi) in zip(v,c["conditional_initial_marginals"])) and c["joint_compatibility_verified"] is False,"marginal not joint")
        require(r["exact_image_element_ratio"] is None and r["rebirth_count"] is None and r["acquisition"]["actual_reward_verified"] is False,"unknown screenshot context")
        require(r["carrier_reference"]["native_graphic_identity_verified"] is False,"graphic conflict")
        add(PERIOD_WOKEBI,"rows",i,r,promo["source"],"OPERATOR_PROMO_PANEL",r["name"],[{"template_id":c["template_id"],"row_sha256":c["row_sha256"],"master_blob":MASTER,"role":c["role"]}])
    promo2011=load(PREFIX+PERIOD_CN2011_PROMO[0],PERIOD_CN2011_PROMO[1],read)
    require(promo2011["pins"]["master"]==MASTER,"2011 master pin")
    ps={r["id"]:r for r in promo2011["sources"]}
    require(len(ps)==3,"2011 source count")
    for i,r in enumerate(promo2011["rows"]):
        require(r["level"]==1 and r["rebirth_count"] is None and r["exact_image_element_ratio"] is None,"2011 screenshot context")
        v=[r["panel"][k] for k in ranges["panel_order"]]
        require(all(type(x) is int and x>0 for x in v),"2011 panel")
        require(r["version_lane"] in ("CN85","CN25"),"2011 version lane")
        refs=[]
        for c in r["candidate_comparisons"]:
            require(c["master_blob"]==MASTER and c["joint_compatibility_verified"] is False,"2011 candidate boundary")
            require(c["panel_inside_all_marginals"]==all(lo<=x<=hi for x,(lo,hi) in zip(v,c["conditional_initial_marginals"])),"2011 compatibility")
            refs.append({"template_id":c["template_id"],"row_sha256":c["row_sha256"],"master_blob":MASTER,"role":c["role"]})
        add(PERIOD_CN2011_PROMO,"rows",i,r,ps[r["source_id"]],"OPERATOR_PROMO_PANEL",r["name"],refs)
    dec21_pin = ("CN85-2011-12-21-growth-adjustment-panels.json", "289d6d7b69d2a0a037c0c56768a597302d81510c")
    dec21 = load(PREFIX + dec21_pin[0], dec21_pin[1], read)
    no_promotion(dec21)
    require(dec21["pins"]["existing_panels"]["git_blob"] == PERIOD_CN2011_PROMO[1]
            and dec21["pins"]["master"]["git_blob"] == MASTER
            and dec21["summary"]["new_distinct_rendered_level_one_panels"] == 0
            and dec21["source"]["url"] == ps["DEC21"]["url"], "DEC21 existing source boundary")
    for i, row in enumerate(dec21["rows"][:2]):
        prior = promo2011["rows"][i]
        target = [r for r in out if r["source"]["git_blob"] == PERIOD_CN2011_PROMO[1]
                  and r["source"]["pointer"] == ["rows", i]]
        require(len(target) == 1 and row["existing_panel_pointer"] == ["rows", i]
                and row["new_independent_panel"] is False and prior["name"] == row["name"]
                and row["level_one_observation"]["panel"] == [prior["panel"][k] for k in dec21["panel_order"]],
                "DEC21 panel reuse")
        require([(c["template_id"],c["row_sha256"]) for c in row["candidates"]] ==
                [(c["template_id"],c["row_sha256"]) for c in prior["candidate_comparisons"]], "DEC21 candidate pins")
        target[0]["attribute_revision_comparison"] = {"receipt": {"path": PREFIX + dec21_pin[0],
            "git_blob": dec21_pin[1], "pointer": ["rows", i]}, "record": row,
            "announced_update_date": dec21["source"]["announced_update_date"], "images": dec21["images"]}
    row = dec21["rows"][2]
    require(row["name"] == "邦奇诺" and row["level_one_observation"] is None
            and row["reported_acquisition"]["kind"] == "QUEST_REWARD_CHOICE"
            and all(len(p["positions"]) == 2 for p in row["mainland_album_positions"])
            and dec21["images"][2]["visible_subject"] == "加格"
            and dec21["images"][2]["excluded_as_independent_panel"], "DEC21 caption and quest scope")
    add(dec21_pin, "rows", 2, row, dec21["source"], "OPERATOR_EVENT_CONTEXT", row["name"])
    vip = load(PREFIX + PERIOD_CN2011_VIP[0], PERIOD_CN2011_VIP[1], read)
    require(vip["panel_order"] == ranges["panel_order"] and vip["element_order"] == ranges["element_order"],
            "VIP panel and element ordering")
    vip_sources = {r["id"]: r for r in vip["sources"]}
    vip_images = {r["id"]: r for r in vip["image_sources"]}
    vip_raw = read(PERIOD_CN2011_VIP_IMAGES[0])
    require(git_blob(vip_raw) == PERIOD_CN2011_VIP_IMAGES[1], "VIP image receipt blob")
    vip_receipt = json.loads(vip_raw)
    require(vip_receipt["source"]["git_blob"] == PERIOD_CN2011_VIP[1]
            and vip_receipt["original_assets_published"] is False, "VIP image receipt source")
    vip_bytes = {r["url"]: r for r in vip_receipt["rows"]}
    require(len(vip_bytes) == len(vip_receipt["rows"]) == 5
            and set(vip_bytes) == {r["url"] for r in vip_images.values()}
            and all(r["result"] == "JPEG_FULL_DECODE_AND_HASH_VERIFIED"
                    and r["source"]["blob"] == vip_receipt["execution"]["probe_source_git_blob"]
                    for r in vip_bytes.values()),
            "VIP image byte provenance")
    for i, r in enumerate(vip["acquisition_contexts"]):
        require(r["acquisition_kind"] == "ADVERTISED_VIP_POINTS_REDEMPTION"
                and r["native_album"]["original_server_pet_id"] is None, "VIP redemption context")
        add(PERIOD_CN2011_VIP, "acquisition_contexts", i, r, vip_sources[r["source_id"]],
            "OPERATOR_EVENT_CONTEXT", r["name"])
    for i, r in enumerate(vip["panels"]):
        values = [r["panel"][field] for field in ranges["panel_order"]]
        require(r["level"] == 1 and r["rebirth_count"] is None and r["exact_image_element_ratio"] is None
                and all(type(value) is int and value > 0 for value in values)
                and 0 < r["current_hp"] <= r["panel"]["hp"], "VIP panel scope")
        image = vip_images[r["image_id"]]
        require(r["image_url"] == image["url"] and r["source_id"] == image["source_id"],
                "VIP panel source image")
        add(PERIOD_CN2011_VIP, "panels", i, r, vip_sources[r["source_id"]],
            "OPERATOR_PROMO_PANEL", r["name"])
        image_bytes = vip_bytes[image["url"]]
        out[-1]["image_evidence"] = {**image_bytes, "receipt_blob": PERIOD_CN2011_VIP_IMAGES[1]}
    listings = load(PREFIX + PERIOD_CN2011_VIP_LIST[0], PERIOD_CN2011_VIP_LIST[1], read)
    storefront = listings["image"]
    bytes_proof = vip_bytes[storefront["url"]]
    require(listings["pins"]["prior_vip_screen"]["git_blob"] == PERIOD_CN2011_VIP[1]
            and listings["pins"]["image_receipt"]["git_blob"] == PERIOD_CN2011_VIP_IMAGES[1]
            and storefront["id"] == "VIP_LIST"
            and storefront["url"] == vip_images["VIP_LIST"]["url"]
            and all(storefront[field] == bytes_proof[field]
                    for field in ("sha256", "pixel_sha256", "width", "height")),
            "VIP storefront screenshot fingerprint")
    positions = {(row["grid_row"], row["grid_column"]) for row in vip["transcribed_shop_listings"]}
    for i, row in enumerate(listings["rows"]):
        position = row["grid_row"], row["grid_column"]
        require(position not in positions and row["currency"] == "VIP_POINTS" and row["points"] > 0
                and row["web_product_id"] is None and row["client_shop_key"] is None
                and row["original_server_pet_id"] is None and row["payload_verified"] is False
                and row["actual_grant_verified"] is False, "VIP offer position and fulfillment scope")
        positions.add(position)
        add(PERIOD_CN2011_VIP_LIST, "rows", i, row, storefront, "OPERATOR_VIP_SHOP_LISTING", row["name"])
    non_pet = {tuple(position) for position in storefront["known_non_pet_listing_positions"]}
    require(not positions & non_pet and positions | non_pet
            == {(r, c) for r in range(1, 4) for c in range(1, 6)}, "VIP full published grid coverage")
    dated = load(PREFIX + PERIOD_CN85_SNAKE_WATER[0], PERIOD_CN85_SNAKE_WATER[1], read)
    dated_sources = {row["id"]: row for row in dated["sources"]}
    dated_images = {row["id"]: row for row in dated["images"]}
    require(dated["panel_order"] == ranges["panel_order"] and dated["element_order"] == ranges["element_order"]
            and dated["original_assets_published"] is False
            and dated["pins"]["previous_mainland_shop"]["git_blob"] == PERIOD_CN2011_VIP_LIST[1]
            and len(dated_images) == 4
            and len({item["sha256"] for item in dated_images.values()}) == 4,
            "dated CN85 panel and source order")
    for i, row in enumerate(dated["panels"]):
        source = dated_sources[row["source_id"]]
        image = dated_images[row["image_id"]]
        require(row["level"] == 1 and row["experience"] == 0 and row["rebirth_count"] is None
                and 0 < row["current_hp"] <= row["panel"]["hp"]
                and image["source_id"] == row["source_id"] and image["status"] == 200
                and image["observation_role"] == "PET_STATUS_PANEL"
                and row["image_id"] in source["image_filenames_found"],
                "dated CN85 status image provenance")
        add(PERIOD_CN85_SNAKE_WATER, "panels", i, row, source, "OPERATOR_PROMO_PANEL", row["name"])
        out[-1]["image_evidence"] = image
    for array, kind in (("advertised_acquisition", "OPERATOR_EVENT_CONTEXT"),
                        ("advertised_skill_contexts", "OPERATOR_PET_SKILL_CONTEXT")):
        for i, row in enumerate(dated[array]):
            add(PERIOD_CN85_SNAKE_WATER, array, i, row, dated_sources[row["source_id"]], kind, row["name"])
    panda = load(PREFIX + PERIOD_CN85_PANDA_HONOR[0], PERIOD_CN85_PANDA_HONOR[1], read)
    panda_source = panda["source"]
    panda_images = {row["id"]: row for row in panda["images"]}
    require(panda["panel_order"] == ranges["panel_order"] and panda["element_order"] == ranges["element_order"]
            and panda["original_assets_published"] is False
            and set(panda_images) == set(panda_source["image_filenames_found"])
            and len({row["sha256"] for row in panda_images.values()}) == 2, "panda original image references")
    for i, row in enumerate(panda["panels"]):
        image = panda_images[row["image_id"]]
        require(row["level"] == 1 and row["experience"] == 0 and row["rebirth_count"] is None
                and row["current_hp"] == row["panel"]["hp"] and row["exact_mainland_element_ratios"] is None
                and image["source_id"] == panda_source["id"] and image["status"] == 200
                and image["observation_role"] == "PET_STATUS_PANEL", "panda status panel scope")
        add(PERIOD_CN85_PANDA_HONOR, "panels", i, row, panda_source, "OPERATOR_PROMO_PANEL", row["name"])
        out[-1]["image_evidence"] = image
    for i, row in enumerate(panda["advertised_acquisition"]):
        section, index = row["panel_pointer"]
        require(row["name"] == panda[section][index]["name"] and row["currency"] == "HONOR_VALUE"
                and row["point_price"] is None and row["actual_grant_verified"] is False, "panda honor offer scope")
        add(PERIOD_CN85_PANDA_HONOR, "advertised_acquisition", i, row, panda_source, "OPERATOR_EVENT_CONTEXT", row["name"])
    # Dated operator context, never a birth-range or same-deployment promotion.
    revision_pin = ("CN2011-growth-revision-and-reward-context.json", "15083c696f18139f4773fcb3c0750d8ff2d80fca")
    revision = load(PREFIX + revision_pin[0], revision_pin[1], read)
    no_promotion(revision)
    revision_sources = {row["id"]: row for row in revision["sources"]}
    require(len(revision["records"]) == 5 and revision["summary"]["official_closures"] == 0
            and revision["records"][4]["kind"] == "EARLY_PET_ILLUSTRATION_CAPTION_ONLY", "revision source scope")
    for i, row in enumerate(revision["records"][:4]):
        require(row["kind"].endswith("_ADVERTISED") and row["original_grant_verified"] is False
                and row["advertised_version"] in ("CN25", "CN85"), "advertised route scope")
        record = dict(row, qualification="DATED_OPERATOR_RELAY_ADVERTISED_ACQUISITION")
        add(revision_pin, "records", i, record, revision_sources[row["source"]], "OPERATOR_EVENT_CONTEXT", row["name"])
        if row["name"] == "史卡鲁":
            context = revision["revision_observations"][0]
            require(context["name"] == row["name"] and context["version"] == row["advertised_version"]
                    and context["old_growth"] is None and context["new_growth"] is None, "growth revision boundary")
            out[-1]["growth_revision_context"] = context
    mine_pin = ("CN2011-mine-and-quiz-acquisition.json", "84b9399e45f5cac0d938ae73ef811d452ec0e93a")
    mine = load(PREFIX + mine_pin[0], mine_pin[1], read)
    no_promotion(mine)
    mine_sources = {row["id"]: row for row in mine["sources"]}
    require(len(mine["rows"]) == 3 and mine["summary"]["official_closures"] == 0, "mine and quiz receipt scope")
    for i, row in enumerate(mine["rows"]):
        require(row["advertised_version"] is None and row["actual_grant_verified"] is False
                and len(row["mainland_album_positions"]) == 2, "mine and quiz deployment boundary")
        source = mine_sources[row["source_id"]]
        require(source["specific_version_stated"] is False, "unqualified version")
        add(mine_pin, "rows", i, row, source, "OPERATOR_EVENT_CONTEXT", row["name"])
        out[-1]["acquisition_route"] = mine["routes"][row["route_id"]]
    red_pin = ("CN2011-2012-red-dragon-route-delta-candidate.json", "5120ab608bdb8dd1f605cc364886a941c2073894")
    red = load(PREFIX + red_pin[0], red_pin[1], read)
    no_promotion(red)
    require(red["preflight"]["status"] == "PASSED_BOTH_PINNED_TRACKED_PATH_SCANS"
            and len(red["preflight"]["results"]) == 5
            and all(r["active_hits"] == r["historical_hits"] == 0 for r in red["preflight"]["results"])
            and red["summary"]["publication_date_groups"] == 4
            and red["summary"]["new_independent_panels"] == 0, "red-dragon bounded preflight")
    red_sources = {x["id"]: x for x in red["sources"]}
    require(len(red["rows"]) == 3 and red["comparison"]["ordinary_candidates"] == [106,303]
            and red["comparison"]["special_candidate"]["template_id"] == 724
            and red["comparison"]["special_candidate"]["ordinary_ratio_compatible"] is False,
            "red-dragon ordinary versus special variants")
    for i, row in enumerate(red["rows"]):
        require(row["name"] == "巴朵兰恩" and row["actual_grant_verified"] is False,
                "red-dragon source context only")
        add(red_pin, "rows", i, row, red_sources[row["source_id"]], "OPERATOR_EVENT_CONTEXT", row["name"])
        out[-1]["source_scoped_comparison"] = red["comparison"]
        out[-1]["source_reference_family"] = [red_sources[x] for x in
            ([row["source_id"]] + row.get("supplement_source_ids", [])
             + ([row["riding_context"]["mirror_source_id"]] if "riding_context" in row else []))]
    rebirth_pin = ("CN2011-gold-dragon-rebirth-white-tiger-candidate.json", "ac61b10fe56e8b3ca67b1b57ca3c235f52801086")
    rebirth_delta = load(PREFIX + rebirth_pin[0], rebirth_pin[1], read)
    no_promotion(rebirth_delta)
    require(rebirth_delta["preflight"]["status"] == "PASSED_BOTH_PINNED_TRACKED_PATH_SCANS"
            and [r["active_hits"] for r in rebirth_delta["preflight"]["results"]] == [1,0]
            and rebirth_delta["summary"]["distinct_new_url_references"] == 1,
            "rebirth delta prior-source accounting")
    require([r["name"] for r in rebirth_delta["rows"]] == ["斑尼迪克","玛蕾菲雅","佩露夏"],
            "rebirth delta names")
    rb_sources = {x["id"]: x for x in rebirth_delta["sources"]}
    for i, row in enumerate(rebirth_delta["rows"]):
        c = rebirth_delta["comparisons"][i]
        require(c["name"] == row["name"] and c["qualification"] == "PRINTED_NAME_COMPARISON_ONLY",
                "rebirth delta comparison scope")
        add(rebirth_pin, "rows", i, row, rb_sources[row["source_id"]],
            "REPORTED_REBIRTH_ENDPOINT" if i == 0 else "OPERATOR_EVENT_CONTEXT", row["name"])
        out[-1]["source_scoped_comparison"] = c
    zoo_cave = load(PREFIX + PERIOD_CN_ZOO_CAVE[0], PERIOD_CN_ZOO_CAVE[1], read)
    no_promotion(zoo_cave)
    zoo_cave_sources = {source["id"]: source for source in zoo_cave["sources"]}
    for i, row in enumerate(zoo_cave["rows"]):
        source_id = row["source_id"]
        add(PERIOD_CN_ZOO_CAVE, "rows", i, row, zoo_cave_sources[source_id],
            "OPERATOR_EVENT_CONTEXT", row["name"])
        if source_id in zoo_cave["routes"]:
            out[-1]["acquisition_route"] = zoo_cave["routes"][source_id]
        if "related_evidence" in row:
            out[-1]["source_scoped_comparison"] = zoo_cave["comparisons"][row["related_evidence"]]
    field_pin = ("CN2011-seven-pet-field-comparison.json", "69acfb9bfef166b92a5a580ea16c7dd070210c79")
    fields = load(PREFIX + field_pin[0], field_pin[1], read)
    no_promotion(fields)
    require(fields["pins"]["revision"]["git_blob"] == revision_pin[1]
            and fields["pins"]["mine"]["git_blob"] == mine_pin[1]
            and fields["pins"]["master"]["git_blob"] == MASTER, "field overlay source pins")
    for i, row in enumerate(fields["rows"]):
        source_blob = fields["pins"][row["source_pin"]]["git_blob"]
        targets = [x for x in out if x["source"]["git_blob"] == source_blob
                   and x["source"]["pointer"] == row["source_pointer"]]
        require(len(targets) == 1 and targets[0]["name"] == row["name"], "field overlay exact context")
        require(row["source_join"] == "EXPLICIT_PRINTED_NAME_COMPARISON_ONLY_NOT_IDENTITY"
                and row["official_fields_closed"] == 0 and len(row["candidates"]) >= 1, "field comparison scope")
        for c in row["candidates"]:
            require(c["master_name"] == row["master_name"]
                    and re.fullmatch(r"[0-9a-f]{64}", c["row_sha256"])
                    and c["mixed25_exact_template_match"] == "EXACT_SHARED_TEMPLATE_ROW"
                    and len(c["conditional_level1_marginals"]) == 4
                    and len(c["conditional_internal_increment_marginals"]) == 4,
                    "field comparison fingerprint")
        targets[0]["conditional_field_comparison"] = {
            "receipt": {"path": PREFIX + field_pin[0], "git_blob": field_pin[1], "pointer": ["rows", i]},
            "panel_order": fields["panel_order"], "internal_increment_order": fields["internal_increment_order"],
            "qualification": row["source_join"], "candidates": row["candidates"]}
    family=load(PREFIX+PERIOD_CN2012_FAMILY[0],PERIOD_CN2012_FAMILY[1],read)
    require(family["pins"]["master"]==MASTER and family["element_order"]==ranges["element_order"],"family source pins")
    fs={r["id"]:r for r in family["sources"]}
    require(len(fs)==3,"family article source count")
    for i,r in enumerate(family["rows"]):
        require(r["panel"] is None,"family text is not panel")
        e=r["reported_elements"]
        require(e is None or (len(e)==4 and all(type(x) is int and 0<=x<=100 for x in e) and sum(e)==100),"reported element ratio")
        refs=[]
        for c in r["candidate_comparisons"]:
            require(c["master_blob"]==MASTER and re.fullmatch("[0-9a-f]{64}",c["row_sha256"]),"family candidate pin")
            require(c["element_exact"]==(None if e is None else e==c["elements"]),"family element comparison")
            refs.append({"template_id":c["template_id"],"row_sha256":c["row_sha256"],"master_blob":MASTER,"role":c["role"],"element_exact":c["element_exact"]})
        add(PERIOD_CN2012_FAMILY,"rows",i,r,fs[r["source_id"]],"OPERATOR_FAMILY_CONTEXT",r["name"],refs)
    events=load(PREFIX+PERIOD_CN2011_2012_EVENTS[0],PERIOD_CN2011_2012_EVENTS[1],read)
    require(events["pins"]["master"]==MASTER,"event master pin")
    es={r["id"]:r for r in events["sources"]}
    require(len(es)==3,"event article source count")
    for i,r in enumerate(events["rows"]):
        refs=[]
        if r["panel"] is not None:
            require(r["level"]==1 and r["rebirth_count"] is None,"event screenshot context")
            v=[r["panel"][k] for k in ranges["panel_order"]]
            require(all(type(x) is int and x>0 for x in v),"event panel")
            for c in r["candidate_comparisons"]:
                require(c["master_blob"]==MASTER and re.fullmatch("[0-9a-f]{64}",c["row_sha256"]),"event candidate pin")
                require(c["joint_compatibility_verified"] is False and c["panel_inside_all_marginals"]==all(lo<=x<=hi for x,(lo,hi) in zip(v,c["conditional_initial_marginals"])),"event comparison")
                refs.append({"template_id":c["template_id"],"row_sha256":c["row_sha256"],"master_blob":MASTER,"role":c["role"]})
            kind="OPERATOR_PROMO_PANEL"
        else:
            require(not r["candidate_comparisons"],"unproved event candidate join")
            kind="OPERATOR_EVENT_CONTEXT"
        add(PERIOD_CN2011_2012_EVENTS,"rows",i,r,es[r["source_id"]],kind,r["name"],refs)

    training = load(PREFIX + PERIOD_CN_TRAINING[0], PERIOD_CN_TRAINING[1], read)
    require(training["pins"]["master"] == MASTER, "training master pin")
    event = training["event"]
    no_promotion(event)
    require(event["resolved_minimum_training_level"] is None and event["round_identity_verified"] is False,
            "training requirements must remain source-scoped")
    ts = {r["id"]: r for r in training["sources"]}
    require(len(ts) == len(training["sources"]), "duplicate training source ID")
    announcements = [
        {**a, "source": ts[a["source_id"]]} for a in event["announcements"]
    ]
    chicken_delta = load(PREFIX + CHICKEN_REWARD_DELTA[0], CHICKEN_REWARD_DELTA[1], read)
    source_readback = chicken_source_readback(chicken_delta, read)
    require(chicken_delta["source_reuse"]["prior_training_blob"] == PERIOD_CN_TRAINING[1]
            and chicken_delta["summary"]["new_threshold_conflicts"] == 0
            and chicken_delta["summary"]["official_closures"] == 0, "training relay reuse")
    training_refs = {}
    for i, r in enumerate(training["rows"]):
        require(r["panel"] is None and r["acquisition_kind"] == "ANNOUNCED_TRAINING_TASK_REWARD",
                "training reward context")
        refs = []
        for c in r["candidate_comparisons"]:
            require(c["master_blob"] == MASTER and re.fullmatch("[0-9a-f]{64}", c["row_sha256"]),
                    "training candidate pin")
            refs.append({key: c[key] for key in ("template_id", "row_sha256", "master_blob", "role")})
        for prior in r["prior_references"]:
            raw = read(prior["path"])
            require(git_blob(raw) == prior["git_blob"], "training prior receipt pin")
            array, index = prior["pointer"]
            previous = json.loads(raw)[array][index]
            require(previous.get("name", previous.get("printed", {}).get("name")) == r["name"]
                    or any(c["name"] == r["name"] and c["template_id"] in {ref["template_id"] for ref in refs}
                           for c in previous.get("candidates", [])),
                    "training prior receipt identity")
        add(PERIOD_CN_TRAINING, "rows", i, r, ts[r["source_id"]], "OPERATOR_EVENT_CONTEXT", r["name"], refs)
        out[-1]["event"] = {**event, "announcements": announcements}
        out[-1]["source_reuse_delta"] = {"path": PREFIX + CHICKEN_REWARD_DELTA[0],
                                        "git_blob": CHICKEN_REWARD_DELTA[1],
                                        "record": chicken_delta["source_reuse"]}
        out[-1]["source_readback"] = source_readback
        training_refs[r["name"]] = refs
    replay = training["conditional_replay"]
    no_promotion(replay)
    require(replay["counts_are_probabilities"] is False and replay["offset_allocation_compositions"] == 178750,
            "training replay scope")
    raw = read(PERIOD_CN_TRAINING_IMAGES[0])
    require(git_blob(raw) == PERIOD_CN_TRAINING_IMAGES[1], "training image receipt blob mismatch")
    image_receipt = json.loads(raw)
    require(image_receipt["original_assets_published"] is False, "training image asset boundary")
    image_rows = image_receipt["rows"]
    images = {tuple(r["source"]["pointer"]): r for r in image_rows}
    require(len(images) == len(image_rows) == 6
            and all(r["source"]["blob"] == PERIOD_CN_TRAINING[1]
                    and r["result"] == "JPEG_FULL_DECODE_AND_HASH_VERIFIED" for r in image_rows),
            "training images provenance")
    aliases = {}
    for i, alias in enumerate(training["image_aliases"]):
        image = images["image_aliases", i]
        panel_image = images["panels", alias["panel_index"]]
        require(image["url"] == alias["image_url"] and image["name"] == panel_image["name"]
                and all(image[key] == panel_image[key] for key in ("sha256", "pixel_sha256")),
                "training article reuse must match exact image bytes and pixels")
        aliases.setdefault(alias["panel_index"], []).append({**alias, "source": ts[alias["source_id"]]})
    for i, panel in enumerate(training["panels"]):
        image = images["panels", i]
        require(image["url"] == panel["image_url"] and image["name"] == panel["name"], "training panel image pointer")
        values = [panel["panel"][field] for field in ranges["panel_order"]]
        require(panel["level"] == 1 and panel["rebirth_count"] is None and panel["exact_image_element_ratio"] is None
                and all(type(v) is int and v > 0 for v in values) and panel["current_hp"] <= values[0],
                "training image panel context")
        refs = training_refs[panel["name"]]
        comparison = panel["conditional_candidate_result"]
        require((comparison is not None) == bool(refs), "training image candidate scope")
        if comparison is not None:
            bounds = replay["conditional_initial_marginals"]
            require(comparison["template_id"] == replay["template_id"] == refs[0]["template_id"]
                    and comparison["panel_inside_all_marginals"] == all(lo <= v <= hi for v, (lo, hi) in zip(values, bounds))
                    and 0 <= comparison["matching_compositions"] <= replay["offset_allocation_compositions"]
                    and bool(comparison["matching_compositions"]) == bool(comparison["example_witness"]),
                    "training image conditional replay")
        add(PERIOD_CN_TRAINING, "panels", i, panel, ts[panel["source_id"]], "OPERATOR_PROMO_PANEL", panel["name"], refs)
        out[-1]["image_evidence"] = {
            **{key: image[key] for key in ("url", "sha256", "pixel_sha256", "width", "height")},
            "receipt_blob": PERIOD_CN_TRAINING_IMAGES[1],
            "republished_at": aliases.get(i, []),
        }
        if comparison is not None:
            out[-1]["conditional_replay"] = replay
    children = load(PREFIX + PERIOD_CN_CHILDREN[0], PERIOD_CN_CHILDREN[1], read)
    require(children["pins"]["master"] == MASTER, "children reward master pin")
    no_promotion(children)
    source = children["sources"][0]
    for i, r in enumerate(children["rows"]):
        require(r["panel"] is None and r["acquisition_kind"] == "ANNOUNCED_CHANCE_EVENT_REWARD", "children reward context")
        refs = []
        for c in r["candidate_comparisons"]:
            require(c["master_blob"] == MASTER and re.fullmatch("[0-9a-f]{64}", c["row_sha256"]), "children candidate pin")
            refs.append({key:c[key] for key in ("template_id","row_sha256","master_blob","role")})
        require(len(r["compiled_positions"]) == 2 and r["portrait_candidate"]["native_selector_proven"] is False, "children carrier context")
        add(PERIOD_CN_CHILDREN,"rows",i,r,source,"OPERATOR_EVENT_CONTEXT",r["name"],refs)
        out[-1]["event"] = children["event"]
    national = load(PREFIX + PERIOD_CN_NATIONAL[0], PERIOD_CN_NATIONAL[1], read)
    no_promotion(national)
    require(national["pins"]["master"] == MASTER, "national day master pin")
    sources = {x["id"]: x for x in national["sources"]}
    for i, r in enumerate(national["rows"]):
        refs = []
        for c in r["candidate_comparisons"]:
            require(c["master_blob"] == MASTER and re.fullmatch("[0-9a-f]{64}", c["row_sha256"]), "national day candidate pin")
            refs.append({key:c[key] for key in ("template_id","row_sha256","master_blob","role")})
        require(r["panel"] is None and all(c["source_id"] in sources for c in r["version_claims"]), "national day context")
        for prior in r["prior_references"]:
            require(git_blob(read(prior["path"])) == prior["git_blob"], "national day prior receipt")
        add(PERIOD_CN_NATIONAL,"rows",i,r,sources[r["source_id"]],"OPERATOR_EVENT_CONTEXT",r["name"],refs)
        out[-1]["event"] = national["events"]
        out[-1]["version_claim_sources"] = sources
    goat = load(PREFIX + PERIOD_TW_GOAT[0], PERIOD_TW_GOAT[1], read)
    no_promotion(goat)
    require(goat["pins"]["master"] == MASTER and goat["sources"][0]["access"] ==
            "SEARCH_INDEX_VISIBLE_DIRECT_HTTP_403", "goat source boundary")
    for i,r in enumerate(goat["rows"]):
        n = r["level"]-1
        delta = [b-a for a,b in zip(r["initial"],r["end"])]
        require(n == r["levels_gained"] and delta == r["delta"], "goat endpoint arithmetic")
        require(r["component_rates"] == [{"numerator":v,"denominator":n} for v in delta]
                and r["total_rate"] == {"numerator":sum(delta[1:]),"denominator":n}
                and format(sum(delta[1:])/n,".2f") == r["reported_total"],
                "goat growth arithmetic")
        refs=[]
        for c in r["candidate_comparisons"]:
            require(r["rebirth"] == 0 and c["master_blob"] == MASTER and
                    re.fullmatch("[0-9a-f]{64}",c["row_sha256"]), "goat unreborn candidate only")
            replay_goat_birth(c,r["initial"])
            refs.append({key:c[key] for key in ("template_id","row_sha256","master_blob","role")})
        require(r["rebirth"] == 0 or not refs, "goat rebirth must not join old birth model")
        if "prediction" in r:
            require(r["prediction"]["status"] == "SOURCE_PREDICTION_NOT_OBSERVED",
                    "goat prediction boundary")
        add(PERIOD_TW_GOAT,"rows",i,r,goat["sources"][0],"REPORTED_REBIRTH_TRAJECTORY",r["name"],refs)
    late = load(PREFIX + PERIOD_TW_LATE[0], PERIOD_TW_LATE[1], read)
    no_promotion(late)
    model = late["conditional_model"]
    require(model["master_blob"] == MASTER and model["master_name"] == "帖伊諾斯"
            and model["counts_are_probabilities"] is False, "late master scope")
    sources = {x["id"]:x for x in late["sources"]}
    require(all(x["access"] == "INDEX_VISIBLE_DIRECT_403" for x in sources.values()), "late source boundary")
    from itertools import product
    from struct import pack, unpack
    tally = Counter()
    for offsets in product(range(-2,3),repeat=4):
        for a in range(11):
            for b in range(11-a):
                for d in range(11-a-b):
                    alloc=(a,b,d,10-a-b-d)
                    v,s,t,q=[(x+y+z)*model["initnum"] for x,y,z in zip(model["base"],offsets,alloc)]
                    hp=unpack("<f",pack("<f",(4*v+s+t+q)*.01))[0]
                    panel=(int(hp),int(s*.01+t*.01*.1+v*.01*.1+q*.01*.05),
                           int(t*.01+s*.01*.1+v*.01*.1+q*.01*.05),int(q*.01))
                    tally[panel]+=1
    bounds=[[min(p[i] for p in tally),max(p[i] for p in tally)] for i in range(4)]
    require(sum(tally.values())==model["compositions"] and len(tally)==model["distinct_panels"]
            and bounds==model["bounds"], "late model replay")
    for prior in late["prior_references"]:
        require(git_blob(read(prior["path"]))==prior["git_blob"], "late prior receipt pin")
    for i,r in enumerate(late["rows"]):
        refs=[]
        if r["end"] is not None:
            n=r["level"]-1
            delta=[b-a for a,b in zip(r["initial"],r["end"])]
            require(r["endpoint_kind"]=="REPORTED_OBSERVED" and delta==r["delta"] and
                    r["levels_gained"]==n and r["computed_total"]=={"numerator":sum(delta[1:]),"denominator":n},
                    "late actual arithmetic")
        else:
            require(r["computed_total"] is None and r["level"] is None, "no observed growth without endpoint")
        for c in r["candidate_comparisons"]:
            require(r["source_id"]=="DRAGON" and r["rebirth"]==0 and c["master_blob"]==MASTER
                    and c["row_sha256"]==model["row_sha256"] and c["template_id"]==model["template_id"]
                    and c["matching_compositions"]==tally[tuple(r["initial"])], "late candidate comparison")
            refs.append({k:c[k] for k in ("template_id","row_sha256","master_blob","role")})
        if r.get("forecast"):
            require(r["forecast"]["status"]=="SOURCE_PREDICTION_NOT_OBSERVED", "forecast boundary")
        if r["source_id"]=="CHICKEN":
            require(not refs and r["end"] is None and r["forecast_total_delta"]==
                    {"numerator":sum(b-a for a,b in zip(r["initial"][1:],r["forecast"]["panel"][1:])),"denominator":139},
                    "chicken forecast arithmetic")
        add(PERIOD_TW_LATE,"rows",i,r,sources[r["source_id"]],"REPORTED_LATE_PET_TRAJECTORY",r["name"],refs)
    fp = load(PREFIX + PERIOD_TW_FAIRY_PHOENIX[0], PERIOD_TW_FAIRY_PHOENIX[1], read)
    no_promotion(fp)
    require(fp["pins"]["master"] == MASTER, "fairy phoenix master scope")
    sources = {s["id"]:s for s in fp["sources"]}
    require(sum(sources["FAIRY"]["reported_element_points"]) == 4
            and sum(sources["FAIRY_CATALOGUE"]["reported_element_points"]) == 10,
            "fairy literal element conflict")
    require(all(g["master_exact_label_matches"] == 0 and not g["official_identity_verified"] for g in fp["groups"]),
            "no master identity promotion")
    for i,r in enumerate(fp["rows"]):
        n=r["level"]-1
        delta=[b-a for a,b in zip(r["initial"],r["end"])]
        total=sum(delta[1:])
        rounded=format(total/n,".2f")
        require(n==r["levels_gained"] and delta==r["delta"] and
                r["computed_total"]=={"numerator":total,"denominator":n}
                and rounded==r["computed_total_rounded"] and
                (rounded==r["reported_total"])==r["rounded_total_matches"], "fairy phoenix arithmetic")
        require(not r["candidate_comparisons"] and sources[r["source_id"]]["access"]=="INDEX_VISIBLE_DIRECT_403",
                "fairy phoenix evidence boundary")
        if r["source_id"]=="FAIRY":
            cat=sources["FAIRY_CATALOGUE"]
            require(all(lo<=v<=hi for v,(lo,hi) in zip(r["initial"],cat["reported_birth_bounds"]))
                    ==r["catalogue_birth_inside_all"], "fairy birth bounds")
            require([lo<=v/n<=hi for v,(lo,hi) in zip(delta,cat["reported_growth_bounds"])]
                    ==r["catalogue_growth_inside_by_field"], "fairy growth boundary")
        if r["forecast"]:
            require(r["forecast"]["status"]=="SOURCE_PREDICTION_NOT_OBSERVED", "phoenix forecast")
        add(PERIOD_TW_FAIRY_PHOENIX,"rows",i,r,sources[r["source_id"]],"REPORTED_LATE_PET_TRAJECTORY",r["name"],[])
    require(all(r["level"] is None and r["initial"] is None for r in fp["unpaired_friend_reports"]),
            "unpaired reports remain out of numeric query")
    wr = load(PREFIX + PERIOD_TW_WOLF_RUDOLPH[0], PERIOD_TW_WOLF_RUDOLPH[1], read)
    no_promotion(wr)
    require(wr["pins"]["master"] == MASTER, "wolf Rudolph source scope")
    sources={x["id"]:x for x in wr["sources"]}
    for i,r in enumerate(wr["rows"]):
        delta=[b-a for a,b in zip(r["initial"],r["terminal_panel"])]
        total=sum(delta[1:])
        rounded=format(total/139,".2f")
        require(delta==r["delta"] and r["comparison_denominator"]==139
                and r["conditional_total"]=={"numerator":total,"denominator":139}
                and rounded==r["conditional_total_rounded"]
                and (rounded==r["reported_total"])==r["reported_total_rounded_matches"],
                "wolf Rudolph conditional arithmetic")
        if r["rebirth_at"] is not None:
            require(r["conditional_total_at_rebirth_level"]==
                    {"numerator":total,"denominator":r["rebirth_at"]-1}, "rebirth denominator distinct")
        if r["terminal_kind"]=="UNQUALIFIED_TERMINAL_PANEL_NOT_CERTIFIED_OBSERVED":
            require(r["terminal_level"] is None, "unqualified terminal level remains unknown")
        elif r["terminal_kind"]=="PLAYER_REPORTED_LEVEL140_ENDPOINT":
            require(r["source_id"]=="WOLF" and r["individual"]==1 and r["rebirth"]==2 and r["terminal_level"]==140,
                    "one explicit wolf endpoint")
        else:
            require(r["source_id"]=="RUDOLPH" and r["terminal_kind"]=="SOURCE_PREDICTION_NOT_OBSERVED"
                    and r["terminal_level"]==140, "Rudolph prediction boundary")
        require(not r["candidate_comparisons"] and sources[r["source_id"]]["access"]=="INDEX_VISIBLE_DIRECT_403",
                "wolf Rudolph no identity promotion")
        add(PERIOD_TW_WOLF_RUDOLPH,"rows",i,r,sources[r["source_id"]],"REPORTED_LATE_PET_TRAJECTORY",r["name"],[])
    hall = load(PREFIX + PERIOD_TW_HALLOWEEN[0], PERIOD_TW_HALLOWEEN[1], read)
    no_promotion(hall)
    require(hall["pins"]["master"] == MASTER, "Halloween master scope")
    sources={x["id"]:x for x in hall["sources"]}
    from decimal import Decimal, ROUND_HALF_UP
    def cents(x):
        return int((Decimal(str(x))*100).quantize(Decimal("1"),rounding=ROUND_HALF_UP))
    for i,r in enumerate(hall["rows"]):
        require(sum(r["reported_element_points"])==10 and r["reported_capacity"]==6
                and r["master_exact_label_matches"]==0 and not r["candidate_comparisons"],
                "Halloween source and master boundaries")
        src=sources[r["source_id"]]
        require(src["access"]=="DIRECT_WEB_TEXT_READ" and src["date"] is None, "catalogue date unknown")
        if r["prior_summary"]:
            ref=r["prior_summary"]
            previous=load(ref["path"],ref["git_blob"],read)["sources"][2]
            for key in ("name","reported_element_points","reported_capacity","reported_initial_skills",
                        "reported_birth_bounds","reported_growth_bounds","reported_acquisition_contexts"):
                require(previous[key]==r[key],"prior summary reuse")
        sample_seen={}
        birth_conflicts=growth_conflicts=zero=0
        for j,w in enumerate(r["samples"]):
            require(w["line"]==71+j and w["level"]==1,"catalogue sample position")
            key=(w["rebirth"],*w["initial"],*w["reported_growth"],w["reported_total"])
            require(w["exact_duplicate_of_line"]==sample_seen.get(key),"catalogue duplicate marker")
            sample_seen.setdefault(key,w["line"])
            delta=sum(cents(x) for x in w["reported_growth"][1:])-cents(w["reported_total"])
            require(delta==w["reported_growth_total_delta_hundredths"],"catalogue printed total check")
            if w["rebirth"]==0:
                zero+=1
                birth=[not lo<=x<=hi for x,(lo,hi) in zip(w["initial"],r["reported_birth_bounds"])]
                growth=[not cents(lo)<=cents(x)<=cents(hi) for x,(lo,hi) in zip(w["reported_growth"],r["reported_growth_bounds"])]
                require(birth==w["zero_rebirth_birth_outside_fields"] and growth==w["zero_rebirth_growth_outside_rounded_fields"],"catalogue range conflict")
                birth_conflicts+=any(birth)
                growth_conflicts+=any(growth)
            else:
                require(w["zero_rebirth_birth_outside_fields"] is None and w["zero_rebirth_growth_outside_rounded_fields"] is None,"no rebirth comparison")
        require(r["summary"]=={"reported_rows":len(r["samples"]),"distinct_tuples":len(sample_seen),
                "zero_rebirth_rows":zero,"birth_conflict_rows":birth_conflicts,"growth_conflict_rows":growth_conflicts},
                "catalogue sample counts")
        add(PERIOD_TW_HALLOWEEN,"rows",i,r,src,"PLAYER_CATALOGUE_FAMILY_CONTEXT",r["name"],[])
    land = load(PREFIX + PERIOD_TW_LAND_BIRD[0], PERIOD_TW_LAND_BIRD[1], read)
    no_promotion(land)
    require(land["pins"]["master"]==MASTER,"land bird master scope")
    sources={x["id"]:x for x in land["sources"]}
    for i,r in enumerate(land["rows"]):
        src=sources[r["source_id"]]
        require(src["access"]=="DIRECT_WEB_TEXT_READ" and src["date"] is None
                and sum(r["reported_element_points"])==10 and r["reported_capacity"]==6,
                "land bird catalogue scope")
        refs=[]
        tally=Counter()
        require(r["master_exact_label_matches"]==len(r["candidate_comparisons"])<=1,"land bird candidate count")
        for c in r["candidate_comparisons"]:
            require(c["master_blob"]==MASTER and c["counts_are_probabilities"] is False
                    and c["conditional_blob"]==land["pins"]["conditional"] and c["element_agreement"]
                    and c["capacity_agreement"],"land bird candidate boundary")
            for offsets in product(range(-2,3),repeat=4):
                for a in range(11):
                    for b in range(11-a):
                        for d in range(11-a-b):
                            v,s,t,q=[(x+y+z)*c["initnum"] for x,y,z in zip(c["base"],offsets,(a,b,d,10-a-b-d))]
                            hp=unpack("<f",pack("<f",(4*v+s+t+q)*.01))[0]
                            panel=(int(hp),int(s*.01+t*.01*.1+v*.01*.1+q*.01*.05),
                                   int(t*.01+s*.01*.1+v*.01*.1+q*.01*.05),int(q*.01))
                            tally[panel]+=1
            require(sum(tally.values())==c["compositions"] and len(tally)==c["distinct_panels"]
                    and [[min(p[k] for p in tally),max(p[k] for p in tally)] for k in range(4)]==c["bounds"],
                    "land bird independent model replay")
            refs.append({k:c[k] for k in ("template_id","row_sha256","master_blob","role")})
        sample_seen={}
        counts=Counter()
        for j,w in enumerate(r["samples"]):
            require(w["line"]==src["sample_lines"][0]+j and w["level"]>=1,"land bird sample position")
            key=(w["rebirth"],w["level"],*w["panel"],*w["reported_growth"],w["reported_total"])
            require(w["exact_duplicate_of_line"]==sample_seen.get(key),"land bird duplicate marker")
            sample_seen.setdefault(key,w["line"])
            zero=not any(w["reported_growth"])
            eligible=w["rebirth"]==0 and w["level"]==1
            require(zero==w["zero_growth_unqualified"] and
                    sum(cents(x) for x in w["reported_growth"][1:])-cents(w["reported_total"])==w["total_delta_hundredths"],
                    "land bird growth arithmetic")
            birth=[not lo<=v<=hi for v,(lo,hi) in zip(w["panel"],r["reported_birth_bounds"])] if eligible else None
            growth=[not cents(lo)<=cents(v)<=cents(hi) for v,(lo,hi) in zip(w["reported_growth"],r["reported_growth_bounds"])] if eligible and not zero else None
            match=tally[tuple(w["panel"])] if eligible and refs else None
            require((birth,growth,match)==(w["birth_outside_fields"],w["growth_outside_rounded_fields"],w["conditional_matches"]),
                    "land bird range and joint result")
            counts["zero_rebirth_level1_rows"]+=eligible
            counts["non_level1_rows"]+=w["level"]!=1
            counts["zero_growth_rows"]+=zero
            counts["birth_conflict_rows"]+=bool(birth and any(birth))
            counts["growth_conflict_rows"]+=bool(growth and any(growth))
            counts["joint_matches"]+=match is not None and match>0
            counts["joint_exclusions"]+=match==0
        require(src["sample_lines"][1]==src["sample_lines"][0]+len(r["samples"])-1
                and r["summary"]=={"reported_rows":len(r["samples"]),"distinct_tuples":len(sample_seen),**counts},
                "land bird sample summary")
        add(PERIOD_TW_LAND_BIRD,"rows",i,r,src,"PLAYER_CATALOGUE_FAMILY_CONTEXT",r["name"],refs)
    cross=[]
    for i,a in enumerate(land["rows"]):
        for b in land["rows"][i+1:]:
            for w in a["samples"]:
                key=(w["rebirth"],w["level"],w["panel"],w["reported_growth"],w["reported_total"])
                matches=[x["line"] for x in b["samples"] if (x["rebirth"],x["level"],x["panel"],x["reported_growth"],x["reported_total"])==key]
                if matches:
                    cross.append({"names":[a["name"],b["name"]],"lines":[[w["line"]],matches],
                                  "qualification":"EXACT_NUMERIC_TUPLE_ACROSS_LABELS_NOT_INDEPENDENT_OR_ALIAS_PROOF"})
    require(cross==land["cross_label"],"land bird cross-label duplicates")
    mermaid = load(PREFIX + PERIOD_TW_MERMAID[0], PERIOD_TW_MERMAID[1], read)
    no_promotion(mermaid)
    require(mermaid["pins"]["master"] == MASTER, "mermaid master scope")
    sources = {x["id"]: x for x in mermaid["sources"]}
    require([r["web_id"] for r in mermaid["rows"]] == [347,348,349,350], "mermaid page coverage")
    for i,r in enumerate(mermaid["rows"]):
        src = sources[r["source_id"]]
        require(src["access"] == "DIRECT_WEB_TEXT_READ" and src["date"] is None
                and sum(r["reported_element_points"]) == 10 and r["reported_capacity"] == 7,
                "mermaid source scope")
        require(len(r["candidate_comparisons"]) == 1, "mermaid conditional candidate")
        c = r["candidate_comparisons"][0]
        require(c["template_id"] == 1116+i and c["master_blob"] == MASTER
                and c["conditional_blob"] == mermaid["pins"]["conditional"]
                and c["counts_are_probabilities"] is False and c["element_agreement"]
                and c["capacity_agreement"] and c["master_positive_skill_slots"] == 2
                and c["reported_skill_count"] == 3, "mermaid template/skill distinction")
        require(r["master_exact_label_matches"] == int(r["name"] == c["master_name"])
                and (r["name"] == c["master_name"]) == (i < 3)
                and c["role"] == ("EXACT_NAME_CONDITIONAL_NOT_DEPLOYMENT" if i < 3 else
                                  "NAME_CONFLICT_ELEMENT_FAMILY_CANDIDATE_NOT_ALIAS_PROOF"),
                "mermaid name conflict")
        tally = Counter()
        for offsets in product(range(-2,3),repeat=4):
            for a in range(11):
                for b in range(11-a):
                    for d in range(11-a-b):
                        v,s,t,q = [(x+y+z)*c["initnum"] for x,y,z in zip(c["base"],offsets,(a,b,d,10-a-b-d))]
                        hp = unpack("<f",pack("<f",(4*v+s+t+q)*.01))[0]
                        tally[(int(hp),int(s*.01+t*.01*.1+v*.01*.1+q*.01*.05),
                               int(t*.01+s*.01*.1+v*.01*.1+q*.01*.05),int(q*.01))] += 1
        require(sum(tally.values()) == c["compositions"] == 178750
                and len(tally) == c["distinct_panels"]
                and [[min(p[k] for p in tally),max(p[k] for p in tally)] for k in range(4)] == c["bounds"],
                "mermaid conditional model replay")
        birth_known = any(any(x) for x in r["reported_birth_bounds"])
        growth_known = any(any(x) for x in r["reported_growth_bounds"])
        require((birth_known,growth_known) == (r["birth_summary_available"],r["growth_summary_available"]),
                "mermaid missing range sentinel")
        sample_seen = {}
        counts = Counter()
        for j,w in enumerate(r["samples"]):
            require(w["line"] == src["sample_lines"][0]+j and w["level"] == 1, "mermaid sample position")
            key = (w["rebirth"],w["level"],*w["panel"],*w["reported_growth"],w["reported_total"])
            require(w["exact_duplicate_of_line"] == sample_seen.get(key), "mermaid duplicate marker")
            sample_seen.setdefault(key,w["line"])
            eligible = w["rebirth"] == 0
            zero = not any(w["reported_growth"])
            require(zero == w["zero_growth_unqualified"] and
                    sum(cents(x) for x in w["reported_growth"][1:])-cents(w["reported_total"]) == w["total_delta_hundredths"],
                    "mermaid growth arithmetic")
            birth = [not lo<=v<=hi for v,(lo,hi) in zip(w["panel"],r["reported_birth_bounds"])] if eligible and birth_known else None
            growth = [not cents(lo)<=cents(v)<=cents(hi) for v,(lo,hi) in zip(w["reported_growth"],r["reported_growth_bounds"])] if eligible and growth_known and not zero else None
            match = tally[tuple(w["panel"])] if eligible else None
            require((birth,growth,match) == (w["birth_outside_fields"],w["growth_outside_rounded_fields"],w["conditional_matches"]),
                    "mermaid range and joint result")
            counts["zero_rebirth_level1_rows"] += eligible
            counts["zero_growth_rows"] += zero
            counts["birth_conflict_rows"] += bool(birth and any(birth))
            counts["growth_conflict_rows"] += bool(growth and any(growth))
            counts["joint_matches"] += match is not None and match>0
            counts["joint_exclusions"] += match == 0
        require(src["sample_lines"][1] == src["sample_lines"][0]+len(r["samples"])-1
                and r["summary"] == {"reported_rows":len(r["samples"]),"distinct_tuples":len(sample_seen),**counts},
                "mermaid sample summary")
        refs = [{k:c[k] for k in ("template_id","row_sha256","master_blob","role")}]
        add(PERIOD_TW_MERMAID,"rows",i,r,src,"PLAYER_CATALOGUE_FAMILY_CONTEXT",r["name"],refs)
    require(mermaid["summary"] == {k:sum(r["summary"][k] for r in mermaid["rows"]) for k in mermaid["summary"]},
            "mermaid summary")
    cat54 = load(PREFIX + PERIOD_TW_CAT54[0], PERIOD_TW_CAT54[1], read)
    no_promotion(cat54)
    require(cat54["pins"]["master"] == MASTER
            and cat54["family_index"]["page_coverage_complete"] is True
            and cat54["family_index"]["sample_coverage_complete"] is False,
            "category 54 bounded coverage")
    sources = {x["id"]:x for x in cat54["sources"]}
    require([r["web_id"] for r in cat54["rows"]] == [126,230,358,517], "category 54 pages")
    cat54_tallies = {}
    for i,r in enumerate(cat54["rows"]):
        src = sources[r["source_id"]]
        require(src["access"] == "DIRECT_WEB_TEXT_READ" and src["date"] is None
                and sum(r["reported_element_points"]) == 10
                and [w["line"] for w in r["samples"]] == src["selected_sample_lines"],
                "category 54 source scope")
        refs = []
        tally = Counter()
        require(len(r["candidate_comparisons"]) == int(i < 3), "category 54 candidate count")
        for c in r["candidate_comparisons"]:
            require(c["template_id"] == [777,918,933][i] and c["master_blob"] == MASTER
                    and c["conditional_blob"] == cat54["pins"]["conditional"]
                    and c["element_agreement"] and c["capacity_agreement"]
                    and c["counts_are_probabilities"] is False, "category 54 candidate boundaries")
            for offsets in product(range(-2,3),repeat=4):
                for a in range(11):
                    for b in range(11-a):
                        for d in range(11-a-b):
                            v,s,t,q = [(x+y+z)*c["initnum"] for x,y,z in zip(c["base"],offsets,(a,b,d,10-a-b-d))]
                            hp = unpack("<f",pack("<f",(4*v+s+t+q)*.01))[0]
                            tally[(int(hp),int(s*.01+t*.01*.1+v*.01*.1+q*.01*.05),
                                   int(t*.01+s*.01*.1+v*.01*.1+q*.01*.05),int(q*.01))] += 1
            require(sum(tally.values()) == c["compositions"] == 178750
                    and len(tally) == c["distinct_panels"]
                    and [[min(p[k] for p in tally),max(p[k] for p in tally)] for k in range(4)] == c["bounds"],
                    "category 54 conditional model replay")
            refs.append({k:c[k] for k in ("template_id","row_sha256","master_blob","role")})
        cat54_tallies[i] = tally
        seen_samples = {}
        counts = Counter()
        for w in r["samples"]:
            key = (w["rebirth"],w["level"],*w["panel"],*w["reported_growth"],w["reported_total"])
            require(w["exact_duplicate_of_line"] == seen_samples.get(key), "category 54 duplicate marker")
            seen_samples.setdefault(key,w["line"])
            eligible = w["rebirth"] == 0 and w["level"] == 1
            zero = not any(w["reported_growth"])
            require(zero == w["zero_growth_unqualified"]
                    and sum(cents(x) for x in w["reported_growth"][1:])-cents(w["reported_total"]) == w["total_delta_hundredths"],
                    "category 54 growth arithmetic")
            birth = [not lo<=v<=hi for v,(lo,hi) in zip(w["panel"],r["reported_birth_bounds"])] if eligible else None
            growth = [not cents(lo)<=cents(v)<=cents(hi) for v,(lo,hi) in zip(w["reported_growth"],r["reported_growth_bounds"])] if eligible and not zero else None
            match = tally[tuple(w["panel"])] if eligible and refs else None
            require((birth,growth,match) == (w["birth_outside_fields"],w["growth_outside_rounded_fields"],w["conditional_matches"]),
                    "category 54 range and joint result")
            counts["zero_rebirth_level1_rows"] += eligible
            counts["non_level1_rows"] += w["level"] != 1
            counts["zero_growth_rows"] += zero
            counts["birth_conflict_rows"] += bool(birth and any(birth))
            counts["growth_conflict_rows"] += bool(growth and any(growth))
            counts["joint_matches"] += match is not None and match>0
            counts["joint_exclusions"] += match == 0
        require(r["summary"] == {"selected_rows":len(r["samples"]),"distinct_tuples":len(seen_samples),**counts},
                "category 54 selected summary")
        add(PERIOD_TW_CAT54,"rows",i,r,src,"PLAYER_CATALOGUE_FAMILY_CONTEXT",r["name"],refs)
    require(cat54["summary"] == {k:sum(r["summary"][k] for r in cat54["rows"]) for k in cat54["summary"]},
            "category 54 summary")
    def verify_cat54_page(pin,row_index,last_line,stage_starts,level_exceptions=()):
        page = load(PREFIX + pin[0], pin[1], read)
        no_promotion(page)
        prior = cat54["rows"][row_index]
        require(page["name"] == prior["name"]
                and page["prior"] == {"path":PREFIX+PERIOD_TW_CAT54[0],"blob":PERIOD_TW_CAT54[1],"row_pointer":["rows",row_index]}
                and page["source"]["page_sample_coverage_complete"] is True
                and page["source"]["sample_lines"] == [69,last_line], "category 54 full page prior/source scope")
        candidates = prior["candidate_comparisons"]
        tally = cat54_tallies[row_index]
        require(len(candidates)<=1, "category 54 full page candidate count")
        if candidates:
            c = candidates[0]
            require(sum(tally.values()) == c["compositions"] == 178750 and len(tally) == c["distinct_panels"], "category 54 full page conditional replay")
        else:
            require(not tally, "category 54 missing candidate has no tally")
        require([p["line"] for p in page["sequence"]] == list(range(69,last_line+1)), "category 54 full page complete source positions")
        prior_used, new_used, page_seen_samples = set(), set(), {}
        counts = {"positions":0,"unique_tuples":0,"prior_positions":0,"new_positions":0,
                  "rebirth_counts":[0]*(len(stage_starts)+1),"zero_growth_rows":0,"birth_conflicts":0,"growth_conflicts":0,
                  "joint_matches":0,"joint_exclusions":0,"total_arithmetic_differences":0}
        for p in page["sequence"]:
            require(("prior_sample_index" in p) != ("delta_index" in p), "category 54 full page source pointer exclusivity")
            if "prior_sample_index" in p:
                idx = p["prior_sample_index"]
                require(idx not in prior_used and 0<=idx<len(prior["samples"]), "category 54 full page prior position reuse")
                prior_used.add(idx)
                w = prior["samples"][idx]
                counts["prior_positions"] += 1
            else:
                idx = p["delta_index"]
                require(idx not in new_used and 0<=idx<len(page["new_samples"]), "category 54 full page delta position reuse")
                new_used.add(idx)
                w = page["new_samples"][idx]
                counts["new_positions"] += 1
            require(w["line"] == p["line"] and w["level"] == dict(level_exceptions).get(w["line"],1)
                    and w["rebirth"] == sum(w["line"]>=x for x in stage_starts),
                    "category 54 full page source line and stage")
            key = (w["rebirth"],w["level"],*w["panel"],*w["reported_growth"],w["reported_total"])
            require(w["exact_duplicate_of_line"] == page_seen_samples.get(key), "category 54 full page full-page duplicate marker")
            page_seen_samples.setdefault(key,w["line"])
            eligible = w["rebirth"] == 0 and w["level"] == 1
            zero = not any(w["reported_growth"])
            birth = [not lo<=v<=hi for v,(lo,hi) in zip(w["panel"],prior["reported_birth_bounds"])] if eligible else None
            growth = [not cents(lo)<=cents(v)<=cents(hi) for v,(lo,hi) in zip(w["reported_growth"],prior["reported_growth_bounds"])] if eligible and not zero else None
            match = tally[tuple(w["panel"])] if eligible and candidates else None
            ar = sum(cents(x) for x in w["reported_growth"][1:])-cents(w["reported_total"])
            require((zero,birth,growth,match,ar) == (w["zero_growth_unqualified"],w["birth_outside_fields"],w["growth_outside_rounded_fields"],w["conditional_matches"],w["total_delta_hundredths"]),
                    "category 54 full page range/growth/joint replay")
            counts["positions"] += 1
            counts["rebirth_counts"][w["rebirth"]] += 1
            counts["zero_growth_rows"] += zero
            counts["birth_conflicts"] += bool(birth and any(birth))
            counts["growth_conflicts"] += bool(growth and any(growth))
            counts["joint_matches"] += match is not None and match>0
            counts["joint_exclusions"] += match == 0
            counts["total_arithmetic_differences"] += ar != 0
        counts["unique_tuples"] = len(page_seen_samples)
        require(prior_used == set(range(len(prior["samples"]))) and new_used == set(range(len(page["new_samples"])))
                and counts == page["summary"], "category 54 full page exact source partition and counts")
        refs = [{k:c[k] for k in ("template_id","row_sha256","master_blob","role")} for c in candidates]
        add(pin,"new_samples",0,page,page["source"],"PLAYER_CATALOGUE_FAMILY_CONTEXT",page["name"],refs)
        return page
    white = verify_cat54_page(PERIOD_TW_WHITE_TIGER,0,276,(153,234),((72,3),(251,140),(274,0)))
    require(white["level_exceptions"] == [[72,3],[251,140],[274,0]], "White Tiger level exceptions")
    kane = verify_cat54_page(PERIOD_TW_KANE,1,173,(113,133))
    phoenix = verify_cat54_page(PERIOD_TW_PHOENIX,2,159,(124,140,159))
    ice = verify_cat54_page(PERIOD_TW_ICE_DRAGON,3,187,(117,155),((73,0),))
    def sample_tuple(w):
        return (w["rebirth"],w["level"],*w["panel"],*w["reported_growth"],w["reported_total"])
    cross = phoenix["cross_label_warning"]
    require(cross["other_prior_row_pointer"] == ["rows",0]
            and cross["same_numeric_tuple_lines"] == [{"phoenix":[123],"other":[152]}]
            and sample_tuple(next(w for w in phoenix["new_samples"] if w["line"]==123))
                == sample_tuple(next(w for w in cat54["rows"][0]["samples"] if w["line"]==152)),
            "Phoenix cross-label tuple reuse")
    def page_tuples(prior,page):
        result = {}
        for w in sorted(prior["samples"]+page["new_samples"],key=lambda w:w["line"]):
            result.setdefault(sample_tuple(w),[]).append(w["line"])
        return result
    ktuples = page_tuples(cat54["rows"][1],kane)
    ituples = page_tuples(cat54["rows"][3],ice)
    overlaps = [{"kane":v,"ice_dragon":ituples[k]} for k,v in ktuples.items() if k in ituples]
    require(ice["cross_label_warning"]["other_blob"] == PERIOD_TW_KANE[1]
            and ice["cross_label_warning"]["same_numeric_tuple_lines"] == overlaps
            and overlaps == [{"kane":[168],"ice_dragon":[181]},{"kane":[169,170],"ice_dragon":[182]}],
            "Ice Dragon cross-label tuple reuse")
    pages = (white,kane,phoenix,ice)
    maps = [page_tuples(cat54["rows"][i],page) for i,page in enumerate(pages)]
    shared = [(i,j,v,maps[j][key]) for i in range(4) for j in range(i+1,4)
              for key,v in maps[i].items() if key in maps[j]]
    require(shared == [(0,2,[152],[123]),(1,3,[168],[181]),(1,3,[169,170],[182])],
            "category 54 all-pairs cross-label tuple overlaps")
    require(sum(len(m) for m in maps)==463 and len(set().union(*maps))==460
            and sum(p["summary"]["positions"] for p in pages)==523
            and sum(p["summary"]["new_positions"] for p in pages)==486
            and sum(p["summary"]["prior_positions"] for p in pages)==37,
            "category 54 complete numeric source position partition")
    wing_pin = ("TW-catalogue-57-starlight-winged-batch.json", "11dd8ff1c3ab8cf763ef28a8b60c57c7c9b8d556")
    wing = load(PREFIX + wing_pin[0], wing_pin[1], read)
    no_promotion(wing)
    require(wing["pins"]["master"] == MASTER and wing["family_index"]["indexed_pages"] == 12
            and wing["family_index"]["covered_pages"] == 4 and not wing["family_index"]["page_coverage_complete"], "cat57 partial page scope")
    sources = {x["id"]:x for x in wing["sources"]}
    require([r["web_id"] for r in wing["rows"]] == [474,475,476,477], "cat57 exact pages")
    aggregate = Counter()
    all_keys = []
    for i,r in enumerate(wing["rows"]):
        src = sources[r["source_id"]]
        require(src["access"] == "DIRECT_WEB_TEXT_READ" and src["date"] is None and src["page_sample_coverage_complete"]
                and sum(r["reported_element_points"]) == 10 and r["reported_capacity"] == 4
                and not r["candidate_comparisons"] and r["master_exact_label_matches"] == 0, "cat57 source and missing master")
        for k,n,pin in (("cn_compiled_positions",2,"cn_album"),("tw_compiled_positions",3,"tw_album")):
            require(len(r[k]) == n and all(v["blob"] == wing["pins"][pin] and re.fullmatch("[0-9a-f]{64}",v["row_sha256"]) for v in r[k]), "cat57 carrier pointer")
        seen_samples = {}
        counts = Counter()
        for j,w in enumerate(r["samples"]):
            require(w["line"] == src["sample_lines"][0]+j, "cat57 sample line")
            key = (w["rebirth"],w["level"],*w["panel"],*w["reported_growth"],w["reported_total"])
            require(w["exact_duplicate_of_line"] == seen_samples.get(key), "cat57 duplicate pointer")
            seen_samples.setdefault(key,w["line"])
            all_keys.append((r["name"],w["line"],key))
            eligible = w["rebirth"] == 0 and w["level"] == 1
            zero = not any(w["reported_growth"])
            birth = [not lo<=v<=hi for v,(lo,hi) in zip(w["panel"],r["reported_birth_bounds"])] if eligible else None
            growth = [not cents(lo)<=cents(v)<=cents(hi) for v,(lo,hi) in zip(w["reported_growth"],r["reported_growth_bounds"])] if eligible and not zero else None
            delta = sum(cents(x) for x in w["reported_growth"][1:])-cents(w["reported_total"])
            require((birth,growth,zero,delta,None) == (w["birth_outside_fields"],w["growth_outside_rounded_fields"],w["zero_growth_unqualified"],w["total_delta_hundredths"],w["conditional_matches"]), "cat57 numeric scope")
            counts["reported_rows"] += 1
            counts["zero_rebirth_level1_rows"] += eligible
            counts["non_level1_rows"] += w["level"] != 1
            counts["zero_growth_rows"] += zero
            counts["birth_conflict_rows"] += bool(birth and any(birth))
            counts["growth_conflict_rows"] += bool(growth and any(growth))
            counts["printed_total_differences"] += delta != 0
        counts["distinct_tuples"] = len(seen_samples)
        require(dict(counts) == r["summary"] and src["sample_lines"][1] == src["sample_lines"][0]+len(r["samples"])-1, "cat57 summary")
        aggregate.update(counts)
        add(wing_pin,"rows",i,r,src,"PLAYER_CATALOGUE_FAMILY_CONTEXT",r["name"],[])
    require(all(wing["summary"][k] == v for k,v in aggregate.items()), "cat57 aggregate")
    cross = [[a,la,b,lb] for i,(a,la,ka) in enumerate(all_keys) for b,lb,kb in all_keys[i+1:] if a != b and ka == kb]
    require(cross == wing["cross_label"] and len(cross) == wing["summary"]["cross_label_equal_positions"], "cat57 cross-label duplicates")
    require(wing["summary"]["official_closures"] == 0, "cat57 no official closure")
    rest_pin = ("TW-catalogue-57-remaining-pages.json", "c80b9102621aa17b66e1720cb9f1b37e5ba93c7a")
    rest = load(PREFIX + rest_pin[0], rest_pin[1], read)
    no_promotion(rest)
    require(rest["pins"] == wing["pins"] and rest["prior"]["blob"] == wing_pin[1]
            and rest["prior"]["path"] == PREFIX+wing_pin[0] and rest["prior"]["web_ids"] == [r["web_id"] for r in wing["rows"]], "cat57 prior reuse")
    require(rest["family_index"]["indexed_pages"] == rest["family_index"]["covered_pages"] == 12
            and rest["family_index"]["remaining_pages"] == 0 and rest["family_index"]["page_coverage_complete"], "cat57 complete page scope")
    sources = {x["id"]:x for x in rest["sources"]}
    require([r["web_id"] for r in rest["rows"]] == [518,519,520,521,576,577,582,583], "cat57 remaining pages")
    require(len({r["web_id"] for r in wing["rows"]+rest["rows"]}) == 12, "cat57 disjoint page partition")
    aggregate2 = Counter()
    for i,r in enumerate(rest["rows"]):
        src = sources[r["source_id"]]
        require(src["access"] == "DIRECT_WEB_TEXT_READ" and src["date"] is None and src["page_sample_coverage_complete"]
                and sum(r["reported_element_points"]) == 10 and r["reported_capacity"] == [5,5,5,5,4,4,7,7][i]
                and not r["candidate_comparisons"] and r["master_exact_label_matches"] == 0, "cat57 remaining source scope")
        require(r["reported_initial_skills"] == (["攻擊","防禦","空襲"] if i in (4,5) else ["攻擊","防禦"])
                and r["reported_learnable_skills"] == (["狂野之心"] if i in (6,7) else []), "cat57 learned skill boundary")
        require(r["reported_acquisition_context"]["kind"] == (["TASK_REWARD_REPORTED"]*4+["BOX_AND_HISTORICAL_LOTTERY_REPORTED"]*2+["DATED_EVENT_TASK_REPORTED"]*2)[i], "cat57 acquisition scope")
        for k,n,pin in (("cn_compiled_positions",2 if i<4 else 0,"cn_album"),("tw_compiled_positions",0,"tw_album")):
            require(len(r[k]) == n and all(v["blob"] == rest["pins"][pin] and re.fullmatch("[0-9a-f]{64}",v["row_sha256"]) for v in r[k]), "cat57 remaining carrier pointer")
        bb,gb = r["reported_birth_bounds"],r["reported_growth_bounds"]
        require((bb is not None,gb is not None) == (r["birth_summary_available"],r["growth_summary_available"])
                and (bb is None) == (i==6) and (gb is None) == (i==6), "cat57 blank ranges")
        seen_samples = {}
        counts = Counter()
        for j,w in enumerate(r["samples"]):
            require(w["line"] == src["sample_lines"][0]+j, "cat57 remaining sample line")
            key = (w["rebirth"],w["level"],*w["panel"],*w["reported_growth"],w["reported_total"])
            require(w["exact_duplicate_of_line"] == seen_samples.get(key), "cat57 remaining duplicate pointer")
            seen_samples.setdefault(key,w["line"])
            all_keys.append((r["name"],w["line"],key))
            eligible = w["rebirth"] == 0 and w["level"] == 1
            zero = not any(w["reported_growth"])
            birth = [not lo<=v<=hi for v,(lo,hi) in zip(w["panel"],bb)] if eligible and bb is not None else None
            growth = [not cents(lo)<=cents(v)<=cents(hi) for v,(lo,hi) in zip(w["reported_growth"],gb)] if eligible and not zero and gb is not None else None
            delta = sum(cents(x) for x in w["reported_growth"][1:])-cents(w["reported_total"])
            require((birth,growth,zero,delta,None) == (w["birth_outside_fields"],w["growth_outside_rounded_fields"],w["zero_growth_unqualified"],w["total_delta_hundredths"],w["conditional_matches"]), "cat57 remaining numeric scope")
            counts["reported_rows"] += 1
            counts["zero_rebirth_level1_rows"] += eligible
            counts["non_level1_rows"] += w["level"] != 1
            counts["zero_growth_rows"] += zero
            counts["birth_conflict_rows"] += bool(birth and any(birth))
            counts["growth_conflict_rows"] += bool(growth and any(growth))
            counts["printed_total_differences"] += delta != 0
        counts["distinct_tuples"] = len(seen_samples)
        require(dict(counts) == r["summary"] and src["sample_lines"][1] == src["sample_lines"][0]+len(r["samples"])-1, "cat57 remaining summary")
        aggregate2.update(counts)
        add(rest_pin,"rows",i,r,src,"PLAYER_CATALOGUE_FAMILY_CONTEXT",r["name"],[])
    require(all(rest["summary"][k] == v for k,v in aggregate2.items())
            and all(rest["category_summary"][k] == aggregate[k]+aggregate2[k] for k in aggregate), "cat57 complete numeric totals")
    cross2 = [[a,la,b,lb] for i,(a,la,ka) in enumerate(all_keys) for b,lb,kb in all_keys[i+1:] if a != b and ka == kb]
    stage2 = [[a,la,lb] for i,(a,la,ka) in enumerate(all_keys) for b,lb,kb in all_keys[i+1:] if a == b and ka[0] != kb[0] and ka[1:] == kb[1:]]
    require(cross2 == rest["cross_label"] and len(cross2) == rest["category_summary"]["cross_label_equal_positions"]
            and stage2 == rest["cross_rebirth"] and len(stage2) == rest["category_summary"]["cross_rebirth_equal_positions"], "cat57 complete cross comparisons")
    require(rest["summary"]["official_closures"] == rest["category_summary"]["official_closures"] == 0
            and rest["category_summary"]["cn_compiled_positions"] == sum(len(r["cn_compiled_positions"]) for r in wing["rows"]+rest["rows"])
            and rest["category_summary"]["tw_compiled_positions"] == sum(len(r["tw_compiled_positions"]) for r in wing["rows"]+rest["rows"]), "cat57 no official closure")
    insect_pin = ("TW-catalogue-58-insect-family.json", "9bfcc0b7efce43523ee8f2ffaa12da464b4dd238")
    insect = load(PREFIX + insect_pin[0], insect_pin[1], read)
    no_promotion(insect)
    require(insect["pins"]["master"] == MASTER and insect["family_index"]["indexed_pages"] == insect["family_index"]["covered_pages"] == 6
            and insect["family_index"]["page_coverage_complete"], "cat58 coverage")
    sources = {x["id"]:x for x in insect["sources"]}
    require([r["web_id"] for r in insect["rows"]] == [416,417,418,419,426,427], "cat58 exact pages")
    totals = Counter()
    insects = []
    for i,r in enumerate(insect["rows"]):
        src = sources[r["source_id"]]
        require(src["date"] is None and src["access"] == "DIRECT_WEB_TEXT_READ" and src["page_sample_coverage_complete"]
                and sum(r["reported_element_points"]) == 10 and r["reported_capacity"] == 7
                and r["master_exact_label_matches"] == len(r["candidate_comparisons"]) == 1, "cat58 source scope")
        c = r["candidate_comparisons"][0]
        require(c["template_id"] == [1178,1179,1180,1181,1185,1184][i] and c["master_name"] == r["name"]
                and c["master_blob"] == MASTER and c["conditional_blob"] == insect["pins"]["conditional"]
                and c["element_agreement"] and c["counts_are_probabilities"] is False
                and c["capacity_agreement"] == (i in (2,3)) == (c["master_capacity"] == 7)
                and c["master_positive_skill_slots"] == len(c["master_skill_ids"]) == (3 if i<4 else 2)
                and c["reported_skill_count"] == len(r["reported_initial_skills"]) == 3, "cat58 candidate conflicts")
        tally = Counter()
        for offsets in product(range(-2,3),repeat=4):
            for a in range(11):
                for b in range(11-a):
                    for d in range(11-a-b):
                        v,s,t,q = [(x+y+z)*c["initnum"] for x,y,z in zip(c["base"],offsets,(a,b,d,10-a-b-d))]
                        hp = unpack("<f",pack("<f",(4*v+s+t+q)*.01))[0]
                        tally[(int(hp),int(s*.01+t*.01*.1+v*.01*.1+q*.01*.05),
                               int(t*.01+s*.01*.1+v*.01*.1+q*.01*.05),int(q*.01))] += 1
        require(sum(tally.values()) == c["compositions"] == 178750 and len(tally) == c["distinct_panels"]
                and [[min(p[k] for p in tally),max(p[k] for p in tally)] for k in range(4)] == c["bounds"], "cat58 conditional replay")
        for k,n,pin in (("cn_compiled_positions",2,"cn_album"),("tw_compiled_positions",3,"tw_album")):
            require(len(r[k]) == n and all(v["blob"] == insect["pins"][pin] and re.fullmatch("[0-9a-f]{64}",v["row_sha256"]) for v in r[k]), "cat58 carrier pointer")
        bb,gb = r["reported_birth_bounds"],r["reported_growth_bounds"]
        require((bb is not None,gb is not None) == (r["birth_summary_available"],r["growth_summary_available"])
                and (bb is None) == (gb is None) == (i>=4), "cat58 blank ranges")
        seen_samples = {}
        counts = Counter()
        for j,w in enumerate(r["samples"]):
            require(w["line"] == src["sample_lines"][0]+j, "cat58 sample position")
            key = (w["rebirth"],w["level"],*w["panel"],*w["reported_growth"],w["reported_total"])
            require(w["exact_duplicate_of_line"] == seen_samples.get(key), "cat58 duplicate")
            seen_samples.setdefault(key,w["line"])
            insects.append((r["name"],w["line"],key))
            eligible = w["rebirth"] == 0 and w["level"] == 1
            zero = not any(w["reported_growth"])
            birth = [not lo<=v<=hi for v,(lo,hi) in zip(w["panel"],bb)] if eligible and bb is not None else None
            growth = [not cents(lo)<=cents(v)<=cents(hi) for v,(lo,hi) in zip(w["reported_growth"],gb)] if eligible and not zero and gb is not None else None
            delta = sum(cents(x) for x in w["reported_growth"][1:])-cents(w["reported_total"])
            match = tally[tuple(w["panel"])] if eligible else None
            require((birth,growth,zero,delta,match) == (w["birth_outside_fields"],w["growth_outside_rounded_fields"],w["zero_growth_unqualified"],w["total_delta_hundredths"],w["conditional_matches"]), "cat58 numeric replay")
            counts["reported_rows"] += 1
            counts["zero_rebirth_level1_rows"] += eligible
            counts["non_level1_rows"] += w["level"] != 1
            counts["zero_growth_rows"] += zero
            counts["birth_conflict_rows"] += bool(birth and any(birth))
            counts["growth_conflict_rows"] += bool(growth and any(growth))
            counts["printed_total_differences"] += delta != 0
            counts["joint_matches"] += match is not None and match>0
            counts["joint_exclusions"] += match == 0
        counts["distinct_tuples"] = len(seen_samples)
        require(dict(counts) == r["summary"] and src["sample_lines"][1] == src["sample_lines"][0]+len(r["samples"])-1, "cat58 sample summary")
        totals.update(counts)
        add(insect_pin,"rows",i,r,src,"PLAYER_CATALOGUE_FAMILY_CONTEXT",r["name"],[{k:c[k] for k in ("template_id","row_sha256","master_blob","role")}])
    cross58 = [[a,la,b,lb] for i,(a,la,ka) in enumerate(insects) for b,lb,kb in insects[i+1:] if a!=b and ka==kb]
    require(all(insect["summary"][k] == v for k,v in totals.items())
            and insect["summary"]["capacity_conflicts"] == sum(not r["candidate_comparisons"][0]["capacity_agreement"] for r in insect["rows"])
            and insect["summary"]["skill_count_conflicts"] == sum(r["candidate_comparisons"][0]["master_positive_skill_slots"] != 3 for r in insect["rows"])
            and cross58 == insect["cross_label"] and len(cross58) == insect["summary"]["cross_label_equal_positions"]
            and insect["summary"]["official_closures"] == 0, "cat58 aggregate")
    monaca_pin = ("TW-catalogue-55-monaca-family.json", "6b3e8d238b91bd2b638efa7a82a264de219ca763")
    monaca = load(PREFIX + monaca_pin[0], monaca_pin[1], read)
    no_promotion(monaca)
    require(monaca["pins"]["master"] == MASTER and monaca["family_index"]["indexed_pages"] == monaca["family_index"]["covered_pages"] == 12
            and monaca["family_index"]["page_coverage_complete"], "cat55 scope")
    require([r["web_id"] for r in monaca["rows"]] == [337,338,343,344,383,384,511,512,567,568,569,570], "cat55 exact pages")
    sources = {x["id"]:x for x in monaca["sources"]}
    totals = Counter()
    for i,r in enumerate(monaca["rows"]):
        src = sources[r["source_id"]]
        require(src["access"] == "DIRECT_WEB_TEXT_READ" and src["date"] is None and src["page_sample_coverage_complete"]
                and sum(r["reported_element_points"]) == 10 and r["reported_initial_skills"] == ["攻擊","防禦"], "cat55 source")
        cs = r["candidate_comparisons"]
        require([c["template_id"] for c in cs] == [[1066],[1065],[1067],[1068],[121,995],[122],[],[],[],[],[],[]][i]
                and r["master_exact_label_matches"] == len(cs), "cat55 ambiguous/missing candidates")
        tallies = []
        for c in cs:
            require(c["master_blob"] == MASTER and c["conditional_blob"] == monaca["pins"]["conditional"]
                    and c["counts_are_probabilities"] is False and c["master_positive_skill_slots"] == 2
                    and c["element_agreement"] == (c["template_id"] != 995)
                    and c["capacity_agreement"] == (None if r["reported_capacity"] is None else r["reported_capacity"] == c["master_capacity"]), "cat55 candidate qualification")
            tally = Counter()
            for offsets in product(range(-2,3),repeat=4):
                for a in range(11):
                    for b in range(11-a):
                        for d in range(11-a-b):
                            v,s,t,q = [(x+y+z)*c["initnum"] for x,y,z in zip(c["base"],offsets,(a,b,d,10-a-b-d))]
                            hp = unpack("<f",pack("<f",(4*v+s+t+q)*.01))[0]
                            tally[(int(hp),int(s*.01+t*.01*.1+v*.01*.1+q*.01*.05),
                                   int(t*.01+s*.01*.1+v*.01*.1+q*.01*.05),int(q*.01))] += 1
            require(sum(tally.values()) == c["compositions"] == 178750 and len(tally) == c["distinct_panels"]
                    and [[min(p[k] for p in tally),max(p[k] for p in tally)] for k in range(4)] == c["bounds"], "cat55 conditional replay")
            tallies.append(tally)
        for k,n,pin in (("cn_compiled_positions",2,"cn_album"),("tw_compiled_positions",[4,4,4,4,5,4,1,1,0,0,0,0][i],"tw_album")):
            require(len(r[k]) == n and all(v["blob"] == monaca["pins"][pin] and re.fullmatch("[0-9a-f]{64}",v["row_sha256"]) for v in r[k]), "cat55 carrier")
        bb,gb = r["reported_birth_bounds"],r["reported_growth_bounds"]
        require((bb is None) == (gb is None) == (2<=i<=5), "cat55 blank ranges")
        require((not r["samples"]) == (src["sample_lines"] is None) == (1<=i<=5), "cat55 empty samples")
        if i>=6:
            require(r["reported_acquisition_context"]["coordinates"] == ([311,416] if i<8 else [415,249]), "cat55 encounter coordinates")
        seen_samples = {}
        counts = Counter({k:0 for k in r["summary"]})
        for j,w in enumerate(r["samples"]):
            require(w["line"] == 77+j, "cat55 line")
            key = (w["rebirth"],w["level"],*w["panel"],*w["reported_growth"],w["reported_total"])
            require(w["exact_duplicate_of_line"] == seen_samples.get(key), "cat55 duplicate")
            seen_samples.setdefault(key,w["line"])
            eligible = w["rebirth"] == 0 and w["level"] == 1
            zero = not any(w["reported_growth"])
            birth = [not lo<=v<=hi for v,(lo,hi) in zip(w["panel"],bb)] if eligible and bb is not None else None
            growth = [not cents(lo)<=cents(v)<=cents(hi) for v,(lo,hi) in zip(w["reported_growth"],gb)] if eligible and not zero and gb is not None else None
            delta = sum(cents(x) for x in w["reported_growth"][1:])-cents(w["reported_total"])
            match = [t[tuple(w["panel"])] for t in tallies] if eligible and tallies else None
            require((birth,growth,zero,delta,match) == (w["birth_outside_fields"],w["growth_outside_rounded_fields"],w["zero_growth_unqualified"],w["total_delta_hundredths"],w["conditional_matches_by_candidate"]), "cat55 sample replay")
            counts["reported_rows"] += 1
            counts["zero_rebirth_level1_rows"] += eligible
            counts["zero_growth_rows"] += zero
            counts["birth_conflict_rows"] += bool(birth and any(birth))
            counts["growth_conflict_rows"] += bool(growth and any(growth))
            counts["printed_total_differences"] += delta != 0
            counts["joint_matches"] += match is not None and any(match)
            counts["joint_exclusions"] += match is not None and not any(match)
        counts["distinct_tuples"] = len(seen_samples)
        require(dict(counts) == r["summary"] and (src["sample_lines"] is None or src["sample_lines"] == [77,76+len(r["samples"])]), "cat55 totals")
        totals.update(counts)
        add(monaca_pin,"rows",i,r,src,"PLAYER_CATALOGUE_FAMILY_CONTEXT",r["name"],[{k:c[k] for k in ("template_id","row_sha256","master_blob","role")} for c in cs])
    def numeric_key55(w):
        return (w["rebirth"],w["level"],*w["panel"],*w["reported_growth"],w["reported_total"])
    prior55 = [(v,load(v["path"],v["blob"],read)) for v in monaca["prior_comparison_scope"]]
    cross55 = [{"name":r["name"],"line":w["line"],"prior_path":v["path"],"prior_blob":v["blob"],"prior_name":rr["name"],"prior_line":ww["line"]}
               for r in monaca["rows"] for w in r["samples"] for v,old in prior55 for rr in old["rows"] for ww in rr["samples"]
               if r["name"] != rr["name"] and numeric_key55(w) == numeric_key55(ww)]
    require(all(monaca["summary"][k] == v for k,v in totals.items())
            and monaca["summary"]["no_samples"] == 5 and monaca["summary"]["blank_ranges"] == 4
            and monaca["summary"]["matched_names"] == 6 and monaca["summary"]["master_candidates"] == 7
            and monaca["summary"]["cn_compiled_positions"] == sum(len(r["cn_compiled_positions"]) for r in monaca["rows"])
            and monaca["summary"]["tw_compiled_positions"] == sum(len(r["tw_compiled_positions"]) for r in monaca["rows"])
            and cross55 == monaca["cross_prior_equal_positions"] and len(cross55) == monaca["summary"]["cross_prior_equal_positions"]
            and monaca["summary"]["official_closures"] == 0, "cat55 aggregate")
    snake_pin = ("TW-catalogue-51-duanwu-family.json", "deddcedd0dfffac8d170d195b3fb4cbde3bffbe0")
    snake = load(PREFIX + snake_pin[0], snake_pin[1], read)
    no_promotion(snake)
    require(snake["pins"]["master"] == MASTER and snake["family_index"]["indexed_pages"] == snake["family_index"]["covered_pages"] == 6
            and snake["family_index"]["page_coverage_complete"], "cat51 coverage")
    require([r["web_id"] for r in snake["rows"]] == [233,234,235,236,484,485], "cat51 exact pages")
    sources = {x["id"]:x for x in snake["sources"]}
    totals51 = Counter()
    for i,r in enumerate(snake["rows"]):
        src = sources[r["source_id"]]
        require(src["access"] == "DIRECT_WEB_TEXT_READ" and src["date"] is None and src["page_sample_coverage_complete"]
                and sum(r["reported_element_points"]) == 10 and r["reported_capacity"] == (6 if i<4 else None)
                and r["reported_initial_skills"] == (["攻擊","防禦","虛弱"] if i<4 else ["攻擊","防禦"])
                and r["reported_learnable_skills"] == (["嗜血"] if i<4 else None), "cat51 source scope")
        cs = r["candidate_comparisons"]
        require(r["master_exact_label_matches"] == len(cs) == int(i<4), "cat51 missing master")
        tally = Counter()
        for c in cs:
            require(c["template_id"] == 957+i and c["master_name"] == r["name"] and c["master_blob"] == MASTER
                    and c["conditional_blob"] == snake["pins"]["conditional"] and c["counts_are_probabilities"] is False
                    and c["element_agreement"] and c["capacity_agreement"] and c["master_skill_ids"] == [1,2,503], "cat51 candidate")
            for offsets in product(range(-2,3),repeat=4):
                for a in range(11):
                    for b in range(11-a):
                        for d in range(11-a-b):
                            v,s,t,q = [(x+y+z)*c["initnum"] for x,y,z in zip(c["base"],offsets,(a,b,d,10-a-b-d))]
                            hp = unpack("<f",pack("<f",(4*v+s+t+q)*.01))[0]
                            tally[(int(hp),int(s*.01+t*.01*.1+v*.01*.1+q*.01*.05),
                                   int(t*.01+s*.01*.1+v*.01*.1+q*.01*.05),int(q*.01))] += 1
            require(sum(tally.values()) == c["compositions"] == 178750 and len(tally) == c["distinct_panels"]
                    and [[min(p[k] for p in tally),max(p[k] for p in tally)] for k in range(4)] == c["bounds"], "cat51 conditional replay")
        for k,n,pin in (("cn_compiled_positions",2,"cn_album"),("tw_compiled_positions",4 if i<4 else 2,"tw_album")):
            require(len(r[k]) == n and all(v["blob"] == snake["pins"][pin] and re.fullmatch("[0-9a-f]{64}",v["row_sha256"]) for v in r[k]), "cat51 carrier")
        seen51 = {}
        counts = Counter({k:0 for k in r["summary"]})
        for j,w in enumerate(r["samples"]):
            require(w["line"] == 71+j and w["level"] == 1, "cat51 sample position")
            key = numeric_key55(w)
            require(w["exact_duplicate_of_line"] == seen51.get(key), "cat51 duplicate")
            seen51.setdefault(key,w["line"])
            eligible = w["rebirth"] == 0
            zero = not any(w["reported_growth"])
            birth = [not lo<=v<=hi for v,(lo,hi) in zip(w["panel"],r["reported_birth_bounds"])] if eligible else None
            growth = [not cents(lo)<=cents(v)<=cents(hi) for v,(lo,hi) in zip(w["reported_growth"],r["reported_growth_bounds"])] if eligible and not zero else None
            delta = sum(cents(x) for x in w["reported_growth"][1:])-cents(w["reported_total"])
            match = tally[tuple(w["panel"])] if eligible and cs else None
            require((birth,growth,zero,delta,match) == (w["birth_outside_fields"],w["growth_outside_rounded_fields"],w["zero_growth_unqualified"],w["total_delta_hundredths"],w["conditional_matches"]), "cat51 sample replay")
            counts["reported_rows"] += 1
            counts["zero_rebirth_level1_rows"] += eligible
            counts["zero_growth_rows"] += zero
            counts["birth_conflict_rows"] += bool(birth and any(birth))
            counts["growth_conflict_rows"] += bool(growth and any(growth))
            counts["printed_total_differences"] += delta != 0
            counts["joint_matches"] += match is not None and match>0
            counts["joint_exclusions"] += match == 0
        counts["distinct_tuples"] = len(seen51)
        require(dict(counts) == r["summary"] and src["sample_lines"] == [71,70+len(r["samples"])], "cat51 totals")
        totals51.update(counts)
        add(snake_pin,"rows",i,r,src,"PLAYER_CATALOGUE_FAMILY_CONTEXT",r["name"],[{k:c[k] for k in ("template_id","row_sha256","master_blob","role")} for c in cs])
    cross51 = [[a["name"],w["line"],b["name"],v["line"]] for i,a in enumerate(snake["rows"]) for b in snake["rows"][i+1:]
               for w in a["samples"] for v in b["samples"] if numeric_key55(w) == numeric_key55(v)]
    prior51 = [(v,load(v["path"],v["blob"],read)) for v in snake["prior_comparison_scope"]]
    cross_prior51 = [{"name":r["name"],"line":w["line"],"prior_path":v["path"],"prior_blob":v["blob"],"prior_name":rr["name"],"prior_line":ww["line"]}
                    for r in snake["rows"] for w in r["samples"] for v,old in prior51 for rr in old["rows"] for ww in rr["samples"]
                    if r["name"] != rr["name"] and numeric_key55(w) == numeric_key55(ww)]
    require(all(snake["summary"][k] == v for k,v in totals51.items()) and totals51["reported_rows"] == 99
            and snake["summary"]["master_candidates"] == 4 and snake["summary"]["unknown_capacity"] == 2
            and snake["summary"]["cn_compiled_positions"] == sum(len(r["cn_compiled_positions"]) for r in snake["rows"])
            and snake["summary"]["tw_compiled_positions"] == sum(len(r["tw_compiled_positions"]) for r in snake["rows"])
            and cross51 == snake["cross_label"] and len(cross51) == snake["summary"]["cross_label_equal_positions"]
            and cross_prior51 == snake["cross_prior_equal_positions"] and len(cross_prior51) == snake["summary"]["cross_prior_equal_positions"]
            and snake["summary"]["official_closures"] == 0, "cat51 aggregate")
    beast_pin = ("TW-catalogue-47-fire-earth.json", "a81e57df604216fe41645310ddf3bc8f802a5880")
    beast = load(PREFIX + beast_pin[0], beast_pin[1], read)
    no_promotion(beast)
    require(beast["pins"]["master"] == MASTER and beast["family_index"]["indexed_pages"] == 5
            and beast["family_index"]["covered_pages"] == 2 and not beast["family_index"]["page_coverage_complete"]
            and beast["family_index"]["remaining_web_ids"] == [250,251,306], "cat47 partial scope")
    require([r["web_id"] for r in beast["rows"]] == [245,246], "cat47 exact pages")
    def verify_elemental_beast_pair(batch, batch_pin, template_ids, lions=False, lizards=False, scorpions=False, gp=False, holy=False, crowned=False, cetaceans=False, horses=False, monkeys=False, chickens=False, dogs=False, pigs=False, rats=False, dragons=False, wolves=False, sirius=False, finalwolves=False, special44=False, special44c=False, special44d=False, special44e=False, special44f=False, sea29=False, sea29b=False):
        require(sum((lions,lizards,scorpions,gp,holy,crowned,cetaceans,horses,monkeys,chickens,dogs,pigs,rats,dragons,wolves,sirius,finalwolves,special44,special44c,special44d,special44e,special44f,sea29,sea29b)) <= 1, "exclusive family modes")
        sources = {x["id"]:x for x in batch["sources"]}
        totals47 = Counter()
        for i,r in enumerate(batch["rows"]):
            src = sources[r["source_id"]]
            require(src["access"] == "DIRECT_WEB_TEXT_READ" and src["date"] is None and src["page_sample_coverage_complete"]
                    and sum(r["reported_element_points"]) == 10 and len(r["reported_initial_skills"]) == (4 if dragons and i==0 else (2 if holy or crowned or horses or chickens or dogs or pigs or rats or (gp and i==1) or (cetaceans and i==2) or (finalwolves and i<2) or (special44 and i>0) or (special44c and i==0) or (special44e and i<2) or (special44f and i<2) or sea29 or sea29b else 3)), "family source")
            if lions:
                require(r["reported_capacity"] == (None if i==2 else 7)
                        and r["reported_initial_skills"] == ["攻擊","防禦","獅吼" if i<4 else "狂獅怒吼"]
                        and r["reported_acquisition_context"]["kind"] == ("PACK_AND_LOTTERY_REPORTED" if i<4 else "MALL_PACK_AND_POINTS_REPORTED")
                        and r["reported_habitat"] is None, "lion source scope")
            elif lizards:
                require(r["reported_capacity"] == 6 and r["reported_initial_skills"] == ["攻擊","防禦","怯戰"]
                        and r["reported_acquisition_context"] == {"kind":"PACK_AND_LOTTERY_REPORTED","pack":"元氣Ｑ寵包",
                        "discontinued":["時來運轉轉轉樂","夏季轉轉樂","歡慶週年轉轉樂","稀奇古怪箱包"]}
                        and r["reported_habitat"] is None, "dragon lizard source scope")
            elif scorpions:
                require(r["reported_capacity"] == 7 and r["reported_initial_skills"] == ["攻擊","防禦","劇毒深入"]
                        and r["reported_acquisition_context"] == {"kind":"PACK_REPORTED","pack":"天蠍座好運包","discontinued":True,"era_claim":"EARLY_WAEI_PERIOD_UNDATED"}
                        and r["reported_habitat"] is None, "scorpion source scope")
            elif gp:
                require(r["reported_capacity"] == [7,6,6][i] and r["reported_initial_skills"] == [["攻擊","防禦","落馬術"],["攻擊","防禦"],["攻擊","防禦","沉默"]][i]
                        and r["reported_acquisition_context"] == {"kind":"PACK_REPORTED","packs":[["老鼠盒子包"],["老鼠盒子包","藍藍福袋包（絕版）"],["蒙奇的桃子包"]][i]}
                        and r["reported_habitat"] is None and bool(r["reported_riding_context"]) == (i==0), "GP source scope")
            elif holy:
                require(r["reported_capacity"] == 6 and r["reported_initial_skills"] == ["攻擊","防禦"] and r["reported_habitat"] is None
                        and r["reported_acquisition_context"] == ({"kind":"QUEST_REWARD_REPORTED","quest":"雷爾任務"} if i==0 else
                        {"kind":"LOTTERY_AND_POINTS_REPORTED","discontinued":["時來運轉轉轉樂","商城積分兌換","夏季轉轉樂","歡慶週年轉轉樂"]}), "holy dragon source scope")
            elif crowned:
                require(r["reported_capacity"] == 5 and r["reported_initial_skills"] == ["攻擊","防禦"]
                        and r["reported_habitat"] == {"level":1,"location":["拉多拉的大洞窟八樓","柯爾克的大坑道７Ｆ"][i],"required_item":["JBA證明","SBC證明"][i]}
                        and r["reported_acquisition_context"] == {"kind":"CONDITIONAL_ENCOUNTER_REPORTED","capture_verified":False}, "crowned dragon encounter scope")
            elif cetaceans:
                skill = ["元氣","元氣",None,"湧泉","炙烈","凰嵐","自然","調和"][i]
                packs = ["元氣海豚包(絕版)","元氣海豚包(絕版)","勇者大亂鬥活動取得",
                         "夏季轉轉樂、歡慶週年轉轉樂(絕版)、迷失之海衝浪包(絕版)",
                         "夏季轉轉樂、歡慶週年轉轉樂(絕版)、夏日衝浪包(絕版)",
                         "夏季轉轉樂、歡慶週年轉轉樂(絕版)、夏日衝浪包(絕版)",
                         "夏季轉轉樂、歡慶週年轉轉樂(絕版)、迷失之海衝浪包(絕版)",
                         "歡慶週年轉轉樂、夏日衝浪包(絕版)"]
                require(r["reported_capacity"] == [5,5,None,6,6,6,6,6][i]
                        and r["reported_initial_skills"] == ["攻擊","防禦"] + ([skill] if skill else [])
                        and r["reported_habitat"] is None
                        and r["reported_acquisition_context"] == {"kind":"EVENT_REWARD_REPORTED" if i==2 else "PACK_OR_LOTTERY_REPORTED","literal":packs[i]}, "cetacean source scope")
            elif sea29b:
                require(r["reported_capacity"] == [4,None,None,5,None,None][i] and r["reported_initial_skills"] == ["攻擊","防禦"]
                        and r["reported_habitat"] is None and r["reported_acquisition_context"] == {"kind":"PACK_REPORTED" if i in (0,3,4) else "EVENT_REWARD_REPORTED","literal":"迷失之海衝浪包(絕版)" if i in (0,3,4) else "勇者大亂鬥活動取得" if i==2 else "2012勇者大亂鬥活動取得"}, "sea29 second fields")
                require((r["reported_birth_bounds"] is None) == (i in (1,2,5)) and (r["reported_growth_bounds"] is None) == (i in (1,2,5)), "sea29 second blank ranges")
            elif sea29:
                require(r["reported_capacity"] == [5,7,4][i] and r["reported_initial_skills"] == ["攻擊","防禦"]
                        and r["reported_habitat"] == ({"level":1,"location":"水蒼洞窟","floor":6,"coordinates":[11,29]} if i==0 else None), "sea29 fields")
                require(r["reported_acquisition_context"]["kind"] == ("HABITAT_AND_PACK_REPORTED" if i==0 else "PACK_REPORTED"), "sea29 acquisition")
            elif special44f:
                require(r["reported_capacity"] == [7,7,7,7,None,4,None,None][i]
                        and r["reported_initial_skills"] == ["攻擊","防禦"] + ([] if i<2 else ["刺皮一擊" if i<4 else "幻化" if i<6 else "挑釁"])
                        and r["reported_habitat"] is None, "special44 final fields")
                require(r["reported_acquisition_context"]["kind"] == ("LOTTERY_REPORTED" if i<2 else "PACK_POINTS_OR_LOTTERY_REPORTED" if i<4 else "PACK_REPORTED"), "special44 final acquisition")
            elif special44e:
                require(r["reported_capacity"] == [6,6,7,7][i] and r["reported_initial_skills"] == ["攻擊","防禦"] + ([] if i<2 else ["進化"])
                        and r["reported_habitat"] is None and r["reported_acquisition_context"] == ({"kind":"QUEST_REWARD_REPORTED","quest":"勇闖怪物島II"} if i<2 else {"kind":"POINTS_OR_LOTTERY_REPORTED","routes":["時來運轉轉轉樂(絕版)","商城積分兌換(絕版)","夏季轉轉樂(絕版)","歡慶週年轉轉樂(絕版)"]}), "special44 fifth source")
            elif special44d:
                require(r["reported_capacity"] == [6,6,7,7][i] and r["reported_initial_skills"] == ["攻擊","防禦","憾甲一擊" if i<2 else "蠱惑"]
                        and r["reported_habitat"] is None and r["reported_acquisition_context"] == {"kind":"PACK_REPORTED" if i<2 else "POINTS_REPORTED","literal":["商城奈坎特盒子包","商城奈宇羅盒子包","商城積分兌換(絕版)","商城積分兌換(絕版)"][i]}, "special44 fourth source")
            elif special44c:
                require(r["reported_capacity"] == [5,7,7,7][i] and r["reported_initial_skills"] == ["攻擊","防禦"] + ([] if i==0 else ["難得糊塗" if i==1 else "逆轉"])
                        and r["reported_habitat"] is None and r["reported_acquisition_context"]["kind"] == "PACK_POINTS_OR_LOTTERY_REPORTED", "special44 third source")
            elif special44:
                require(r["reported_capacity"] == 6 and r["reported_initial_skills"] == ["攻擊","防禦"] + (["疾速攻擊"] if i==0 else [])
                        and r["reported_habitat"] is None and r["reported_acquisition_context"] == {"kind":"POINTS_OR_LOTTERY_REPORTED","discontinued":["商城積分兌換"] + (["時來運轉轉轉樂"] if i>0 else []) + ["夏季轉轉樂","歡慶週年轉轉樂"]}, "special44 source")
            elif finalwolves:
                require(r["reported_capacity"] == 5 and r["reported_initial_skills"] == ["攻擊","防禦"] + (["爆裂攻擊"] if i==2 else []), "final wolf source")
                require(r["reported_habitat"] == ({"level":1,"location":"夢幻洞穴","coordinates":[[28,12],[13,23]][i],"time":["夜晚","白天"][i],"required_item":"銀斧頭"} if i<2 else None), "final wolf encounter boundary")
                require(r["reported_acquisition_context"] == ({"kind":"CONDITIONAL_ENCOUNTER_REPORTED","capture_verified":False} if i<2 else {"kind":"PACK_AND_LOTTERY_REPORTED","pack":"座狼騎士禮盒包","discontinued":["時來運轉轉轉樂","夏季轉轉樂","歡慶週年轉轉樂","天狼星許願包","天狼星好運包"]}), "final wolf acquisition")
            elif sirius:
                require(r["reported_capacity"] == [7,4,6][i] and r["reported_initial_skills"] == ["攻擊","防禦","爆裂攻擊"]
                        and r["reported_habitat"] is None and r["reported_acquisition_context"] == {"kind":"PACK_AND_LOTTERY_REPORTED","discontinued":["時來運轉轉轉樂","夏季轉轉樂","歡慶週年轉轉樂","天狼星許願包","天狼星好運包"]}, "sirius source")
            elif wolves:
                require(r["reported_capacity"] == 4 and r["reported_initial_skills"] == ["攻擊","防禦","暗月變身"] and r["reported_habitat"] is None and r["reported_acquisition_context"]["kind"] == "EVENT_POINTS_LOTTERY_OR_QUEST_REPORTED", "wolf source")
            elif dragons:
                require(r["reported_capacity"] == 6 and r["reported_initial_skills"] == ["攻擊","防禦"] + [["龍吻-火","龍吻-風"],["龍吻-風"],["龍吻-地"],["龍吻-水"],["龍吻-火"]][i]
                        and r["reported_habitat"] is None and r["reported_acquisition_context"] == {"kind":"PACK_POINTS_OR_LOTTERY_REPORTED","source":"商城積分兌換" if i==0 else "龍蛋包(絕版)","lotteries":["歡慶週年轉轉樂(絕版)","夏季轉轉樂"]}, "dragon-year source")
            elif rats:
                require(r["reported_capacity"] == 6 and r["reported_initial_skills"] == ["攻擊","防禦"]
                        and r["reported_habitat"] is None and r["reported_acquisition_context"] == {"kind":"QUEST_REWARD_REPORTED","event_year":2011,"event":"暑假","discontinued":True}
                        and r["reported_shop_multiplier_context"] == (None if i==1 else 8)
                        and r["shop_multiplier_label_conflict"] == ("米亞多" if i==1 else None), "rat-year source")
            elif pigs:
                require(r["reported_capacity"] == 7 and r["reported_initial_skills"] == ["攻擊","防禦"]
                        and r["reported_habitat"] is None and r["reported_acquisition_context"] == {"kind":"QUEST_REWARD_REPORTED","event_year":2011,"event":"暑假","discontinued":True}
                        and r["reported_shop_multiplier_context"] == 8, "pig-year source")
            elif dogs:
                require(r["reported_capacity"] == 7 and r["reported_initial_skills"] == ["攻擊","防禦"]
                        and r["reported_habitat"] is None and r["reported_acquisition_context"] == {"kind":"LOTTERY_REPORTED","event":"時來運轉轉轉樂","discontinued":True}
                        and r["reported_learnable_skills"] == (["挑釁反擊"] if i==0 else None), "dog-year source")
            elif chickens:
                require(r["reported_capacity"] == 6 and r["reported_initial_skills"] == ["攻擊","防禦"]
                        and r["reported_habitat"] is None and r["reported_acquisition_context"] == {"kind":"QUEST_REWARD_REPORTED","event_year":2011,"event":"聖誕節","discontinued":True}, "chicken-year source")
            elif monkeys:
                require(r["reported_capacity"] == 6 and r["reported_initial_skills"] == ["攻擊","防禦","破除沉默"]
                        and r["reported_habitat"] is None and r["reported_acquisition_context"] == {"kind":"QUEST_REWARD_REPORTED","quest":"勇闖怪物島II"}, "monkey-year source")
            elif horses:
                require(r["reported_capacity"] == 7 and r["reported_initial_skills"] == ["攻擊","防禦"]
                        and r["reported_habitat"] is None and r["reported_acquisition_context"] == {"kind":"QUEST_REWARD_REPORTED","quest":"勇闖怪物島I"}, "horse-year source scope")
            else:
                require(r["reported_capacity"] == 6 and r["reported_acquisition_context"]["year"] == 2012, "cat47 source")
            cs = r["candidate_comparisons"]
            expected_count = int(template_ids[i] is not None)
            require(r["master_exact_label_matches"] == (0 if (gp and i==1) or (horses and r["web_id"]==227) or (sea29b and i==4) else expected_count)
                    and len(cs) == expected_count and (cetaceans or chickens or dogs or pigs or rats or dragons or sirius or special44d or special44e or special44f or expected_count == 1), "family candidate count")
            tally = Counter()
            for c in cs:
                require(c["template_id"] == template_ids[i] and c["master_name"] == ("魯比" if gp and i==1 else ("葛雷吉魯" if horses and r["web_id"]==227 else "奧特普" if sea29b and i==4 else r["name"])) and c["master_blob"] == MASTER
                        and c["conditional_blob"] == batch["pins"]["conditional"] and c["counts_are_probabilities"] is False
                        and c["element_agreement"] is (not ((wolves and r["web_id"] == 244) or (sea29 and i==1))) and c["master_capacity"] == ([4,5,5,5,4,6][i] if sea29b else [5,5,4][i] if sea29 else 6 if special44d else [4,7,7,7][i] if special44c else [7,7,5][i] if finalwolves else 4 if wolves else (5 if crowned or cetaceans else (6 if holy or lizards or monkeys or special44 or (gp and i>0) else 7))), "family candidate")
                if lions:
                    require(c["capacity_agreement"] is (None if i==2 else True)
                            and c["master_skill_ids"] == ([1,2] if i<4 else [1,2,636])
                            and c["master_client_join_status"] == ("TW85_NATIVE_SAME_GRAPHIC_NAME" if i<4 else "TW85_NATIVE_GRAPHIC_OTHER_NAME"), "lion candidate boundary")
                elif lizards:
                    require(c["capacity_agreement"] is True and c["master_skill_ids"] == [1,2]
                            and c["master_client_join_status"] == "NAME_ONLY_IN_TW85_GRID"
                            and not c["master_native_graphic_names"], "dragon lizard candidate boundary")
                elif scorpions:
                    require(c["capacity_agreement"] is True and c["master_skill_ids"] == [1,2]
                            and c["master_client_join_status"] == "TW85_NATIVE_SAME_GRAPHIC_NAME"
                            and c["master_native_graphic_names"] == {prog:r["name"] for prog in ("sa.exe","sb.exe","sc.exe","sd.exe")}, "scorpion candidate boundary")
                elif gp:
                    require(c["capacity_agreement"] is True and c["master_skill_ids"] == [[1,2,210],[1,2,541],[1,2,580]][i]
                            and c["master_client_join_status"] == "NAME_ONLY_IN_TW85_GRID" and not c["master_native_graphic_names"]
                            and c["role"] == ("EXPLICIT_SCRIPT_VARIANT_CANDIDATE_NOT_DEPLOYMENT" if i==1 else "EXACT_NAME_CONDITIONAL_NOT_DEPLOYMENT"), "GP candidate boundary")
                elif holy:
                    require(c["capacity_agreement"] is True and c["master_skill_ids"] == [1,2]
                            and c["master_client_join_status"] == ("TW85_NATIVE_SAME_GRAPHIC_NAME" if i==0 else "TW85_NATIVE_GRAPHIC_OTHER_NAME")
                            and c["master_native_graphic_names"] == {prog:(r["name"] if i==0 else "奧斯卡") for prog in ("sa.exe","sb.exe","sd.exe")}, "holy dragon graphic-name boundary")
                elif crowned:
                    require(c["capacity_agreement"] is True and c["master_skill_ids"] == [1,2]
                            and c["master_client_join_status"] == "TW85_NATIVE_SAME_GRAPHIC_NAME"
                            and c["master_native_graphic_names"] == {prog:r["name"] for prog in ("sa.exe","sb.exe","sc.exe","sd.exe")}, "crowned dragon native boundary")
                elif cetaceans:
                    require(c["capacity_agreement"] is (None if i==2 else True) and c["master_skill_ids"] == [1,2]
                            and c["master_client_join_status"] == "TW85_NATIVE_SAME_GRAPHIC_NAME"
                            and c["master_native_graphic_names"] == {prog:r["name"] for prog in ("sa.exe","sb.exe","sc.exe","sd.exe")}, "cetacean native boundary")
                elif sea29b:
                    require(c["capacity_agreement"] is (True if i in (0,3) else None) and c["master_skill_ids"] == [1,2]
                            and c["master_client_join_status"] == "TW85_NATIVE_SAME_GRAPHIC_NAME"
                            and c["master_native_graphic_names"] == {prog:c["master_name"] for prog in ("sa.exe","sb.exe","sc.exe","sd.exe")}
                            and c["role"] == ("EXPLICIT_SCRIPT_VARIANT_CANDIDATE_NOT_DEPLOYMENT" if i==4 else "EXACT_NAME_CONDITIONAL_NOT_DEPLOYMENT"), "sea29 second candidate boundary")
                elif sea29:
                    require(c["capacity_agreement"] is (i!=1) and c["master_skill_ids"] == [1,2]
                            and c["master_client_join_status"] == "TW85_NATIVE_SAME_GRAPHIC_NAME"
                            and c["master_native_graphic_names"] == {prog:r["name"] for prog in ("sa.exe","sb.exe","sc.exe","sd.exe")}, "sea29 candidate boundary")
                elif special44d:
                    require(c["capacity_agreement"] is True and c["master_skill_ids"] == [1,2,640]
                            and c["master_client_join_status"] == "TW85_NATIVE_GRAPHIC_OTHER_NAME"
                            and c["master_native_graphic_names"] == {prog:["奈宇羅","卡芙娜"][i] for prog in ("sa.exe","sb.exe","sd.exe")}, "special44 fourth candidate boundary")
                elif special44c:
                    require(c["capacity_agreement"] is (i!=0) and c["master_skill_ids"] == [[1,2],[1,2,627],[1,2,632],[1,2,632]][i]
                            and c["master_client_join_status"] == "TW85_NATIVE_SAME_GRAPHIC_NAME" and c["master_native_graphic_names"] == {prog:r["name"] for prog in ("sa.exe","sb.exe","sc.exe","sd.exe")}, "special44 third candidate")
                elif special44:
                    require(c["capacity_agreement"] is True and c["master_skill_ids"] == ([1,2,542] if i==0 else [1,2])
                            and c["master_client_join_status"] == "NAME_ONLY_IN_TW85_GRID" and not c["master_native_graphic_names"], "special44 candidate boundary")
                elif finalwolves:
                    require(c["capacity_agreement"] is (i==2) and c["master_skill_ids"] == [1,2]
                            and c["master_client_join_status"] == ("TW85_NATIVE_SAME_GRAPHIC_NAME" if i<2 else "TW85_NATIVE_GRAPHIC_OTHER_NAME")
                            and c["master_native_graphic_names"] == ({prog:r["name"] for prog in ("sa.exe","sb.exe","sc.exe","sd.exe")} if i<2 else {"sa.exe":"邦浦洛斯","sb.exe":"邦浦洛斯","sd.exe":"灰人龍"}), "final wolf candidate conflicts")
                elif wolves:
                    require(c["capacity_agreement"] is True and c["master_skill_ids"] == [1,2,600] and c["master_client_join_status"] == "NAME_ONLY_IN_TW85_GRID" and not c["master_native_graphic_names"], "wolf candidate boundary")
                elif monkeys:
                    require(c["capacity_agreement"] is True and c["master_skill_ids"] == [1,2,583]
                            and c["master_client_join_status"] == "TW85_NATIVE_SAME_GRAPHIC_NAME"
                            and c["master_native_graphic_names"] == {prog:r["name"] for prog in ("sa.exe","sb.exe","sc.exe","sd.exe")}, "monkey-year candidate")
                elif horses:
                    require(c["capacity_agreement"] is True and c["master_skill_ids"] == [1,2]
                            and c["master_client_join_status"] == "NAME_ONLY_IN_TW85_GRID" and not c["master_native_graphic_names"], "horse-year candidate boundary")
                else:
                    require(not c["capacity_agreement"] and c["master_skill_ids"] == [1,2], "cat47 conflict boundary")
                for offsets in product(range(-2,3),repeat=4):
                    for a in range(11):
                        for b in range(11-a):
                            for d in range(11-a-b):
                                v,s,t,q = [(x+y+z)*c["initnum"] for x,y,z in zip(c["base"],offsets,(a,b,d,10-a-b-d))]
                                hp = unpack("<f",pack("<f",(4*v+s+t+q)*.01))[0]
                                tally[(int(hp),int(s*.01+t*.01*.1+v*.01*.1+q*.01*.05),
                                       int(t*.01+s*.01*.1+v*.01*.1+q*.01*.05),int(q*.01))] += 1
                require(sum(tally.values()) == c["compositions"] == 178750 and len(tally) == c["distinct_panels"]
                        and [[min(p[k] for p in tally),max(p[k] for p in tally)] for k in range(4)] == c["bounds"], "cat47 replay")
            for k,n,pin in (("cn_compiled_positions",0 if dragons or (special44f and i>=2) else 2,"cn_album"),("tw_compiled_positions",(0 if special44f else [2,2,1,1][i] if special44e else [4,4,4,2,2,0,0,0][i] if cetaceans else (0 if pigs or rats or dragons or sirius else ([4,4,3][i] if finalwolves else 1 if dogs else (3 if holy or chickens or special44d or (lions and i>=4) else 4)))),"tw_album")):
                require(len(r[k]) == n and all(v["blob"] == batch["pins"][pin] and re.fullmatch("[0-9a-f]{64}",v["row_sha256"]) for v in r[k]), "cat47 carrier")
            start = [85,85,85,85,73,85][i] if sea29b else [86,85,85][i] if sea29 else 92 if special44f else [92,92,91,91][i] if special44e else 91 if special44d else [92,92,92,91][i] if special44c else [92,92,91][i] if special44 else (94 if r["web_id"] in (227,228) else 95) if horses else (77 if r["web_id"]==241 else 75) if wolves or sirius or finalwolves else (95 if i<2 else 94) if dragons else 95 if monkeys or pigs or rats else (94 if i==3 else 95) if chickens or dogs else (74 if cetaceans else ((72 if i<4 else 71) if lions else (68 if holy or crowned else (69 if gp else 70))))
            seen47 = {}
            counts = Counter({k:0 for k in r["summary"]})
            for j,w in enumerate(r["samples"]):
                require(w["line"] == start+j, "cat47 line")
                key = numeric_key55(w)
                require(w["exact_duplicate_of_line"] == seen47.get(key), "cat47 duplicate")
                seen47.setdefault(key,w["line"])
                eligible = w["rebirth"] == 0 and w["level"] == 1
                valid_panel = eligible and not (special44 and any(v<0 for v in w["panel"]))
                zero = not any(w["reported_growth"])
                birth = [not lo<=v<=hi for v,(lo,hi) in zip(w["panel"],r["reported_birth_bounds"])] if valid_panel and r["reported_birth_bounds"] is not None and not (monkeys and r["web_id"]==404) else None
                growth = [not cents(lo)<=cents(v)<=cents(hi) for v,(lo,hi) in zip(w["reported_growth"],r["reported_growth_bounds"])] if eligible and not zero and r["reported_growth_bounds"] is not None and not (monkeys and r["web_id"]==404) else None
                delta = sum(cents(x) for x in w["reported_growth"][1:])-cents(w["reported_total"])
                match = tally[tuple(w["panel"])] if valid_panel and cs else None
                require((birth,growth,zero,delta,match) == (w["birth_outside_fields"],w["growth_outside_rounded_fields"],w["zero_growth_unqualified"],w["total_delta_hundredths"],w["conditional_matches"]), "cat47 numeric replay")
                counts["reported_rows"] += 1
                counts["zero_rebirth_level1_rows"] += eligible
                counts["non_level1_rows"] += w["level"] != 1
                counts["zero_growth_rows"] += zero
                counts["birth_conflict_rows"] += bool(birth and any(birth))
                counts["growth_conflict_rows"] += bool(growth and any(growth))
                counts["printed_total_differences"] += delta != 0
                counts["joint_matches"] += match is not None and match>0
                counts["joint_exclusions"] += match == 0
            counts["distinct_tuples"] = len(seen47)
            require(dict(counts) == r["summary"] and src["sample_lines"] == ([start,start+len(r["samples"])-1] if r["samples"] or not (sea29 or sea29b) else None), "cat47 totals")
            totals47.update(counts)
            add(batch_pin,"rows",i,r,src,"PLAYER_CATALOGUE_FAMILY_CONTEXT",r["name"],[{k:c[k] for k in ("template_id","row_sha256","master_blob","role")} for c in cs])
        return totals47
    totals47 = verify_elemental_beast_pair(beast, beast_pin, [986,985])
    prior47 = [(v,load(v["path"],v["blob"],read)) for v in beast["prior_comparison_scope"]]
    cross47 = [{"name":r["name"],"line":w["line"],"prior_path":v["path"],"prior_blob":v["blob"],"prior_name":rr["name"],"prior_line":ww["line"]}
               for r in beast["rows"] for w in r["samples"] for v,old in prior47 for rr in old["rows"] for ww in rr["samples"]
               if r["name"] != rr["name"] and numeric_key55(w) == numeric_key55(ww)]
    require(all(beast["summary"][k] == v for k,v in totals47.items()) and totals47["reported_rows"] == 64
            and beast["summary"]["capacity_conflicts"] == beast["summary"]["skill_count_conflicts"] == 2
            and cross47 == beast["cross_prior_equal_positions"] and len(cross47) == beast["summary"]["cross_prior_equal_positions"]
            and beast["summary"]["official_closures"] == 0, "cat47 aggregate")
    neutral_pin = ("TW-catalogue-47-neutral-beast.json", "2bdbce0422d2c981a7c82fac2c033372fba1486f")
    neutral = load(PREFIX + neutral_pin[0], neutral_pin[1], read)
    no_promotion(neutral)
    require(neutral["pins"] == beast["pins"] and neutral["prior"]["blob"] == beast_pin[1]
            and neutral["prior"]["web_ids"] == [245,246] and neutral["family_index"]["covered_pages"] == 3
            and neutral["family_index"]["indexed_pages"] == 5 and not neutral["family_index"]["page_coverage_complete"]
            and neutral["family_index"]["remaining_web_ids"] == [250,251], "cat47 neutral partial scope")
    require(len(neutral["rows"]) == len(neutral["sources"]) == 1, "neutral page count")
    r,src = neutral["rows"][0],neutral["sources"][0]
    require(r["name"] == "雷帝斯洛" and r["web_id"] == 306 and src["sample_lines"] == [70,130]
            and src["page_sample_coverage_complete"] and src["access"] == "DIRECT_WEB_TEXT_READ" and src["date"] is None
            and r["reported_element_points"] is None and r["reported_element_description"] == "無屬性"
            and r["reported_capacity"] == 7 and len(r["reported_initial_skills"]) == 3, "neutral source boundaries")
    cs = r["candidate_comparisons"]
    require([c["template_id"] for c in cs] == [335,1060] and r["master_exact_label_matches"] == 2
            and [c["master_elements"] for c in cs] == [[100]*4,[0]*4], "neutral variants")
    tallies = []
    for c in cs:
        require(c["master_blob"] == MASTER and c["conditional_blob"] == neutral["pins"]["conditional"]
                and c["master_name"] == r["name"] and c["counts_are_probabilities"] is False
                and c["master_skill_ids"] == [1,2] and c["master_capacity"] == 7 and c["element_agreement"] is None, "neutral candidate")
        tally = Counter()
        for offsets in product(range(-2,3),repeat=4):
            for a in range(11):
                for b in range(11-a):
                    for d in range(11-a-b):
                        v,s,t,q = [(x+y+z)*c["initnum"] for x,y,z in zip(c["base"],offsets,(a,b,d,10-a-b-d))]
                        hp = unpack("<f",pack("<f",(4*v+s+t+q)*.01))[0]
                        tally[(int(hp),int(s*.01+t*.01*.1+v*.01*.1+q*.01*.05),
                               int(t*.01+s*.01*.1+v*.01*.1+q*.01*.05),int(q*.01))] += 1
        require(sum(tally.values()) == c["compositions"] == 178750 and len(tally) == c["distinct_panels"]
                and [[min(p[k] for p in tally),max(p[k] for p in tally)] for k in range(4)] == c["bounds"], "neutral replay")
        tallies.append(tally)
    require(tallies[0]==tallies[1], "numeric equality not variant identity")
    for k,n,pin in (("cn_compiled_positions",2,"cn_album"),("tw_compiled_positions",4,"tw_album")):
        require(len(r[k]) == n and all(v["blob"] == neutral["pins"][pin] and re.fullmatch("[0-9a-f]{64}",v["row_sha256"]) for v in r[k]), "neutral carrier")
    seen_neutral = {}
    counts = Counter({k:0 for k in r["summary"]})
    for j,w in enumerate(r["samples"]):
        require(w["line"] == 70+j, "neutral line")
        key = numeric_key55(w)
        require(w["exact_duplicate_of_line"] == seen_neutral.get(key), "neutral duplicate")
        seen_neutral.setdefault(key,w["line"])
        eligible = w["rebirth"] == 0 and w["level"] == 1
        zero = not any(w["reported_growth"])
        birth = [not lo<=v<=hi for v,(lo,hi) in zip(w["panel"],r["reported_birth_bounds"])] if eligible else None
        growth = [not cents(lo)<=cents(v)<=cents(hi) for v,(lo,hi) in zip(w["reported_growth"],r["reported_growth_bounds"])] if eligible and not zero else None
        delta = sum(cents(x) for x in w["reported_growth"][1:])-cents(w["reported_total"])
        match = [t[tuple(w["panel"])] for t in tallies] if eligible else None
        require((birth,growth,zero,delta,match) == (w["birth_outside_fields"],w["growth_outside_rounded_fields"],w["zero_growth_unqualified"],w["total_delta_hundredths"],w["conditional_matches_by_candidate"]), "neutral numeric")
        counts["reported_rows"] += 1
        counts["zero_rebirth_level1_rows"] += eligible
        counts["non_level1_rows"] += w["level"] != 1
        counts["zero_growth_rows"] += zero
        counts["birth_conflict_rows"] += bool(birth and any(birth))
        counts["growth_conflict_rows"] += bool(growth and any(growth))
        counts["printed_total_differences"] += delta != 0
        counts["joint_matches"] += match is not None and any(match)
        counts["joint_exclusions"] += match is not None and not any(match)
    counts["distinct_tuples"] = len(seen_neutral)
    cross_neutral = [[w["line"],old["name"],v["line"]] for w in r["samples"] for old in beast["rows"] for v in old["samples"] if numeric_key55(w)==numeric_key55(v)]
    require(dict(counts)==r["summary"] and counts["reported_rows"]==61
            and all(neutral["summary"][k]==v for k,v in counts.items())
            and cross_neutral==neutral["cross_prior_equal_positions"]
            and len(cross_neutral)==neutral["summary"]["cross_prior_equal_positions"]
            and neutral["summary"]["official_closures"]==0, "neutral totals")
    for prior_ref in neutral["r25_context_reuse"]:
        raw = read(prior_ref["path"])
        require(git_blob(raw)==prior_ref["blob"], "neutral R25 prior blob")
        obj = json.loads(raw)
        for k in prior_ref["pointer"]:
            obj = obj[k]
        require(obj["template_id"]==335 and obj["retain_strict_gap"] and not obj["official_acquisition_verified"], "neutral retain R25 gap")
    add(neutral_pin,"rows",0,r,src,"PLAYER_CATALOGUE_FAMILY_CONTEXT",r["name"],[{k:c[k] for k in ("template_id","row_sha256","master_blob","role")} for c in cs])
    water_wind_pin = ("TW-catalogue-47-water-wind.json", "0e06195caf7467e69234597542495cafb3d45ec9")
    water_wind = load(PREFIX + water_wind_pin[0], water_wind_pin[1], read)
    no_promotion(water_wind)
    require(water_wind["pins"] == beast["pins"]
            and water_wind["prior"] == [{"path":PREFIX+beast_pin[0],"blob":beast_pin[1]},
                                       {"path":PREFIX+neutral_pin[0],"blob":neutral_pin[1]}]
            and water_wind["family_index"]["indexed_pages"] == water_wind["family_index"]["covered_pages"] == 5
            and water_wind["family_index"]["page_coverage_complete"]
            and not water_wind["family_index"]["remaining_web_ids"]
            and [r["web_id"] for r in water_wind["rows"]] == [250,251], "cat47 complete page scope")
    totals_water_wind = verify_elemental_beast_pair(water_wind, water_wind_pin, [1047,1048])
    require(all(water_wind["summary"][k] == v for k,v in totals_water_wind.items())
            and totals_water_wind["reported_rows"] == 122
            and totals_water_wind["joint_matches"] == 49 and totals_water_wind["joint_exclusions"] == 19
            and water_wind["summary"]["capacity_conflicts"] == water_wind["summary"]["skill_count_conflicts"] == 2
            and water_wind["summary"]["cn_compiled_positions"] == 4 and water_wind["summary"]["tw_compiled_positions"] == 8
            and water_wind["summary"]["official_closures"] == 0, "water wind totals")
    all_beasts = beast["rows"] + neutral["rows"] + water_wind["rows"]
    require({r["web_id"] for r in all_beasts} == {245,246,250,251,306}, "cat47 disjoint full pages")
    cross_all_beasts = [[a["name"],w["line"],b["name"],v["line"]] for i,a in enumerate(all_beasts) for b in all_beasts[i+1:]
                        for w in a["samples"] for v in b["samples"] if numeric_key55(w) == numeric_key55(v)]
    require(water_wind["category_summary"] == {"reported_rows":sum(r["summary"]["reported_rows"] for r in all_beasts),
            "within_label_distinct_tuples":sum(r["summary"]["distinct_tuples"] for r in all_beasts),
            "across_label_distinct_tuples":len({numeric_key55(w) for r in all_beasts for w in r["samples"]}),
            "cross_label_equal_position_pairs":len(cross_all_beasts)}
            and cross_all_beasts == water_wind["cross_label_equal_positions"]
            and water_wind["category_summary"]["reported_rows"] == 247, "cat47 full category aggregate")
    lion_pin = ("TW-catalogue-45-lions.json", "4b66a7c9e3bc486a813925c3a3e9130214a60d08")
    lion = load(PREFIX + lion_pin[0], lion_pin[1], read)
    no_promotion(lion)
    require(lion["pins"] == beast["pins"] and lion["family_index"]["indexed_pages"] == lion["family_index"]["covered_pages"] == 6
            and lion["family_index"]["page_coverage_complete"] and [r["web_id"] for r in lion["rows"]] == [385,386,387,388,421,422]
            and [len(r["samples"]) for r in lion["rows"]] == [9,5,10,10,27,27], "lion complete source scope")
    lion_counts = verify_elemental_beast_pair(lion,lion_pin,[117,118,119,120,178,179],lions=True)
    require(all(lion["summary"][k] == v for k,v in lion_counts.items())
            and lion_counts["reported_rows"] == 88 and lion_counts["distinct_tuples"] == 84
            and lion_counts["joint_matches"] == 21 and lion_counts["joint_exclusions"] == 24
            and lion["summary"]["unknown_capacity"] == 1 and lion["summary"]["capacity_conflicts"] == 0
            and lion["summary"]["skill_count_conflicts"] == 4
            and lion["summary"]["native_graphic_other_name_candidates"] == 2
            and lion["summary"]["cn_compiled_positions"] == sum(len(r["cn_compiled_positions"]) for r in lion["rows"]) == 12
            and lion["summary"]["tw_compiled_positions"] == sum(len(r["tw_compiled_positions"]) for r in lion["rows"]) == 22
            and lion["summary"]["official_closures"] == 0, "lion aggregate")
    lion_cross = [[a["name"],w["line"],b["name"],v["line"]] for i,a in enumerate(lion["rows"]) for b in lion["rows"][i+1:]
                  for w in a["samples"] for v in b["samples"] if numeric_key55(w) == numeric_key55(v)]
    lion_rebirth = [[r["name"],w["line"],v["line"]] for r in lion["rows"] for i,w in enumerate(r["samples"]) for v in r["samples"][i+1:]
                    if w["rebirth"] != v["rebirth"] and numeric_key55(w)[1:] == numeric_key55(v)[1:]]
    require(lion_cross == lion["cross_label_equal_positions"] and len(lion_cross) == lion["summary"]["cross_label_equal_positions"] == 0
            and lion_rebirth == lion["cross_rebirth_equal_positions"] == [["薩法萊歐",75,76]]
            and lion["summary"]["cross_rebirth_equal_positions"] == 1, "lion duplicate boundaries")
    unusual = lion["rows"][4]["samples"]
    require([(w["line"],w["level"]) for w in unusual if w["level"] != 1] == [(90,107)]
            and [w["line"] for w in unusual if w["reported_growth"][2] == 14] == [92], "lion literal anomalies")
    def prior_lion_templates(value):
        if isinstance(value,dict):
            return ([value["template_id"]] if value.get("template_id") in (117,118,119,120,178,179) else []) + [v for child in value.values() for v in prior_lion_templates(child)]
        if isinstance(value,list):
            return [v for child in value for v in prior_lion_templates(child)]
        return []
    require(len(lion["r25_prior_scope"]) == 3, "lion bounded prior receipt count")
    for prior_ref in lion["r25_prior_scope"]:
        raw = read(prior_ref["path"])
        require(git_blob(raw) == prior_ref["blob"] and not prior_lion_templates(json.loads(raw))
                and not prior_ref["matching_template_positions"], "lion bounded prior template check")
    lizard_pin = ("TW-catalogue-39-dragon-lizards.json", "26973c2db139a08d40c9f7425d48ae1713c7fe06")
    lizard = load(PREFIX + lizard_pin[0], lizard_pin[1], read)
    no_promotion(lizard)
    require(lizard["pins"] == beast["pins"] and lizard["family_index"]["indexed_pages"] == lizard["family_index"]["covered_pages"] == 4
            and lizard["family_index"]["page_coverage_complete"] and [r["web_id"] for r in lizard["rows"]] == [298,299,300,301]
            and [len(r["samples"]) for r in lizard["rows"]] == [8,9,11,5], "dragon lizard complete source scope")
    lizard_counts = verify_elemental_beast_pair(lizard,lizard_pin,[1052,1053,1054,1055],lizards=True)
    require(all(lizard["summary"][k] == v for k,v in lizard_counts.items())
            and lizard_counts["reported_rows"] == 33 and lizard_counts["distinct_tuples"] == 31
            and lizard_counts["joint_matches"] == 10 and lizard_counts["joint_exclusions"] == 14
            and lizard["summary"]["capacity_conflicts"] == 0 and lizard["summary"]["skill_count_conflicts"] == 4
            and lizard["summary"]["cn_compiled_positions"] == sum(len(r["cn_compiled_positions"]) for r in lizard["rows"]) == 8
            and lizard["summary"]["tw_compiled_positions"] == sum(len(r["tw_compiled_positions"]) for r in lizard["rows"]) == 16
            and lizard["summary"]["official_closures"] == 0, "dragon lizard aggregate")
    lizard_cross = [[a["name"],w["line"],b["name"],v["line"]] for i,a in enumerate(lizard["rows"]) for b in lizard["rows"][i+1:]
                    for w in a["samples"] for v in b["samples"] if numeric_key55(w) == numeric_key55(v)]
    require(lizard_cross == lizard["cross_label_equal_positions"] and len(lizard_cross) == lizard["summary"]["cross_label_equal_positions"] == 0,
            "dragon lizard cross-label duplicates")
    require([b[0] for b in lizard["rows"][0]["reported_growth_bounds"]] == [0.008]*4
            and [(w["line"],w["level"],w["reported_growth"][0],w["conditional_matches"]) for w in lizard["rows"][2]["samples"] if w["level"] != 1]
            == [(70,2,0.46,None),(71,2,0.46,None)], "dragon lizard literal anomalies")
    require(len(lizard["prior_scope"]) == 4, "dragon lizard bounded prior scope")
    for prior_ref in lizard["prior_scope"]:
        raw = read(prior_ref["path"])
        require(git_blob(raw) == prior_ref["blob"] and not re.search(r'帖尼[布貝恩斯贝]|"template_id"\s*:\s*105[2-5]\b', raw.decode("utf-8"))
                and prior_ref["matching_labels_or_template_ids"] == 0, "dragon lizard prior scope")
    scorpion_pin = ("TW-catalogue-34-scorpions.json", "04704a89f65da17c612d50cee661a403d7067b02")
    scorpion = load(PREFIX + scorpion_pin[0], scorpion_pin[1], read)
    no_promotion(scorpion)
    require(scorpion["pins"] == beast["pins"] and scorpion["family_index"]["indexed_pages"] == scorpion["family_index"]["covered_pages"] == 4
            and scorpion["family_index"]["page_coverage_complete"] and [r["web_id"] for r in scorpion["rows"]] == [354,355,356,357]
            and [len(r["samples"]) for r in scorpion["rows"]] == [5,6,12,7], "scorpion complete source scope")
    scorpion_counts = verify_elemental_beast_pair(scorpion,scorpion_pin,[35,36,37,38],scorpions=True)
    require(all(scorpion["summary"][k] == v for k,v in scorpion_counts.items())
            and scorpion_counts["reported_rows"] == scorpion_counts["distinct_tuples"] == 30
            and scorpion_counts["zero_rebirth_level1_rows"] == 15
            and scorpion_counts["joint_matches"] == 3 and scorpion_counts["joint_exclusions"] == 12
            and scorpion["summary"]["capacity_conflicts"] == 0 and scorpion["summary"]["skill_count_conflicts"] == 4
            and scorpion["summary"]["cn_compiled_positions"] == sum(len(r["cn_compiled_positions"]) for r in scorpion["rows"]) == 8
            and scorpion["summary"]["tw_compiled_positions"] == sum(len(r["tw_compiled_positions"]) for r in scorpion["rows"]) == 16
            and scorpion["summary"]["official_closures"] == 0, "scorpion aggregate")
    scorpion_cross = [[a["name"],w["line"],b["name"],v["line"]] for i,a in enumerate(scorpion["rows"]) for b in scorpion["rows"][i+1:]
                      for w in a["samples"] for v in b["samples"] if numeric_key55(w) == numeric_key55(v)]
    require(scorpion_cross == scorpion["cross_label_equal_positions"] and len(scorpion_cross) == scorpion["summary"]["cross_label_equal_positions"] == 0,
            "scorpion cross-label duplicates")
    require(len(scorpion["prior_scope"]) == 4, "scorpion bounded prior scope")
    for prior_ref in scorpion["prior_scope"]:
        raw = read(prior_ref["path"])
        require(git_blob(raw) == prior_ref["blob"] and not re.search(r'史卡皮[諾诺克奧奥頓顿]|"template_id"\s*:\s*3[5-8]\b', raw.decode("utf-8"))
                and prior_ref["matching_labels_or_template_ids"] == 0, "scorpion prior scope")
    gp_pin = ("TW-catalogue-38-gp.json", "edca1641e624a2af92711f8189c10b5651eb17c4")
    gp = load(PREFIX + gp_pin[0], gp_pin[1], read)
    no_promotion(gp)
    require(gp["pins"] == beast["pins"] and gp["family_index"]["indexed_pages"] == gp["family_index"]["covered_pages"] == 3
            and gp["family_index"]["page_coverage_complete"] and [r["web_id"] for r in gp["rows"]] == [229,237,238]
            and [len(r["samples"]) for r in gp["rows"]] == [17,11,7], "GP complete source scope")
    gp_counts = verify_elemental_beast_pair(gp,gp_pin,[910,965,969],gp=True)
    require(all(gp["summary"][k] == v for k,v in gp_counts.items())
            and gp_counts["reported_rows"] == 35 and gp_counts["distinct_tuples"] == 32
            and gp_counts["zero_rebirth_level1_rows"] == 21 and gp_counts["joint_matches"] == 18 and gp_counts["joint_exclusions"] == 3
            and gp["summary"]["exact_label_matches"] == sum(r["master_exact_label_matches"] for r in gp["rows"]) == 2
            and gp["summary"]["script_variant_candidates"] == 1
            and gp["summary"]["capacity_conflicts"] == 0 and gp["summary"]["skill_count_conflicts"] == 1
            and gp["summary"]["cn_compiled_positions"] == sum(len(r["cn_compiled_positions"]) for r in gp["rows"]) == 6
            and gp["summary"]["tw_compiled_positions"] == sum(len(r["tw_compiled_positions"]) for r in gp["rows"]) == 12
            and gp["summary"]["official_closures"] == 0, "GP aggregate")
    gp_cross = [[a["name"],w["line"],b["name"],v["line"]] for i,a in enumerate(gp["rows"]) for b in gp["rows"][i+1:]
                for w in a["samples"] for v in b["samples"] if numeric_key55(w) == numeric_key55(v)]
    require(gp_cross == gp["cross_label_equal_positions"] and len(gp_cross) == gp["summary"]["cross_label_equal_positions"] == 0, "GP cross-label duplicates")
    require([(w["line"],w["level"],w["panel"],w["conditional_matches"]) for w in gp["rows"][0]["samples"] if w["level"]!=1]
            == [(85,0,[0,0,0,0],None)], "GP literal level-zero record")
    require(len(gp["prior_legacy_refs"]) == 3, "GP prior context count")
    for i, prior_ref in enumerate(gp["prior_legacy_refs"]):
        raw = read(prior_ref["path"])
        require(git_blob(raw) == prior_ref["blob"] and prior_ref["pointer"] == ["rows",[4,12,13][i]], "GP prior source pointer")
        old = json.loads(raw)["rows"][prior_ref["pointer"][1]]
        r = gp["rows"][i]
        require(old["number"] == prior_ref["legacy_number"] == r["web_id"] and old["name"] == prior_ref["name"] == r["name"]
                and old["source"]["birth"] is None and old["source"]["growth"] is None
                and old["candidate_templates"][0]["template_id"] == r["candidate_comparisons"][0]["template_id"]
                and old["dated_pointers"] == prior_ref["dated_pointers"], "GP nonduplicated numeric delta and prior context")
    holy_pin = ("TW-catalogue-33-holy-dragons.json", "8ca7ce916fb2a290bab721bcee27470350a876b6")
    holy = load(PREFIX + holy_pin[0], holy_pin[1], read)
    no_promotion(holy)
    require(holy["pins"] == beast["pins"] and holy["family_index"]["indexed_pages"] == holy["family_index"]["covered_pages"] == 2
            and holy["family_index"]["page_coverage_complete"] and [r["web_id"] for r in holy["rows"]] == [409,415]
            and [len(r["samples"]) for r in holy["rows"]] == [28,20], "holy dragon complete source scope")
    holy_counts = verify_elemental_beast_pair(holy,holy_pin,[1164,1177],holy=True)
    require(all(holy["summary"][k] == v for k,v in holy_counts.items())
            and holy_counts["reported_rows"] == 48 and holy_counts["distinct_tuples"] == 47
            and holy_counts["zero_rebirth_level1_rows"] == 30 and holy_counts["joint_matches"] == 9 and holy_counts["joint_exclusions"] == 21
            and holy["rows"][1]["summary"]["joint_matches"] == 0
            and holy["summary"]["capacity_conflicts"] == holy["summary"]["skill_count_conflicts"] == 0
            and holy["summary"]["native_graphic_name_conflicts"] == 1
            and holy["summary"]["cn_compiled_positions"] == sum(len(r["cn_compiled_positions"]) for r in holy["rows"]) == 4
            and holy["summary"]["tw_compiled_positions"] == sum(len(r["tw_compiled_positions"]) for r in holy["rows"]) == 6
            and holy["summary"]["official_closures"] == 0, "holy dragon aggregate")
    holy_cross = [[a["name"],w["line"],b["name"],v["line"]] for i,a in enumerate(holy["rows"]) for b in holy["rows"][i+1:]
                for w in a["samples"] for v in b["samples"] if numeric_key55(w) == numeric_key55(v)]
    require(holy_cross == holy["cross_label_equal_positions"] == [["哈利恩斯",69,"布里薩爾",74],["哈利恩斯",91,"布里薩爾",87]]
            and len(holy_cross) == holy["summary"]["cross_label_equal_positions"] == 2, "holy dragon cross-label duplicates")
    require([(w["line"],w["level"],w["panel"],w["conditional_matches"]) for w in holy["rows"][0]["samples"] if w["level"]!=1]
            == [(83,0,[0,0,0,0],None)] and holy["rows"][1]["samples"][0]["zero_growth_unqualified"], "holy dragon literal anomalies")
    require(len(holy["prior_scope"]) == 8, "holy dragon bounded prior scope")
    for prior_ref in holy["prior_scope"]:
        raw = read(prior_ref["path"])
        require(git_blob(raw) == prior_ref["blob"] and not re.search(r'哈利恩斯|布里薩爾|布里萨尔|"template_id"\s*:\s*(1164|1177)\b',raw.decode("utf-8"))
                and prior_ref["matching_labels_or_template_ids"] == 0, "holy dragon prior scope")
    dated_holy = holy["dated_acquisition_contexts"]
    require(len(dated_holy) == holy["summary"]["dated_acquisition_contexts"] == 2
            and [(r["name"],r["template_candidate"]) for r in dated_holy] == [("哈利恩斯",1164),("布里薩爾",1177)]
            and dated_holy[0]["publication_date"] == "2004-09-04" and dated_holy[0]["reported_version"] == "7.5"
            and dated_holy[0]["source_kind"] == "CONTEMPORARY_PLAYER_GUIDE_PC" and dated_holy[0]["event_date"] is None
            and dated_holy[1]["publication_date"] == "2004-12-11" and dated_holy[1]["event_start"] == "2004-12-08"
            and dated_holy[1]["event_end"] == "2004-12-22" and dated_holy[1]["reported_first_release_date"] is None
            and dated_holy[1]["source_kind"] == "CONTEMPORARY_OPERATOR_EVENT_MEDIA_REPORT"
            and dated_holy[1]["official_event_access"] == "CURRENT_CORPORATE_PAGE_NO_HISTORICAL_EVENT_CONTENT"
            and all(not x["official_acquisition_verified"] for x in dated_holy), "holy dragon dated reward context, not official proof")
    crowned_pin = ("TW-catalogue-32-crowned-dragons.json", "72ca055e27194eae2fc5e4b1ddb0c3967459c337")
    crowned = load(PREFIX + crowned_pin[0], crowned_pin[1], read)
    no_promotion(crowned)
    require(crowned["pins"] == beast["pins"] and crowned["family_index"]["indexed_pages"] == crowned["family_index"]["covered_pages"] == 2
            and crowned["family_index"]["page_coverage_complete"] and [r["web_id"] for r in crowned["rows"]] == [361,362]
            and [len(r["samples"]) for r in crowned["rows"]] == [14,18], "crowned dragon complete source scope")
    crowned_counts = verify_elemental_beast_pair(crowned,crowned_pin,[80,89],crowned=True)
    require(all(crowned["summary"][k] == v for k,v in crowned_counts.items())
            and crowned_counts["reported_rows"] == 32 and crowned_counts["distinct_tuples"] == 31
            and crowned_counts["zero_rebirth_level1_rows"] == 31 and crowned_counts["joint_matches"] == 13 and crowned_counts["joint_exclusions"] == 18
            and crowned_counts["zero_growth_rows"] == 9 and crowned_counts["birth_conflict_rows"] == 0
            and crowned["summary"]["capacity_conflicts"] == crowned["summary"]["skill_count_conflicts"] == crowned["summary"]["native_graphic_name_conflicts"] == 0
            and crowned["summary"]["cn_compiled_positions"] == sum(len(r["cn_compiled_positions"]) for r in crowned["rows"]) == 4
            and crowned["summary"]["tw_compiled_positions"] == sum(len(r["tw_compiled_positions"]) for r in crowned["rows"]) == 8
            and crowned["summary"]["conditional_encounter_claims"] == 2 and crowned["summary"]["official_closures"] == 0, "crowned dragon aggregate")
    crowned_cross = [[a["name"],w["line"],b["name"],v["line"]] for i,a in enumerate(crowned["rows"]) for b in crowned["rows"][i+1:]
                     for w in a["samples"] for v in b["samples"] if numeric_key55(w) == numeric_key55(v)]
    require(crowned_cross == crowned["cross_label_equal_positions"] and len(crowned_cross) == crowned["summary"]["cross_label_equal_positions"] == 0, "crowned dragon cross-label duplicates")
    require([w["line"] for w in crowned["rows"][1]["samples"] if w["zero_growth_unqualified"]] == list(range(68,77))
            and crowned["rows"][1]["samples"][8]["exact_duplicate_of_line"] == 71, "crowned dragon zero-growth and duplicate scope")
    require(len(crowned["prior_scope"]) == 8, "crowned dragon bounded prior scope")
    for prior_ref in crowned["prior_scope"]:
        raw = read(prior_ref["path"])
        require(git_blob(raw) == prior_ref["blob"] and not re.search(r'克雷多|培羅多|培罗多',raw.decode("utf-8"))
                and prior_ref["matching_labels"] == 0, "crowned dragon prior scope")
    cetacean_pin = ("TW-catalogue-31-cetaceans.json", "506300a2cdda296554573db825c85c58d3028bde")
    cetacean = load(PREFIX + cetacean_pin[0], cetacean_pin[1], read)
    no_promotion(cetacean)
    require(cetacean["pins"] == beast["pins"] and cetacean["family_index"]["indexed_pages"] == cetacean["family_index"]["covered_pages"] == 8
            and cetacean["family_index"]["page_coverage_complete"]
            and [r["web_id"] for r in cetacean["rows"]] == [365,366,371,493,494,556,557,558]
            and [r["name"] for r in cetacean["rows"]] == ["多芬","溫多芬","貝路卡","夏克","夏基","夏莫","夏波","夏樂地"]
            and [len(r["samples"]) for r in cetacean["rows"]] == [6,18,11,8,5,10,6,7], "cetacean complete source scope")
    cetacean_counts = verify_elemental_beast_pair(cetacean,cetacean_pin,[123,124,129,None,None,None,None,None],cetaceans=True)
    require(all(cetacean["summary"][k] == v for k,v in cetacean_counts.items())
            and cetacean_counts["reported_rows"] == 71 and cetacean_counts["distinct_tuples"] == 64
            and cetacean_counts["zero_rebirth_level1_rows"] == 47 and cetacean_counts["joint_matches"] == 21 and cetacean_counts["joint_exclusions"] == 3
            and cetacean_counts["zero_growth_rows"] == 7 and cetacean["summary"]["candidate_backed_eligible"] == 24
            and cetacean["summary"]["master_candidates"] == 3 and cetacean["summary"]["missing_master_names"] == 5
            and cetacean["summary"]["unknown_capacity"] == 1 and cetacean["summary"]["capacity_conflicts"] == 0
            and cetacean["summary"]["skill_count_conflicts"] == 2
            and cetacean["summary"]["cn_compiled_positions"] == sum(len(r["cn_compiled_positions"]) for r in cetacean["rows"]) == 16
            and cetacean["summary"]["tw_compiled_positions"] == sum(len(r["tw_compiled_positions"]) for r in cetacean["rows"]) == 16
            and cetacean["summary"]["official_closures"] == 0, "cetacean aggregate")
    cetacean_cross = [[a["name"],w["line"],b["name"],v["line"]] for i,a in enumerate(cetacean["rows"]) for b in cetacean["rows"][i+1:]
                     for w in a["samples"] for v in b["samples"] if numeric_key55(w) == numeric_key55(v)]
    require(cetacean_cross == cetacean["cross_label_equal_positions"] and len(cetacean_cross) == cetacean["summary"]["cross_label_equal_positions"] == 0,
            "cetacean cross-label duplicates")
    require(all(w["conditional_matches"] is None for r in cetacean["rows"][3:] for w in r["samples"])
            and cetacean["rows"][2]["reported_capacity"] is None and cetacean["rows"][2]["candidate_comparisons"][0]["master_capacity"] == 5,
            "cetacean missing is not exclusion and blank is not inferred")
    require(len(cetacean["prior_scope"]) == 9, "cetacean bounded prior scope")
    def cetacean_prior_hit(value):
        if isinstance(value,dict):
            return any((isinstance(v,str) and re.fullmatch(r'多芬|[溫温]多芬|[貝贝]路卡|夏克|夏基|夏莫|夏波|夏[樂乐]地',v))
                       or (k=="template_id" and type(v) is int and v in (123,124,129))
                       or cetacean_prior_hit(v) for k,v in value.items())
        if isinstance(value,list):
            return any(cetacean_prior_hit(v) for v in value)
        return False
    for prior_ref in cetacean["prior_scope"]:
        raw = read(prior_ref["path"])
        require(git_blob(raw) == prior_ref["blob"] and not cetacean_prior_hit(json.loads(raw))
                and prior_ref["matching_exact_labels_or_template_ids"] == 0, "cetacean prior scope")
    whale = load(PREFIX + PERIOD_CN85_WHALE_HONOR[0], PERIOD_CN85_WHALE_HONOR[1], read)
    no_promotion(whale)
    require(whale["pins"]["taiwan_player_catalogue"]["git_blob"] == cetacean_pin[1]
            and whale["panel_order"] == ranges["panel_order"] and whale["element_order"] == ranges["element_order"],
            "whale regional comparison source pins")
    comparisons = whale["numeric_comparisons"]
    for comparison in comparisons:
        section, index = comparison["taiwan_row_pointer"]
        reference = cetacean[section][index]
        panel = comparison["mainland_level_one_observation"]
        bounds = reference["reported_birth_bounds"]
        samples = [sample for sample in reference["samples"] if sample["level"] == 1 and sample["rebirth"] == 0]
        outside = [field for field, value, (low, high) in zip(whale["panel_order"], panel, bounds)
                   if not low <= value <= high]
        require(reference["name"] == comparison["taiwan_name"]
                and bounds == comparison["taiwan_listed_level_one_ranges"]
                and len(samples) == comparison["taiwan_zero_rebirth_level_one_sample_count"]
                and [sample["line"] for sample in samples if sample["panel"] == panel]
                == comparison["exact_taiwan_sample_matches"]
                and outside == comparison["mainland_fields_outside_taiwan_listed_ranges"]
                and {"hp", "attack", "agility"} <= set(outside), "whale observed comparison")
    source = whale["source"]
    images = {item["id"]: item for item in whale["images"]}
    require(set(images) == set(source["image_filenames_found"]) and len(images) == 3, "whale source image links")
    for i, row in enumerate(whale["advertised_acquisition"]):
        image = images[row["image_id"]]
        comparison = comparisons[row["numeric_comparison_index"]]
        require(row["name"] == comparison["mainland_name"] and row["currency"] == "HONOR_VALUE"
                and row["point_price"] is None and row["actual_grant_verified"] is False
                and image["source_id"] == source["id"] and image["status_panel_present"] is False,
                "whale campaign offer and image scope")
        add(PERIOD_CN85_WHALE_HONOR, "advertised_acquisition", i, row, source, "OPERATOR_EVENT_CONTEXT", row["name"])
        out[-1]["image_evidence"] = image
        out[-1]["regional_panel_comparison"] = comparison
    horse_pin = ("TW-catalogue-30-horse-year-part1.json", "cfc8a9133dc73c91848154a8021856df3d79d1e1")
    horse = load(PREFIX + horse_pin[0], horse_pin[1], read)
    no_promotion(horse)
    require(horse["pins"] == beast["pins"] and horse["family_index"]["indexed_pages"] == 29
            and horse["family_index"]["covered_pages"] == 2 and not horse["family_index"]["page_coverage_complete"]
            and horse["family_index"]["remaining_horse_web_ids"] == [227,228] and horse["family_index"]["remaining_pages"] == 27
            and [r["web_id"] for r in horse["rows"]] == [225,226]
            and [len(r["samples"]) for r in horse["rows"]] == [67,57], "horse-year partial family coverage")
    horse_counts = verify_elemental_beast_pair(horse,horse_pin,[901,902],horses=True)
    require(all(horse["summary"][k] == v for k,v in horse_counts.items())
            and horse_counts["reported_rows"] == 124 and horse_counts["distinct_tuples"] == 108
            and horse_counts["zero_rebirth_level1_rows"] == 81 and horse_counts["joint_matches"] == 56 and horse_counts["joint_exclusions"] == 25
            and horse_counts["birth_conflict_rows"] == 17 and horse_counts["growth_conflict_rows"] == 24
            and horse_counts["zero_growth_rows"] == 2 and horse_counts["printed_total_differences"] == 44
            and horse["summary"]["capacity_conflicts"] == horse["summary"]["skill_count_conflicts"] == 0
            and horse["summary"]["cn_compiled_positions"] == sum(len(r["cn_compiled_positions"]) for r in horse["rows"]) == 4
            and horse["summary"]["tw_compiled_positions"] == sum(len(r["tw_compiled_positions"]) for r in horse["rows"]) == 8
            and horse["summary"]["prior_numeric_blank_rows"] == 2 and horse["summary"]["official_closures"] == 0, "horse-year aggregate")
    horse_cross = [[a["name"],w["line"],b["name"],v["line"]] for i,a in enumerate(horse["rows"]) for b in horse["rows"][i+1:]
                   for w in a["samples"] for v in b["samples"] if numeric_key55(w) == numeric_key55(v)]
    require(horse_cross == horse["cross_label_equal_positions"] and len(horse_cross) == horse["summary"]["cross_label_equal_positions"] == 0, "horse-year cross-label duplicates")
    require([(w["line"],w["level"],w["conditional_matches"]) for w in horse["rows"][0]["samples"] if w["level"]!=1] == [(97,2,None)]
            and horse["rows"][0]["samples"][0]["reported_growth"] == [0.82,0.19,0.14,0.13]
            and horse["rows"][0]["samples"][1]["exact_duplicate_of_line"] == 95, "horse-year literal anomalies")
    for i,r in enumerate(horse["rows"]):
        prior_ref = r["prior_legacy_ref"]
        raw = read(prior_ref["path"])
        require(git_blob(raw) == prior_ref["blob"] and prior_ref["pointer"] == ["rows",i], "horse-year prior pointer")
        old = json.loads(raw)["rows"][i]
        require(old["number"] == prior_ref["legacy_number"] == r["web_id"]
                and old["name"] == prior_ref["legacy_name"] and old["source"]["birth"] is None and old["source"]["growth"] is None
                and old["source"]["acquisition"] == "马年卡片赠品" and old["candidate_templates"][0]["template_id"] == r["candidate_comparisons"][0]["template_id"]
                and old["dated_pointers"] == prior_ref["dated_pointers"], "horse-year distinct prior acquisition and numeric delta")
    horse2_pin = ("TW-catalogue-30-horse-year-part2.json", "751fb93bb40dc19f089c79595b36e59ec3a07603")
    horse2 = load(PREFIX + horse2_pin[0], horse2_pin[1], read)
    no_promotion(horse2)
    require(horse2["pins"] == horse["pins"] and horse2["prior"]["blob"] == horse_pin[1]
            and horse2["family_index"]["covered_pages"] == 4 and horse2["family_index"]["remaining_pages"] == 25
            and not horse2["family_index"]["page_coverage_complete"] and [r["web_id"] for r in horse2["rows"]] == [227,228]
            and [len(r["samples"]) for r in horse2["rows"]] == [64,52], "horse-year remaining pages")
    horse2_counts = verify_elemental_beast_pair(horse2,horse2_pin,[903,904],horses=True)
    require(all(horse2["summary"][k] == v for k,v in horse2_counts.items())
            and horse2_counts["reported_rows"] == 116 and horse2["summary"]["official_closures"] == 0, "horse-year part2 totals")
    require(horse2["rows"][0]["candidate_comparisons"][0]["role"] == "EXPLICIT_SCRIPT_VARIANT_CANDIDATE_NOT_DEPLOYMENT"
            and horse2["rows"][0]["reported_element_points"] == [0,0,8,2]
            and horse2["rows"][1]["reported_element_points"] == [0,0,2,8], "horse-year source spelling and element boundary")
    for i,r in enumerate(horse2["rows"]):
        prior_ref = r["prior_legacy_ref"]
        raw = read(prior_ref["path"])
        require(git_blob(raw) == prior_ref["blob"] and prior_ref["pointer"] == ["rows",i+2], "horse2 prior pointer")
        old = json.loads(raw)["rows"][i+2]
        require(old["number"] == r["web_id"] == prior_ref["legacy_number"] and old["name"] == prior_ref["legacy_name"]
                and old["source"]["birth"] is None and old["source"]["growth"] is None
                and old["source"]["acquisition"] == "马年卡片赠品" and old["dated_pointers"] == prior_ref["dated_pointers"]
                and old["candidate_templates"][0]["template_id"] == r["candidate_comparisons"][0]["template_id"], "horse2 old source boundary")
    horse2_cross = [[a["name"],w["line"],b["name"],v["line"]] for i,a in enumerate(horse2["rows"]) for b in horse2["rows"][i+1:]
                    for w in a["samples"] for v in b["samples"] if numeric_key55(w)==numeric_key55(v)]
    horse2_prior_cross = [[a["name"],w["line"],b["name"],v["line"]] for a in horse2["rows"] for w in a["samples"]
                          for b in horse["rows"] for v in b["samples"] if numeric_key55(w)==numeric_key55(v)]
    require(horse2_cross == horse2["cross_label_equal_positions"] and horse2_prior_cross == horse2["cross_prior_equal_positions"]
            and len(horse2_cross)==horse2["summary"]["cross_label_equal_positions"]
            and len(horse2_prior_cross)==horse2["summary"]["cross_prior_equal_positions"], "horse2 duplicate scope")
    rr=horse2["r25_growth_conflicts"]
    raw=read(rr["path"])
    require(git_blob(raw)==rr["blob"], "horse2 R25 fixture pin")
    original=json.loads(raw)["data"]["TW75-TEMPLATE-904"]["samples"]
    expected=[(i,x) for i,x in enumerate(original) if x["conflict"]]
    require(len(rr["conflicts"])==len(expected)==2, "R25 two conflicts")
    for c,(i,x) in zip(rr["conflicts"],expected):
        require(c["pointer"]==["data","TW75-TEMPLATE-904","samples",i] and c["hf91_index"]==x["hf91_index"]
                and c["conflict"]==x["conflict"] and c["resolved"] is False
                and c["exact_initial_panel_current_lines"]==[w["line"] for w in horse2["rows"][1]["samples"] if w["rebirth"]==0 and w["panel"]==x["initial"]], "R25 arithmetic conflict retained")
    monkey_pin = ("TW-catalogue-30-monkey-year.json", "8bcf24a27b808b0c66b0953c60a930aaa5203d3a")
    monkey = load(PREFIX + monkey_pin[0], monkey_pin[1], read)
    no_promotion(monkey)
    require(monkey["pins"] == horse["pins"] and monkey["family_index"]["indexed_pages"] == 29
            and monkey["family_index"]["covered_pages"] == 8 and monkey["family_index"]["remaining_pages"] == 21
            and not monkey["family_index"]["page_coverage_complete"]
            and [r["web_id"] for r in monkey["rows"]] == [402,403,404,405]
            and [len(r["samples"]) for r in monkey["rows"]] == [8,6,10,9], "monkey-year coverage")
    require([x["blob"] for x in monkey["prior"]] == [horse_pin[1],horse2_pin[1]], "monkey prior pins")
    monkey_counts = verify_elemental_beast_pair(monkey,monkey_pin,[165,166,167,168],monkeys=True)
    require(all(monkey["summary"][k] == v for k,v in monkey_counts.items())
            and monkey_counts["reported_rows"] == 33 and monkey_counts["zero_rebirth_level1_rows"] == 14
            and monkey_counts["joint_matches"] == 0 and monkey_counts["joint_exclusions"] == 14
            and monkey["summary"]["official_closures"] == 0, "monkey aggregate")
    r=monkey["rows"][2]
    require(r["reported_birth_bounds"] == r["reported_growth_bounds"] == [[0,0]]*4
            and r["summary_bounds_qualification"] == "ALL_ZERO_LITERAL_NOT_USABLE_RANGE"
            and all(w["birth_outside_fields"] is None and w["growth_outside_rounded_fields"] is None for w in r["samples"]), "monkey zero summary")
    monkey_cross = [[a["name"],w["line"],b["name"],v["line"]] for i,a in enumerate(monkey["rows"]) for b in monkey["rows"][i+1:]
                    for w in a["samples"] for v in b["samples"] if numeric_key55(w)==numeric_key55(v)]
    monkey_prior_cross = [[a["name"],w["line"],p["path"],b["name"],v["line"]] for a in monkey["rows"] for w in a["samples"]
                          for p,prev in zip(monkey["prior"],[horse,horse2]) for b in prev["rows"] for v in b["samples"] if numeric_key55(w)==numeric_key55(v)]
    require(monkey_cross == monkey["cross_label_equal_positions"] and monkey_prior_cross == monkey["cross_prior_equal_positions"]
            and len(monkey_cross)==monkey["summary"]["cross_label_equal_positions"]
            and len(monkey_prior_cross)==monkey["summary"]["cross_prior_equal_positions"], "monkey duplicate scope")
    chicken_pin = ("TW-catalogue-30-chicken-year.json", "545d86b6c4e208910fb39b3fdfb9e855adabafda")
    chicken = load(PREFIX + chicken_pin[0], chicken_pin[1], read)
    no_promotion(chicken)
    require(chicken["pins"] == horse["pins"] and chicken["family_index"]["indexed_pages"] == 29
            and chicken["family_index"]["covered_pages"] == 12 and chicken["family_index"]["remaining_pages"] == 17
            and not chicken["family_index"]["page_coverage_complete"]
            and [r["web_id"] for r in chicken["rows"]] == [433,434,435,436]
            and [len(r["samples"]) for r in chicken["rows"]] == [29,33,26,27], "chicken coverage")
    require([x["blob"] for x in chicken["prior"]] == [horse_pin[1],horse2_pin[1],monkey_pin[1]], "chicken prior pins")
    chicken_counts = verify_elemental_beast_pair(chicken,chicken_pin,[None]*4,chickens=True)
    require(all(chicken["summary"][k] == v for k,v in chicken_counts.items())
            and chicken_counts["reported_rows"] == 115 and chicken_counts["zero_rebirth_level1_rows"] == 59
            and chicken["summary"]["eligible_without_master"] == chicken_counts["zero_rebirth_level1_rows"]
            and chicken_counts["joint_matches"] == chicken_counts["joint_exclusions"] == 0
            and chicken["summary"]["official_closures"] == 0, "chicken aggregate")
    require(all(not r["candidate_comparisons"] and all(w["conditional_matches"] is None for w in r["samples"]) for r in chicken["rows"]), "chicken missing master")
    require(chicken["rows"][0]["reported_growth_bounds"][0] == [10.602,736.5]
            and chicken["rows"][0]["samples"][2]["level"] == 138
            and chicken["rows"][2]["samples"][0]["level"] == 108
            and [w["line"] for w in chicken["rows"][2]["samples"] if w["reported_growth"][1] == 11.4] == [108,109], "chicken literal anomalies")
    require(all(w["birth_outside_fields"] is None and w["growth_outside_rounded_fields"] is None
                for r in chicken["rows"] for w in r["samples"] if w["level"] != 1), "chicken high-level boundary")
    chicken_cross = [[a["name"],w["line"],b["name"],v["line"]] for i,a in enumerate(chicken["rows"]) for b in chicken["rows"][i+1:]
                    for w in a["samples"] for v in b["samples"] if numeric_key55(w)==numeric_key55(v)]
    chicken_prior_cross = [[a["name"],w["line"],p["path"],b["name"],v["line"]] for a in chicken["rows"] for w in a["samples"]
                          for p,prev in zip(chicken["prior"],[horse,horse2,monkey]) for b in prev["rows"] for v in b["samples"] if numeric_key55(w)==numeric_key55(v)]
    require(chicken_cross == chicken["cross_label_equal_positions"] and chicken_prior_cross == chicken["cross_prior_equal_positions"]
            and len(chicken_cross)==chicken["summary"]["cross_label_equal_positions"]
            and len(chicken_prior_cross)==chicken["summary"]["cross_prior_equal_positions"], "chicken duplicate scope")
    forecast=chicken["prior_forecast"]
    prior_chicken=load(forecast["path"],forecast["blob"],read)
    require(forecast["pointers"]==[["rows",15],["rows",16],["rows",17]]
            and all(prior_chicken["rows"][i]["name"]=="瓦奇肯" and prior_chicken["rows"][i]["end"] is None for i in (15,16,17)), "forecast not observed")
    require(chicken["historical_context"][0]["version_lane"] is None
            and chicken["historical_context"][1]["access"] == "INDEX_ONLY_DIRECT_403", "historical evidence limits")
    dog_pin = ("TW-catalogue-30-dog-year.json", "3adc14146c00610714ae4c9243b9ba748bf74f83")
    dog = load(PREFIX + dog_pin[0], dog_pin[1], read)
    no_promotion(dog)
    require(dog["pins"] == horse["pins"] and dog["family_index"]["indexed_pages"] == 29
            and dog["family_index"]["covered_pages"] == 16 and dog["family_index"]["remaining_pages"] == 13
            and not dog["family_index"]["page_coverage_complete"]
            and [r["web_id"] for r in dog["rows"]] == [506,507,508,509]
            and [len(r["samples"]) for r in dog["rows"]] == [16,25,24,15], "dog coverage")
    require([x["blob"] for x in dog["prior"]] == [horse_pin[1],horse2_pin[1],monkey_pin[1],chicken_pin[1]], "dog prior pins")
    dog_counts = verify_elemental_beast_pair(dog,dog_pin,[None]*4,dogs=True)
    require(all(dog["summary"][k] == v for k,v in dog_counts.items())
            and dog_counts["reported_rows"] == 80 and dog_counts["zero_rebirth_level1_rows"] == 40
            and dog["summary"]["eligible_without_master"] == dog_counts["zero_rebirth_level1_rows"]
            and dog_counts["joint_matches"] == dog_counts["joint_exclusions"] == 0
            and dog["summary"]["official_closures"] == 0, "dog aggregate")
    require(all(not r["candidate_comparisons"] and all(w["conditional_matches"] is None for w in r["samples"])
                and r["tw_compiled_positions"][0]["program"] == "sa.exe" for r in dog["rows"]), "dog missing master and carrier scope")
    require([r["reported_element_points"] for r in dog["rows"]] == [[9,0,0,1],[1,9,0,0],[0,1,9,0],[0,0,1,9]]
            and dog["rows"][1]["reported_birth_bounds"][1] == [1,20]
            and dog["rows"][2]["reported_growth_bounds"][0] == [11.054,33.917], "dog literal anomalies")
    dog_cross = [[a["name"],w["line"],b["name"],v["line"]] for i,a in enumerate(dog["rows"]) for b in dog["rows"][i+1:]
                    for w in a["samples"] for v in b["samples"] if numeric_key55(w)==numeric_key55(v)]
    dog_prior_cross = [[a["name"],w["line"],p["path"],b["name"],v["line"]] for a in dog["rows"] for w in a["samples"]
                          for p,prev in zip(dog["prior"],[horse,horse2,monkey,chicken]) for b in prev["rows"] for v in b["samples"] if numeric_key55(w)==numeric_key55(v)]
    require(dog_cross == dog["cross_label_equal_positions"] and dog_prior_cross == dog["cross_prior_equal_positions"]
            and len(dog_cross)==dog["summary"]["cross_label_equal_positions"]
            and len(dog_prior_cross)==dog["summary"]["cross_prior_equal_positions"], "dog duplicate scope")
    require(dog["historical_context"][0]["date"] == "2013-03-22"
            and dog["historical_context"][0]["qualification"] == "DATED_CATALOGUE_PUBLICATION_NOT_GAME_RELEASE"
            and dog["historical_context"][1]["access"] == "INDEX_ONLY_DIRECT_403", "dog historical evidence limits")
    pig_pin = ("TW-catalogue-30-pig-year.json", "1fcd59d60315e6367342ad2ff63c4e1bc554b0ce")
    pig = load(PREFIX + pig_pin[0], pig_pin[1], read)
    no_promotion(pig)
    require(pig["pins"] == horse["pins"] and pig["family_index"]["indexed_pages"] == 29
            and pig["family_index"]["covered_pages"] == 20 and pig["family_index"]["remaining_pages"] == 9
            and not pig["family_index"]["page_coverage_complete"]
            and [r["web_id"] for r in pig["rows"]] == [546,547,548,549]
            and [len(r["samples"]) for r in pig["rows"]] == [6,3,3,5], "pig coverage")
    require([x["blob"] for x in pig["prior"]] == [horse_pin[1],horse2_pin[1],monkey_pin[1],chicken_pin[1],dog_pin[1]], "pig prior pins")
    pig_counts = verify_elemental_beast_pair(pig,pig_pin,[None]*4,pigs=True)
    require(all(pig["summary"][k] == v for k,v in pig_counts.items())
            and pig_counts["reported_rows"] == 17 and pig_counts["zero_rebirth_level1_rows"] == 10
            and pig["summary"]["eligible_without_master"] == pig_counts["zero_rebirth_level1_rows"]
            and pig_counts["joint_matches"] == pig_counts["joint_exclusions"] == 0
            and pig["summary"]["official_closures"] == 0, "pig aggregate")
    require(all(not r["candidate_comparisons"] and all(w["conditional_matches"] is None for w in r["samples"])
                and not r["tw_compiled_positions"] for r in pig["rows"]), "pig missing master and carrier scope")
    require([r["reported_element_points"] for r in pig["rows"]] == [[0,0,0,10],[0,0,10,0],[0,10,0,0],[10,0,0,0]]
            and all([v["face"] for v in r["cn_compiled_positions"]] == [28698+i]*2 for i,r in enumerate(pig["rows"])), "pig elemental and face scope")
    pig_cross = [[a["name"],w["line"],b["name"],v["line"]] for i,a in enumerate(pig["rows"]) for b in pig["rows"][i+1:]
                    for w in a["samples"] for v in b["samples"] if numeric_key55(w)==numeric_key55(v)]
    pig_prior_cross = [[a["name"],w["line"],p["path"],b["name"],v["line"]] for a in pig["rows"] for w in a["samples"]
                          for p,prev in zip(pig["prior"],[horse,horse2,monkey,chicken,dog]) for b in prev["rows"] for v in b["samples"] if numeric_key55(w)==numeric_key55(v)]
    require(pig_cross == pig["cross_label_equal_positions"] and pig_prior_cross == pig["cross_prior_equal_positions"]
            and len(pig_cross)==pig["summary"]["cross_label_equal_positions"]
            and len(pig_prior_cross)==pig["summary"]["cross_prior_equal_positions"], "pig duplicate scope")
    require(pig["historical_context"][0]["reported_shop_multiplier"] == 8
            and pig["historical_context"][0]["official_economy_verified"] is False
            and all(v["access"] == "INDEX_ONLY_DIRECT_403" for v in pig["historical_context"][1:]), "pig historical evidence limits")
    rat_pin = ("TW-catalogue-30-rat-year.json", "dc3d374a827bd53957e24baf64b5dc12f8496356")
    rat = load(PREFIX + rat_pin[0], rat_pin[1], read)
    no_promotion(rat)
    require(rat["pins"] == horse["pins"] and rat["family_index"]["indexed_pages"] == 29
            and rat["family_index"]["covered_pages"] == 24 and rat["family_index"]["remaining_pages"] == 5
            and not rat["family_index"]["page_coverage_complete"]
            and [r["web_id"] for r in rat["rows"]] == [561,562,563,564]
            and [len(r["samples"]) for r in rat["rows"]] == [4,3,2,3], "rat coverage")
    require([x["blob"] for x in rat["prior"]] == [horse_pin[1],horse2_pin[1],monkey_pin[1],chicken_pin[1],dog_pin[1],pig_pin[1]], "rat prior pins")
    rat_counts = verify_elemental_beast_pair(rat,rat_pin,[None]*4,rats=True)
    require(all(rat["summary"][k] == v for k,v in rat_counts.items())
            and rat_counts["reported_rows"] == 12 and rat_counts["zero_rebirth_level1_rows"] == 9
            and rat_counts["zero_growth_rows"] == 5
            and rat["summary"]["eligible_without_master"] == rat_counts["zero_rebirth_level1_rows"]
            and rat_counts["joint_matches"] == rat_counts["joint_exclusions"] == 0
            and rat["summary"]["official_closures"] == 0, "rat aggregate")
    require(all(not r["candidate_comparisons"] and all(w["conditional_matches"] is None for w in r["samples"])
                and not r["tw_compiled_positions"] for r in rat["rows"]), "rat missing master and carrier scope")
    require(all(w["growth_outside_rounded_fields"] is None and w["birth_outside_fields"] is not None
                for r in rat["rows"] for w in r["samples"] if w["zero_growth_unqualified"]), "rat zero growth boundary")
    require([r["reported_element_points"] for r in rat["rows"]] == [[0,0,6,4],[6,4,0,0],[0,6,4,0],[4,0,0,6]]
            and all([v["face"] for v in r["cn_compiled_positions"]] == [28713+i]*2 for i,r in enumerate(rat["rows"])), "rat elemental and face scope")
    rat_cross = [[a["name"],w["line"],b["name"],v["line"]] for i,a in enumerate(rat["rows"]) for b in rat["rows"][i+1:]
                    for w in a["samples"] for v in b["samples"] if numeric_key55(w)==numeric_key55(v)]
    rat_prior_cross = [[a["name"],w["line"],p["path"],b["name"],v["line"]] for a in rat["rows"] for w in a["samples"]
                          for p,prev in zip(rat["prior"],[horse,horse2,monkey,chicken,dog,pig]) for b in prev["rows"] for v in b["samples"] if numeric_key55(w)==numeric_key55(v)]
    require(rat_cross == rat["cross_label_equal_positions"] and rat_prior_cross == rat["cross_prior_equal_positions"]
            and len(rat_cross)==rat["summary"]["cross_label_equal_positions"]
            and len(rat_prior_cross)==rat["summary"]["cross_prior_equal_positions"], "rat duplicate scope")
    require(rat["historical_context"][0]["unresolved_label"] == {"catalogue":"米多亞","guide":"米亞多","identity_verified":False}
            and rat["historical_context"][0]["official_economy_verified"] is False, "rat name conflict")
    dragon_pin = ("TW-catalogue-30-dragon-year-and-coverage.json", "3aba358c3631dbbe7472983f951698994dc45e92")
    dragon = load(PREFIX + dragon_pin[0], dragon_pin[1], read)
    no_promotion(dragon)
    require(dragon["pins"] == horse["pins"] and dragon["family_index"]["indexed_pages"] == 29
            and dragon["family_index"]["covered_pages"] == 29 and dragon["family_index"]["remaining_pages"] == 0
            and dragon["family_index"]["page_coverage_complete"]
            and [r["web_id"] for r in dragon["rows"]] == [571,572,573,574,575]
            and [len(r["samples"]) for r in dragon["rows"]] == [60,25,35,13,23], "dragon coverage")
    require([x["blob"] for x in dragon["prior"]] == [horse_pin[1],horse2_pin[1],monkey_pin[1],chicken_pin[1],dog_pin[1],pig_pin[1],rat_pin[1]], "dragon prior pins")
    dragon_counts = verify_elemental_beast_pair(dragon,dragon_pin,[None]*5,dragons=True)
    require(all(dragon["summary"][k] == v for k,v in dragon_counts.items())
            and dragon_counts["reported_rows"] == 156 and dragon_counts["zero_rebirth_level1_rows"] == 71
            and dragon_counts["non_level1_rows"] == 1 and dragon_counts["zero_growth_rows"] == 4
            and dragon_counts["joint_matches"] == dragon_counts["joint_exclusions"] == 0
            and dragon["summary"]["official_closures"] == 0, "dragon aggregate")
    require(all(not r["candidate_comparisons"] and not r["cn_compiled_positions"] and not r["tw_compiled_positions"]
                and all(w["conditional_matches"] is None for w in r["samples"]) for r in dragon["rows"]), "dragon missing carriers")
    require(dragon["rows"][3]["samples"][8]["level"] == 124 and dragon["rows"][3]["samples"][8]["birth_outside_fields"] is None
            and dragon["rows"][3]["samples"][8]["growth_outside_rounded_fields"] is None, "dragon level 124 scope")
    dragon_cross = [[a["name"],w["line"],b["name"],v["line"]] for i,a in enumerate(dragon["rows"]) for b in dragon["rows"][i+1:]
                    for w in a["samples"] for v in b["samples"] if numeric_key55(w)==numeric_key55(v)]
    dragon_prior_cross = [[a["name"],w["line"],p["path"],b["name"],v["line"]] for a in dragon["rows"] for w in a["samples"]
                          for p,prev in zip(dragon["prior"],[horse,horse2,monkey,chicken,dog,pig,rat]) for b in prev["rows"] for v in b["samples"] if numeric_key55(w)==numeric_key55(v)]
    require(dragon_cross == dragon["cross_label_equal_positions"] and dragon_prior_cross == dragon["cross_prior_equal_positions"], "dragon duplicate scope")
    category30_rows = [r for batch in (horse,horse2,monkey,chicken,dog,pig,rat,dragon) for r in batch["rows"]]
    coverage30 = {"page_count":len(category30_rows),"web_ids":[r["web_id"] for r in category30_rows],
                  "labels":[r["name"] for r in category30_rows],"reported_rows":sum(len(r["samples"]) for r in category30_rows),
                  "within_label_distinct_tuples":sum(r["summary"]["distinct_tuples"] for r in category30_rows),
                  "pages_with_master_candidates":sum(bool(r["candidate_comparisons"]) for r in category30_rows),
                  "pages_with_cn_compiled_positions":sum(bool(r["cn_compiled_positions"]) for r in category30_rows),
                  "pages_with_tw_compiled_positions":sum(bool(r["tw_compiled_positions"]) for r in category30_rows),"official_closures":0}
    require(coverage30 == dragon["coverage"] and len(set(coverage30["web_ids"])) == 29 and coverage30["reported_rows"] == 653, "category30 source reconciliation")
    wolf_pin = ("TW-catalogue-35-wolf-water.json", "dadccab8971b3f33dc1f3d8da76713bcbe8e3a77")
    wolf = load(PREFIX + wolf_pin[0], wolf_pin[1], read)
    no_promotion(wolf)
    require(wolf["prior_completed_category"]["blob"] == dragon_pin[1]
            and wolf["family_index"]["indexed_pages"] == 10 and wolf["family_index"]["covered_pages"] == 1
            and wolf["family_index"]["remaining_pages"] == 9 and not wolf["family_index"]["page_coverage_complete"], "wolf index coverage")
    wolf_counts = verify_elemental_beast_pair(wolf,wolf_pin,[982],wolves=True)
    require(all(wolf["summary"][k] == v for k,v in wolf_counts.items())
            and wolf_counts["reported_rows"] == 82 and wolf_counts["zero_rebirth_level1_rows"] == 46
            and wolf_counts["joint_matches"] == 26 and wolf_counts["joint_exclusions"] == 20
            and wolf_counts["non_level1_rows"] == 4 and wolf["summary"]["official_closures"] == 0, "wolf aggregate")
    w=wolf["rows"][0]
    require(w["web_id"]==241 and w["samples"][-1]["level"]==0 and w["samples"][-1]["panel"]==[0]*4
            and w["samples"][-1]["conditional_matches"] is None and w["samples"][37]["reported_growth"][0]==4.29, "wolf anomalies")
    elemental_pin = ("TW-catalogue-35-wolf-elemental.json", "5dbbeb11bf4bc364527ae4f0ce417ec01ad385b3")
    elemental = load(PREFIX + elemental_pin[0], elemental_pin[1], read)
    no_promotion(elemental)
    require(elemental["prior"]["blob"] == wolf_pin[1] and elemental["prior"]["web_ids"] == [241]
            and elemental["pins"] == wolf["pins"] and elemental["family_index"]["covered_pages"] == 4
            and elemental["family_index"]["remaining_pages"] == 6 and not elemental["family_index"]["page_coverage_complete"], "elemental wolves coverage")
    require([r["web_id"] for r in elemental["rows"]] == [242,243,244], "elemental wolf pages")
    ec = verify_elemental_beast_pair(elemental,elemental_pin,[983,984,981],wolves=True)
    require(all(elemental["summary"][k] == v for k,v in ec.items())
            and ec["reported_rows"] == 151 and ec["zero_rebirth_level1_rows"] == 81
            and elemental["summary"]["element_conflicts"] == 1 and elemental["summary"]["official_closures"] == 0, "elemental wolf aggregate")
    require([r["candidate_comparisons"][0]["master_elements"] for r in elemental["rows"]] == [[0,0,90,10],[10,0,0,90],[90,10,0,0]]
            and elemental["rows"][2]["reported_element_points"] == [9,0,0,1]
            and elemental["rows"][0]["reported_growth_bounds"][0][1] == 113.974
            and elemental["rows"][1]["reported_growth_bounds"][0][0] == 0.606
            and elemental["rows"][2]["samples"][0]["reported_growth"][2] == 0.42, "elemental wolf conflicts")
    require([[x["name"] for x in r["cn_compiled_positions"]] for r in elemental["rows"]] == [["法亚巴肯"]*2,["奇欧巴肯"]*2,["格林巴肯"]*2], "elemental wolf CN label aliases")
    sirius_pin = ("TW-catalogue-35-sirius-wolves.json", "316cf7fb3fd5fb4006e638f1234b33c9ac4baf73")
    sirius = load(PREFIX + sirius_pin[0], sirius_pin[1], read)
    no_promotion(sirius)
    require(sirius["prior"]["blob"] == elemental_pin[1] and sirius["prior"]["web_ids"] == [241,242,243,244]
            and sirius["pins"] == wolf["pins"] and sirius["family_index"]["covered_pages"] == 7
            and sirius["family_index"]["remaining_web_ids"] == [390,391,424]
            and not sirius["family_index"]["page_coverage_complete"], "sirius coverage")
    require([r["web_id"] for r in sirius["rows"]] == [526,527,543], "sirius exact pages")
    sc = verify_elemental_beast_pair(sirius,sirius_pin,[None,None,None],sirius=True)
    require(all(sirius["summary"][k] == v for k,v in sc.items())
            and sc["reported_rows"] == 37 and sc["zero_rebirth_level1_rows"] == 14
            and sc["joint_matches"] == sc["joint_exclusions"] == sirius["summary"]["official_closures"] == 0, "sirius aggregate")
    require([[x["name"] for x in r["cn_compiled_positions"]] for r in sirius["rows"]] == [["阔米尔"]*2,["阔尔达"]*2,["怀肯沃"]*2]
            and [[x["face"] for x in r["cn_compiled_positions"]] for r in sirius["rows"]] == [[28678]*2,[28679]*2,[28695]*2], "sirius carrier aliases")
    finalwolf_pin = ("TW-catalogue-35-final-wolves-and-coverage.json", "8d82fa6eb5f993411d5f9bd982815685e3ff8896")
    finalwolf = load(PREFIX + finalwolf_pin[0], finalwolf_pin[1], read)
    no_promotion(finalwolf)
    require([v["blob"] for v in finalwolf["prior"]] == [wolf_pin[1],elemental_pin[1],sirius_pin[1]]
            and finalwolf["pins"] == wolf["pins"] and finalwolf["family_index"]["covered_pages"] == 10
            and finalwolf["family_index"]["remaining_pages"] == 0 and finalwolf["family_index"]["page_coverage_complete"], "final wolf index")
    require([r["web_id"] for r in finalwolf["rows"]] == [390,391,424], "final wolf pages")
    fc = verify_elemental_beast_pair(finalwolf,finalwolf_pin,[146,145,150],finalwolves=True)
    require(all(finalwolf["summary"][k] == v for k,v in fc.items()) and fc["reported_rows"] == 211
            and finalwolf["summary"]["capacity_conflicts"] == 2 and finalwolf["summary"]["skill_count_conflicts"] == 1
            and finalwolf["summary"]["official_closures"] == 0, "final wolf aggregate")
    require(finalwolf["rows"][0]["samples"][27]["reported_growth"][2] == 10
            and finalwolf["rows"][1]["samples"][4]["reported_growth"][1] == 0.14
            and [r["summary"]["non_level1_rows"] for r in finalwolf["rows"]] == [0,2,3], "final wolf literal anomalies")
    allwolves = sorted([r for batch in (wolf,elemental,sirius,finalwolf) for r in batch["rows"]],key=lambda r:r["web_id"])
    wc = {"web_ids":[r["web_id"] for r in allwolves],"reported_rows":sum(r["summary"]["reported_rows"] for r in allwolves),
          "distinct_tuples":sum(r["summary"]["distinct_tuples"] for r in allwolves),
          "pages_with_master_candidates":sum(bool(r["candidate_comparisons"]) for r in allwolves),
          "pages_with_cn_compiled_positions":sum(bool(r["cn_compiled_positions"]) for r in allwolves),
          "pages_with_tw_compiled_positions":sum(bool(r["tw_compiled_positions"]) for r in allwolves),"official_closures":0}
    require(wc == finalwolf["coverage"] and wc["web_ids"] == [241,242,243,244,390,391,424,526,527,543]
            and wc["reported_rows"] == 481, "full wolf coverage reconciliation")
    special_pin = ("TW-catalogue-44-special-first.json", "1db3ec395d6c4c896f80afe21d8ebf229c1062f6")
    special = load(PREFIX + special_pin[0], special_pin[1], read)
    no_promotion(special)
    require(special["prior_completed_category"]["blob"] == finalwolf_pin[1]
            and special["pins"] == wolf["pins"] and special["family_index"]["indexed_pages"] == 26
            and special["family_index"]["covered_pages"] == 3 and special["family_index"]["remaining_pages"] == 23
            and not special["family_index"]["page_coverage_complete"], "special44 index")
    require([r["web_id"] for r in special["rows"]] == [240,247,248], "special44 pages")
    spc = verify_elemental_beast_pair(special,special_pin,[968,1049,1050],special44=True)
    require(all(special["summary"][k] == v for k,v in spc.items()) and spc["reported_rows"] == 69
            and special["summary"]["official_closures"] == 0, "special44 aggregate")
    negative = [w for r in special["rows"] for w in r["samples"] if any(v<0 for v in w["panel"])]
    require(len(negative) == special["summary"]["negative_panel_positions"] == 2
            and sum(w["rebirth"]==0 and w["level"]==1 for w in negative) == special["summary"]["eligible_negative_panel_positions"] == 1
            and [w["line"] for w in negative] == [123,125]
            and all(w["conditional_matches"] is None and w["birth_outside_fields"] is None for w in negative), "special44 sentinel boundary")
    require([[x["name"] for x in r["cn_compiled_positions"]] for r in special["rows"]] == [["艾迪希洛"]*2,["米鲁多"]*2,["多鲁多"]*2], "special44 CN aliases")
    special2_pin = ("TW-catalogue-44-special-second.json", "5d055b4e45e3517e42ef016f9e0db739f96aa2da")
    special2 = load(PREFIX + special2_pin[0], special2_pin[1], read)
    no_promotion(special2)
    require(special2["prior"]["blob"] == special_pin[1] and special2["pins"] == special["pins"]
            and special2["family_index"]["covered_pages"] == 6 and special2["family_index"]["remaining_pages"] == 20
            and not special2["family_index"]["page_coverage_complete"], "special44 second index")
    require([r["web_id"] for r in special2["rows"]] == [249,373,379], "special44 second pages")
    total44b=Counter()
    for i,r in enumerate(special2["rows"]):
        src=special2["sources"][i]
        cs=r["candidate_comparisons"]
        require(src["id"]==r["source_id"] and src["page_sample_coverage_complete"] and src["date"] is None
                and src["access"]=="DIRECT_WEB_TEXT_READ" and src["summary_lines"]==[83,88], "special44 second source")
        require(r["reported_capacity"]==[5,None,None][i] and r["reported_initial_skills"]==["攻擊","防禦"]+(["狂暴攻擊"] if i==0 else [])
                and r["reported_acquisition_context"]=={"kind":"EVENT_OR_DOJO_REPORTED","literal":["勇者大亂鬥活動取得、魔法道館二取得","魔法道場二","魔法道場一"][i],"capture_verified":False}, "special44 second fields")
        require([c["template_id"] for c in cs]==[[169,1051],[109],[108]][i] and r["master_exact_label_matches"]==len(cs), "special44 second candidates")
        ts=[]
        for j,c in enumerate(cs):
            require(c["master_blob"]==MASTER and c["conditional_blob"]==special2["pins"]["conditional"] and c["master_name"]==r["name"]
                    and c["element_agreement"] is True and c["counts_are_probabilities"] is False
                    and c["master_skill_ids"]==([1,2,541] if i==j==0 else [1,2])
                    and c["master_capacity"]==[5,6,6][i] and c["capacity_agreement"] is (True if i==0 else None)
                    and c["master_client_join_status"]==("NAME_ONLY_IN_TW85_GRID" if i==0 else "TW85_NATIVE_SAME_GRAPHIC_NAME"), "special44 second candidate boundary")
            t=Counter()
            for offsets in product(range(-2,3),repeat=4):
                for a in range(11):
                    for b in range(11-a):
                        for d in range(11-a-b):
                            v,s1,t1,q=[(x+y+z)*c["initnum"] for x,y,z in zip(c["base"],offsets,(a,b,d,10-a-b-d))]
                            hp=unpack("<f",pack("<f",(4*v+s1+t1+q)*.01))[0]
                            t[(int(hp),int(s1*.01+t1*.01*.1+v*.01*.1+q*.01*.05),int(t1*.01+s1*.01*.1+v*.01*.1+q*.01*.05),int(q*.01))]+=1
            require(sum(t.values())==c["compositions"]==178750 and len(t)==c["distinct_panels"]
                    and [[min(p[k] for p in t),max(p[k] for p in t)] for k in range(4)]==c["bounds"], "special44 second replay")
            ts.append(t)
        require(i!=0 or ts[0]==ts[1], "special44 bull numeric variants")
        for k,n,pin in (("cn_compiled_positions",2,"cn_album"),("tw_compiled_positions",4,"tw_album")):
            require(len(r[k])==n and all(v["blob"]==special2["pins"][pin] and re.fullmatch("[0-9a-f]{64}",v["row_sha256"]) for v in r[k]), "special44 second carriers")
        seen44b={}
        counts=Counter({k:0 for k in r["summary"]})
        for j,w in enumerate(r["samples"]):
            require(w["line"]==92+j, "special44 second line")
            key=numeric_key55(w)
            require(w["exact_duplicate_of_line"]==seen44b.get(key), "special44 second duplicate")
            seen44b.setdefault(key,w["line"])
            eligible=w["rebirth"]==0 and w["level"]==1
            zero=not any(w["reported_growth"])
            birth=[not lo<=v<=hi for v,(lo,hi) in zip(w["panel"],r["reported_birth_bounds"])] if eligible else None
            growth=[not cents(lo)<=cents(v)<=cents(hi) for v,(lo,hi) in zip(w["reported_growth"],r["reported_growth_bounds"])] if eligible and not zero else None
            delta=sum(cents(x) for x in w["reported_growth"][1:])-cents(w["reported_total"])
            match=[t[tuple(w["panel"])] for t in ts] if eligible else None
            require((birth,growth,zero,delta,match)==(w["birth_outside_fields"],w["growth_outside_rounded_fields"],w["zero_growth_unqualified"],w["total_delta_hundredths"],w["conditional_matches_by_candidate"]), "special44 second numeric")
            counts["reported_rows"]+=1
            counts["zero_rebirth_level1_rows"]+=eligible
            counts["non_level1_rows"]+=w["level"]!=1
            counts["zero_growth_rows"]+=zero
            counts["birth_conflict_rows"]+=bool(birth and any(birth))
            counts["growth_conflict_rows"]+=bool(growth and any(growth))
            counts["printed_total_differences"]+=delta!=0
            counts["joint_matches"]+=match is not None and any(match)
            counts["joint_exclusions"]+=match is not None and not any(match)
        counts["distinct_tuples"]=len(seen44b)
        require(dict(counts)==r["summary"] and src["sample_lines"]==[92,91+len(r["samples"])], "special44 second totals")
        total44b.update(counts)
        add(special2_pin,"rows",i,r,src,"PLAYER_CATALOGUE_FAMILY_CONTEXT",r["name"],[{k:c[k] for k in ("template_id","row_sha256","master_blob","role")} for c in cs])
    require(all(special2["summary"][k]==v for k,v in total44b.items()) and total44b["reported_rows"]==23
            and special2["summary"]["master_candidates"]==4 and special2["summary"]["blank_capacity_pages"]==2
            and special2["summary"]["official_closures"]==0, "special44 second aggregate")
    special3_pin = ("TW-catalogue-44-special-third.json", "22a8496ef6853f034979f843f1c10da1399e2fb1")
    special3 = load(PREFIX + special3_pin[0], special3_pin[1], read)
    no_promotion(special3)
    require(special3["prior"]["blob"] == special2_pin[1] and special3["pins"] == special["pins"]
            and special3["family_index"]["covered_pages"] == 10 and special3["family_index"]["remaining_pages"] == 16
            and not special3["family_index"]["page_coverage_complete"], "special44 third index")
    require([r["web_id"] for r in special3["rows"]] == [389,401,406,407], "special44 third pages")
    s3c = verify_elemental_beast_pair(special3,special3_pin,[110,160,177,176],special44c=True)
    require(all(special3["summary"][k] == v for k,v in s3c.items()) and s3c["reported_rows"] == 99
            and special3["summary"]["capacity_conflicts"] == 1 and special3["summary"]["official_closures"] == 0, "special44 third totals")
    require([r["reported_growth_bounds"][0][0] for r in special3["rows"][2:]] == [0.322,0.654]
            and special3["rows"][2]["samples"][20]["reported_growth"][0] == 0.32
            and special3["rows"][3]["samples"][17]["reported_growth"][0] == 0.65, "special44 third literal anomaly")
    require([[x["name"] for x in r["cn_compiled_positions"]] for r in special3["rows"]] == [["里德尔"]*2,["伦迪"]*2,["哈沃斯"]*2,["哈沃恩"]*2], "special44 third CN aliases")
    special4_pin = ("TW-catalogue-44-special-fourth.json", "5dde55e844c2c67e9403aeea56b472edb8c2dedb")
    special4 = load(PREFIX + special4_pin[0], special4_pin[1], read)
    no_promotion(special4)
    require(special4["prior"]["blob"] == special3_pin[1] and special4["pins"] == special["pins"]
            and special4["family_index"]["covered_pages"] == 14 and special4["family_index"]["remaining_pages"] == 12
            and not special4["family_index"]["page_coverage_complete"], "special44 fourth index")
    require([r["web_id"] for r in special4["rows"]] == [428,429,430,431], "special44 fourth pages")
    s4c = verify_elemental_beast_pair(special4,special4_pin,[1186,1187,None,None],special44d=True)
    require(all(special4["summary"][k] == v for k,v in s4c.items()) and s4c["reported_rows"] == 149
            and special4["summary"]["master_missing_pages"] == 2 and special4["summary"]["graphic_other_name_pages"] == 2
            and special4["summary"]["official_closures"] == 0, "special44 fourth totals")
    require(special4["rows"][1]["samples"][-1]["rebirth"] == 5 and special4["rows"][3]["summary"]["zero_growth_rows"] == 2
            and all(w["conditional_matches"] is None for r in special4["rows"][2:] for w in r["samples"]), "special44 fourth anomaly and missing candidate")
    require([[x["name"] for x in r["cn_compiled_positions"]] for r in special4["rows"]] == [["奈坎特"]*2,["奈宇罗"]*2,["卡芙娜"]*2,["卡萝丽"]*2], "special44 fourth CN aliases")
    special5_pin = ("TW-catalogue-44-special-fifth.json", "b51cea2abbdd753474aad0b9979399790573786e")
    special5 = load(PREFIX + special5_pin[0], special5_pin[1], read)
    no_promotion(special5)
    require(special5["prior"]["blob"] == special4_pin[1] and special5["pins"] == special["pins"]
            and special5["family_index"]["covered_pages"] == 18 and special5["family_index"]["remaining_pages"] == 8
            and not special5["family_index"]["page_coverage_complete"], "special44 fifth index")
    require([r["web_id"] for r in special5["rows"]] == [491,492,502,503], "special44 fifth pages")
    s5c = verify_elemental_beast_pair(special5,special5_pin,[None,None,None,None],special44e=True)
    require(all(special5["summary"][k] == v for k,v in s5c.items()) and s5c["reported_rows"] == 196
            and special5["summary"]["master_missing_pages"] == 4 and special5["summary"]["official_closures"] == 0
            and all(w["conditional_matches"] is None for r in special5["rows"] for w in r["samples"]), "special44 fifth totals")
    require(special5["rows"][2]["reported_growth_bounds"][0][1] == 158
            and special5["rows"][1]["samples"][7]["reported_growth"][3] == 11.39
            and special5["rows"][2]["samples"][7]["reported_growth"][2] == 10
            and special5["rows"][2]["samples"][-4]["panel"][0] == 230, "special44 fifth literal anomalies")
    require([[x["name"] for x in r["cn_compiled_positions"]] for r in special5["rows"]] == [["卡克亚斯"]*2,["卡克戴蒙"]*2,["杜洛库玛"]*2,["希库玛"]*2], "special44 fifth CN aliases")
    special6_pin = ("TW-catalogue-44-special-final.json", "dcdfd179b21e315f92e83f7e4be8b2c74c78f9c3")
    special6 = load(PREFIX + special6_pin[0], special6_pin[1], read)
    no_promotion(special6)
    require([v["blob"] for v in special6["prior"]] == [special_pin[1],special2_pin[1],special3_pin[1],special4_pin[1],special5_pin[1]]
            and special6["pins"] == special["pins"] and special6["family_index"]["covered_pages"] == 26
            and special6["family_index"]["remaining_pages"] == 0 and special6["family_index"]["page_coverage_complete"], "special44 final index")
    require([r["web_id"] for r in special6["rows"]] == [565,566,578,579,580,581,584,585], "special44 final pages")
    s6c = verify_elemental_beast_pair(special6,special6_pin,[None]*8,special44f=True)
    require(all(special6["summary"][k] == v for k,v in s6c.items()) and s6c["reported_rows"] == 63
            and special6["summary"]["master_missing_pages"] == 8 and special6["summary"]["blank_capacity_pages"] == 3
            and special6["summary"]["official_closures"] == 0, "special44 final totals")
    require(special6["rows"][6]["samples"][1]["reported_growth"][2] == 14
            and special6["rows"][2]["reported_growth_bounds"][0][0] == 0.829
            and special6["rows"][4]["samples"][2]["level"] == 125
            and special6["rows"][4]["reported_mechanic_context"]["interval_hours"] == 12
            and special6["rows"][0]["reported_mechanic_context"]["source_name_conflict"]
            and all(w["conditional_matches"] is None for r in special6["rows"] for w in r["samples"]), "special44 final literal boundaries")
    allspecial=[r for batch in (special,special2,special3,special4,special5,special6) for r in batch["rows"]]
    require([r["name"] for r in allspecial] == special6["family_index"]["labels"]
            and len({r["web_id"] for r in allspecial}) == 26, "special44 index reconciliation")
    require(special6["coverage"] == {"web_ids":[r["web_id"] for r in allspecial],
            "reported_rows":sum(r["summary"]["reported_rows"] for r in allspecial),
            "within_label_distinct_tuples":sum(r["summary"]["distinct_tuples"] for r in allspecial),
            "pages_with_master_candidates":sum(bool(r["candidate_comparisons"]) for r in allspecial),
            "master_candidate_references":sum(len(r["candidate_comparisons"]) for r in allspecial),
            "pages_with_cn_compiled_positions":sum(bool(r["cn_compiled_positions"]) for r in allspecial),
            "pages_with_tw_compiled_positions":sum(bool(r["tw_compiled_positions"]) for r in allspecial),
            "blank_capacity_pages":sum(r["reported_capacity"] is None for r in allspecial),"official_closures":0}
            and special6["coverage"]["reported_rows"] == 599, "special44 full category aggregate")
    sea29_pin = ("TW-catalogue-29-lost-sea-first.json", "8c0a6f0f38898615c6b124c0ed236c08b3124596")
    sea29_first = load(PREFIX + sea29_pin[0], sea29_pin[1], read)
    no_promotion(sea29_first)
    require(sea29_first["prior_completed_category"]["blob"] == special6_pin[1] and sea29_first["pins"] == special["pins"]
            and sea29_first["family_index"]["indexed_pages"] == 19 and sea29_first["family_index"]["covered_pages"] == 3
            and sea29_first["family_index"]["remaining_pages"] == 16 and not sea29_first["family_index"]["page_coverage_complete"], "sea29 first index")
    require([r["web_id"] for r in sea29_first["rows"]] == [307,308,309], "sea29 first pages")
    sea29c = verify_elemental_beast_pair(sea29_first,sea29_pin,[1110,1109,1111],sea29=True)
    require(all(sea29_first["summary"][k] == v for k,v in sea29c.items()) and sea29c["reported_rows"] == 46
            and sea29_first["summary"]["element_conflicts"] == sea29_first["summary"]["capacity_conflicts"] == 1
            and sea29_first["summary"]["empty_sample_pages"] == 1 and sea29_first["summary"]["official_closures"] == 0, "sea29 first totals")
    require(sea29_first["rows"][1]["reported_growth_bounds"] == [[0,0]]*4
            and sea29_first["rows"][1]["samples"][0]["zero_growth_unqualified"]
            and not sea29_first["rows"][2]["samples"] and sea29_first["sources"][2]["sample_lines"] is None
            and sea29_first["rows"][2]["reported_birth_bounds"][0][1] < sea29_first["rows"][2]["candidate_comparisons"][0]["bounds"][0][0], "sea29 missing or incompatible numeric evidence")
    sea29b_pin = ("TW-catalogue-29-lost-sea-second.json", "56854d4304f3720b1456a6c72aa18f09f360940b")
    sea29_second = load(PREFIX + sea29b_pin[0], sea29b_pin[1], read)
    no_promotion(sea29_second)
    require(sea29_second["prior"]["blob"] == sea29_pin[1] and sea29_second["pins"] == sea29_first["pins"]
            and sea29_second["family_index"]["covered_pages"] == 9 and sea29_second["family_index"]["remaining_pages"] == 10
            and not sea29_second["family_index"]["page_coverage_complete"], "sea29 second index")
    require([r["web_id"] for r in sea29_second["rows"]] == [310,322,323,325,326,327], "sea29 second pages")
    sea29bc = verify_elemental_beast_pair(sea29_second,sea29b_pin,[1112,1104,1082,1083,1084,1085],sea29b=True)
    require(all(sea29_second["summary"][k] == v for k,v in sea29bc.items()) and sea29bc["reported_rows"] == 8
            and sea29_second["summary"]["blank_range_pages"] == 3 and sea29_second["summary"]["blank_capacity_pages"] == 4
            and sea29_second["summary"]["empty_sample_pages"] == sea29_second["summary"]["script_variant_candidates"] == 1
            and sea29_second["summary"]["official_closures"] == 0, "sea29 second totals")
    require(sea29_second["rows"][4]["name"] == "奥特普" and sea29_second["rows"][4]["candidate_comparisons"][0]["master_name"] == "奧特普"
            and sea29_second["sources"][4]["summary_lines"] == [63,66]
            and sea29_second["rows"][0]["reported_birth_bounds"][0][1] < sea29_second["rows"][0]["candidate_comparisons"][0]["bounds"][0][0]
            and not sea29_second["rows"][5]["samples"], "sea29 second script variant and missing or conflicting range")
    sea29_final_pin = ("TW-catalogue-29-lost-sea-final.json", "f3000329f928ffb33e839dcb21290a885c80af84")
    final = load(PREFIX + sea29_final_pin[0], sea29_final_pin[1], read)
    no_promotion(final)
    require(final["pins"] == sea29_first["pins"] and [p["blob"] for p in final["prior"]] == [sea29_pin[1],sea29b_pin[1]], "sea29 final dependencies")
    require([r["web_id"] for r in final["rows"]] == [330,331,332,335,336,339,340,341,351,352], "sea29 final pages")
    all_sea = sea29_first["rows"] + sea29_second["rows"] + final["rows"]
    require(final["family_index"]["labels"] == [r["name"] for r in all_sea] and len({r["web_id"] for r in all_sea}) == 19
            and final["family_index"]["page_coverage_complete"] and final["family_index"]["remaining_pages"] == 0, "sea29 full index")
    sources = {x["id"]:x for x in final["sources"]}
    totals = Counter()
    for i, r in enumerate(final["rows"]):
        src = sources[r["source_id"]]
        require(src["url"] == r["url"] and sum(r["reported_element_points"]) == 10 and r["reported_initial_skills"] == ["攻擊","防禦"], "sea29 final source")
        require(r["master_exact_label_matches"] == len(r["candidate_comparisons"]) == 1, "sea29 final candidate count")
        c = r["candidate_comparisons"][0]
        require(c["template_id"] == [1091,1089,1090,1072,1071,1105,1106,1097,1095,1096][i]
                and c["master_pointer"] == ["pet_flag_1_field_projections",[430,428,429,413,412,440,441,434,432,433][i]]
                and c["conditional_pointer"] == ["rows",c["master_pointer"][1]]
                and c["master_name"] == r["name"] and c["master_blob"] == MASTER
                and c["conditional_blob"] == final["pins"]["conditional"] and c["counts_are_probabilities"] is False
                and c["master_skill_ids"] == [1,2] and c["element_agreement"] is True
                and c["master_elements"] == [10*v for v in r["reported_element_points"]], "sea29 final candidate pins")
        require(c["master_capacity"] == [6,4,4,5,5,6,6,6,5,5][i]
                and c["capacity_agreement"] is (None if r["reported_capacity"] is None else r["reported_capacity"] == c["master_capacity"])
                and c["master_client_join_status"] == "TW85_NATIVE_SAME_GRAPHIC_NAME"
                and c["master_native_graphic_names"] == {p:r["name"] for p in ("sa.exe","sb.exe","sc.exe","sd.exe")}, "sea29 final capacity/graphic boundary")
        tally = Counter()
        for offsets in product(range(-2,3),repeat=4):
            for a in range(11):
                for b in range(11-a):
                    for d in range(11-a-b):
                        v,s,t,q = [(x+y+z)*c["initnum"] for x,y,z in zip(c["base"],offsets,(a,b,d,10-a-b-d))]
                        hp = unpack("<f",pack("<f",(4*v+s+t+q)*.01))[0]
                        tally[(int(hp),int(s*.01+t*.01*.1+v*.01*.1+q*.01*.05),
                               int(t*.01+s*.01*.1+v*.01*.1+q*.01*.05),int(q*.01))] += 1
        require(sum(tally.values()) == c["compositions"] == 178750 and len(tally) == c["distinct_panels"]
                and [[min(p[k] for p in tally),max(p[k] for p in tally)] for k in range(4)] == c["bounds"], "sea29 final conditional replay")
        cn_name = {"瑪那斯":"玛那斯","羅多克雷":"罗多克雷","羅特克拉":"罗特克拉"}.get(r["name"],r["name"])
        for key,n,pin,name in (("cn_compiled_positions",2,"cn_album",cn_name),("tw_compiled_positions",4,"tw_album",r["name"])):
            require(len(r[key]) == n and all(v["blob"] == final["pins"][pin] and v["name"] == name
                    and re.fullmatch("[0-9a-f]{64}",v["row_sha256"]) for v in r[key]), "sea29 final carrier")
        seen_samples = {}
        counts = Counter({k:0 for k in r["summary"]})
        start = 85 if r["web_id"] == 351 else 84
        for j,w in enumerate(r["samples"]):
            require(w["line"] == start+j, "sea29 final source line")
            key = numeric_key55(w)
            require(w["exact_duplicate_of_line"] == seen_samples.get(key), "sea29 final duplicate")
            seen_samples.setdefault(key,w["line"])
            eligible = w["rebirth"] == 0 and w["level"] == 1
            zero = not any(w["reported_growth"])
            birth = [not lo<=v<=hi for v,(lo,hi) in zip(w["panel"],r["reported_birth_bounds"])] if eligible and r["reported_birth_bounds"] is not None else None
            growth = [not cents(lo)<=cents(v)<=cents(hi) for v,(lo,hi) in zip(w["reported_growth"],r["reported_growth_bounds"])] if eligible and not zero and r["reported_growth_bounds"] is not None else None
            delta = sum(cents(x) for x in w["reported_growth"][1:])-cents(w["reported_total"])
            match = tally[tuple(w["panel"])] if eligible else None
            require((birth,growth,zero,delta,match) == (w["birth_outside_fields"],w["growth_outside_rounded_fields"],w["zero_growth_unqualified"],w["total_delta_hundredths"],w["conditional_matches"]), "sea29 final sample replay")
            counts["reported_rows"] += 1
            counts["zero_rebirth_level1_rows"] += eligible
            counts["non_level1_rows"] += w["level"] != 1
            counts["zero_growth_rows"] += zero
            counts["birth_conflict_rows"] += bool(birth and any(birth))
            counts["growth_conflict_rows"] += bool(growth and any(growth))
            counts["printed_total_differences"] += delta != 0
            counts["joint_matches"] += match is not None and match>0
            counts["joint_exclusions"] += match == 0
        counts["distinct_tuples"] = len(seen_samples)
        require(dict(counts) == r["summary"] and src["sample_lines"] == ([start,start+len(r["samples"])-1] if r["samples"] else None), "sea29 final page counts")
        totals.update(counts)
        add(sea29_final_pin,"rows",i,r,src,"PLAYER_CATALOGUE_FAMILY_CONTEXT",r["name"],[{k:c[k] for k in ("template_id","row_sha256","master_blob","role")}])
    require(all(final["summary"][k] == v for k,v in totals.items())
            and (totals["reported_rows"],totals["distinct_tuples"],totals["joint_matches"],totals["joint_exclusions"]) == (117,111,57,10)
            and final["summary"]["official_closures"] == 0, "sea29 final totals")
    require(final["full_family_summary"] == {"pages":19,"sample_positions":sum(len(r["samples"]) for r in all_sea),
            "distinct_within_label_tuples":sum(r["summary"]["distinct_tuples"] for r in all_sea),
            "candidate_pages":sum(bool(r["candidate_comparisons"]) for r in all_sea),
            "cn_carrier_pages":sum(bool(r["cn_compiled_positions"]) for r in all_sea),
            "tw_carrier_pages":sum(bool(r["tw_compiled_positions"]) for r in all_sea),"official_closures":0}, "sea29 full coverage")
    locks_pin = ("TW-catalogue-28-locks.json","e133e455c09ea1f02d057218a88e64ed08a9dcb5")
    locks_full_pin = ("TW-catalogue-28-217-full-sample-delta.json", "d0a7aea2534f7f951dc7efe442598a714ce92758")
    locks_acquisition_pin = ("TW-catalogue-28-saved-acquisition-crosscheck.json", "0d210fde8b80ce60c390b56f05cfec51fcb0c98e")
    locks = load(PREFIX + locks_pin[0],locks_pin[1],read)
    locks_full = load(PREFIX + locks_full_pin[0], locks_full_pin[1], read)
    locks_acquisition = load(PREFIX + locks_acquisition_pin[0], locks_acquisition_pin[1], read)
    no_promotion(locks)
    no_promotion(locks_full)
    no_promotion(locks_acquisition)
    acquisition_inputs = locks_acquisition["inputs"]
    archive = json.loads(read("imports/active-atlas-dependencies-r1.json"))["archive"]
    archive_files = {pin["path"]: (pin["git_blob_sha"], pin["bytes"]) for pin in archive["files"]}
    require(acquisition_inputs["catalogue"] == {"path": PREFIX + locks_pin[0], "git_blob": locks_pin[1]}
            and acquisition_inputs["archive"] == {k: archive[k] for k in ("repository", "commit", "tree")}
            and len(acquisition_inputs["archive_files"]) == 6
            and all(archive_files.get(pin["path"]) == (pin["git_blob_sha"], pin["bytes"])
                    for pin in acquisition_inputs["archive_files"].values())
            and len(locks_acquisition["rows"]) == len(locks["rows"]), "locks acquisition source pins")
    require(locks_full["prior"]["path"] == PREFIX + locks_pin[0]
            and locks_full["prior"]["git_blob"] == locks_pin[1]
            and locks_full["prior"]["row_pointer"] == ["rows", 0]
            and locks_full["web_id"] == 217 and locks_full["family_coverage"]["complete_tables"] == 8
            and locks_full["source"]["sample_ordinals"] == [1, 2508]
            and locks_full["replay"]["official_closures"] == 0, "locks current table references")
    require(locks["pins"] == final["pins"] and locks["legacy_prior"]["blob"] == "5763173f41dd9c7216c548d86fcdc73240b42b84", "locks pins")
    legacy = load(locks["legacy_prior"]["path"],locks["legacy_prior"]["blob"],read)
    require([r["web_id"] for r in locks["rows"]] == list(range(217,225)) and locks["family_index"]["labels"] == [r["name"] for r in locks["rows"]], "locks index")
    require(locks["family_index"]["summary_pages_read"] == 8 and locks["family_index"]["complete_sample_pages"] == 7
            and locks["family_index"]["partial_sample_pages"] == [217] and not locks["source_retry"]["full_sample_table_recovered"], "locks partial coverage boundary")
    counts = Counter()
    for i,r in enumerate(locks["rows"]):
        src = r["source"]
        c, = r["candidate_comparisons"]
        old = legacy["rows"][r["legacy_receipt_pointer"][1]]
        require(r["legacy_receipt_pointer"] == ["rows",i] and old["catalogue_number"] == r["web_id"]
                and old["template"]["id"] == c["template_id"] and old["template"]["row_sha256"] == c["row_sha256"]
                and old["template"]["name_join"] == r["legacy_name_join"], "locks legacy pointer")
        require(c["template_id"] == [331,332,333,334,821,822,823,824][i] and c["master_name"] == r["name"]
                and c["master_blob"] == MASTER and c["conditional_blob"] == locks["pins"]["conditional"]
                and c["master_pointer"] == ["pet_flag_1_field_projections",[183,184,185,186,305,306,307,308][i]]
                and c["conditional_pointer"] == ["rows",c["master_pointer"][1]]
                and c["counts_are_probabilities"] is False and c["element_agreement"] and c["capacity_agreement"]
                and c["master_capacity"] == r["reported_capacity"] and c["master_skill_ids"] == [1,2], "locks candidate")
        require(c["master_client_join_status"] == (["TW10_GRAPHIC_OTHER_NAME"]+["TW10_SAME_GRAPHIC_NAME"]*3+["NAME_ONLY_IN_TW85_GRID"]*4)[i]
                and not c["master_native_graphic_names"]
                and c["tw10_names_at_graphic"] == (["巴洛洛克斯"] if i==0 else [r["name"]] if i<4 else []), "locks native identity boundary")
        require(src["sample_coverage"] == ("SELECTED_POSITIONS_ONLY" if i==0 else "COMPLETE_DISPLAYED_TABLE")
                and src["sample_lines"] == [w["line"] for w in r["samples"]]
                and len(r["samples"]) == [10,4,1,3,2,2,0,5][i], "locks sample coverage")
        tally = Counter()
        for offsets in product(range(-2,3),repeat=4):
            for a in range(11):
                for b in range(11-a):
                    for d in range(11-a-b):
                        v,s,t,q = [(x+y+z)*c["initnum"] for x,y,z in zip(c["base"],offsets,(a,b,d,10-a-b-d))]
                        hp = unpack("<f",pack("<f",(4*v+s+t+q)*.01))[0]
                        tally[(int(hp),int(s*.01+t*.01*.1+v*.01*.1+q*.01*.05),
                               int(t*.01+s*.01*.1+v*.01*.1+q*.01*.05),int(q*.01))] += 1
        require(sum(tally.values()) == c["compositions"] == 178750 and len(tally) == c["distinct_panels"]
                and [[min(p[k] for p in tally),max(p[k] for p in tally)] for k in range(4)] == c["bounds"], "locks panel replay")
        cn_name = {"蘭貝魯斯":"兰贝鲁斯","諾斯多洛斯":"诺斯多洛斯","立杜魯斯":"立杜鲁斯","諾克斯":"诺克斯","巴克亞司":"巴克亚司"}.get(r["name"],r["name"])
        for key,n,pin,name in (("cn_compiled_positions",2,"cn_album",cn_name),("tw_compiled_positions",4,"tw_album",r["name"])):
            require(len(r[key]) == n and all(v["blob"] == locks["pins"][pin] and v["name"] == name
                    and re.fullmatch("[0-9a-f]{64}",v["row_sha256"]) for v in r[key]), "locks carrier")
        seen_samples = {}
        for w in r["samples"]:
            key = numeric_key55(w)
            require(w["exact_duplicate_of_line"] == seen_samples.get(key), "locks duplicate")
            seen_samples.setdefault(key,w["line"])
            eligible = w["rebirth"] == 0 and w["level"] == 1
            zero = not any(w["reported_growth"])
            birth = [not lo<=v<=hi for v,(lo,hi) in zip(w["panel"],r["reported_birth_bounds"])] if eligible else None
            growth = [not cents(lo)<=cents(v)<=cents(hi) for v,(lo,hi) in zip(w["reported_growth"],r["reported_growth_bounds"])] if eligible and not zero else None
            delta = sum(cents(x) for x in w["reported_growth"][1:])-cents(w["reported_total"])
            match = tally[tuple(w["panel"])] if eligible else None
            require((birth,growth,zero,delta,match) == (w["birth_outside_fields"],w["growth_outside_rounded_fields"],w["zero_growth_unqualified"],w["total_delta_hundredths"],w["conditional_matches"]), "locks numeric replay")
            counts["sample_positions"] += 1
            counts["eligible_unreborn_level1"] += eligible
            counts["joint_matches"] += match is not None and match>0
            counts["joint_exclusions"] += match == 0
            counts["birth_conflict_rows"] += bool(birth and any(birth))
            counts["growth_conflict_rows"] += bool(growth and any(growth))
            counts["printed_total_differences"] += delta != 0
        counts["distinct_within_label_tuples"] += len(seen_samples)
        counts["exact_name_candidate_pages"] += 1
        counts["cn_positions"] += len(r["cn_compiled_positions"])
        counts["tw_positions"] += len(r["tw_compiled_positions"])
        acquisition = locks_acquisition["rows"][i]
        require((acquisition["web_id"], acquisition["name"], acquisition["catalogue_position"],
                 acquisition["template_id"], acquisition["row_sha256"], acquisition["master_graphic"])
                == (r["web_id"], r["name"], ["rows", i], c["template_id"], c["row_sha256"], c["master_graphic"])
                and acquisition["catalogue_context"] == r["reported_acquisition_context"],
                "locks acquisition catalogue and template identity")
        r = dict(r)
        r["saved_acquisition_crosscheck"] = {"path": PREFIX + locks_acquisition_pin[0],
                                             "git_blob": locks_acquisition_pin[1], "pointer": ["rows", i],
                                             "record": acquisition}
        if i == 0:
            r["current_full_sample_table"] = {"path": PREFIX + locks_full_pin[0], "git_blob": locks_full_pin[1],
                                              "record": locks_full}
            r["query_coverage"] = {"complete_displayed_numeric_table": True, "sample_positions": 2508,
                                   "official_deployment_verified": False}
        add(locks_pin,"rows",i,r,src,"PLAYER_CATALOGUE_FAMILY_CONTEXT",r["name"],[{k:c[k] for k in ("template_id","row_sha256","master_blob","role")}])
    require(all(locks["summary"][k] == v for k,v in counts.items()) and locks["summary"]["official_closures"] == 0
            and (counts["sample_positions"],counts["distinct_within_label_tuples"],counts["joint_matches"],counts["joint_exclusions"]) == (27,26,12,2), "locks totals")
    require(numeric_key55(next(w for w in locks["rows"][0]["samples"] if w["line"]==117)) == numeric_key55(locks["rows"][2]["samples"][0])
            and locks["rows"][6]["legacy_name_join"] == "FINAL_CHARACTER_DIFFERENCE_CANDIDATE_ONLY", "locks cross-label conflict")
    def verify_compressed_family(receipt_pin,first_id,template_ids,master_positions,element_conflicts,join_statuses,other_names,cn_names,page_counts,expected_totals):
        batch = load(PREFIX + receipt_pin[0],receipt_pin[1],read)
        no_promotion(batch)
        require(batch["pins"] == locks["pins"] and [r["web_id"] for r in batch["rows"]] == list(range(first_id,first_id+8))
                and batch["family_index"]["labels"] == [r["name"] for r in batch["rows"]]
                and batch["family_index"]["indexed_pages"] == batch["family_index"]["covered_pages"] == batch["family_index"]["complete_numeric_tables"] == 8, "batch index")
        totals = Counter()
        for i,r in enumerate(batch["rows"]):
            src = r["source"]
            c, = r["candidate_comparisons"]
            require(c["template_id"] == template_ids[i]
                    and c["master_pointer"] == ["pet_flag_1_field_projections",master_positions[i]]
                    and c["conditional_pointer"] == ["rows",c["master_pointer"][1]]
                    and c["master_name"] == r["name"] and c["master_blob"] == MASTER
                    and c["conditional_blob"] == batch["pins"]["conditional"] and c["counts_are_probabilities"] is False
                    and c["master_skill_ids"] == [1,2] and c["capacity_agreement"]
                    and c["master_capacity"] == r["reported_capacity"]
                    and c["element_agreement"] is (i not in element_conflicts)
                    and c["element_agreement"] == (c["master_elements"] == [10*v for v in r["reported_element_points"]]), "batch candidate")
            require(c["master_client_join_status"] == join_statuses[i]
                    and c["tw10_names_at_graphic"] == (other_names.get(i,[r["name"]]) if join_statuses[i] != "NAME_ONLY_IN_TW85_GRID" else [])
                    and not c["master_native_graphic_names"], "batch native identity boundary")
            tally = Counter()
            for offsets in product(range(-2,3),repeat=4):
                for a in range(11):
                    for b in range(11-a):
                        for d in range(11-a-b):
                            v,s,t,q = [(x+y+z)*c["initnum"] for x,y,z in zip(c["base"],offsets,(a,b,d,10-a-b-d))]
                            hp = unpack("<f",pack("<f",(4*v+s+t+q)*.01))[0]
                            tally[(int(hp),int(s*.01+t*.01*.1+v*.01*.1+q*.01*.05),
                                   int(t*.01+s*.01*.1+v*.01*.1+q*.01*.05),int(q*.01))] += 1
            require(sum(tally.values()) == c["compositions"] == 178750 and len(tally) == c["distinct_panels"]
                    and [[min(p[k] for p in tally),max(p[k] for p in tally)] for k in range(4)] == c["bounds"], "batch panel replay")
            cn_name = cn_names[i]
            for key,n,pin,name in (("cn_compiled_positions",2,"cn_album",cn_name),("tw_compiled_positions",4,"tw_album",r["name"])):
                require(len(r[key]) == n and all(v["blob"] == batch["pins"][pin] and v["name"] == name
                        and re.fullmatch("[0-9a-f]{64}",v["row_sha256"]) for v in r[key]), "batch carrier")
            require(src["sample_coverage"] == "COMPLETE_DISPLAYED_NUMERIC_TABLE"
                    and src["sample_lines"][0] == src["summary_lines"][0]+9
                    and src["sample_lines"][1] == src["rendered_line_count"]-4, "batch rendered bounds")
            counts = Counter({k:0 for k in r["summary"]})
            seen_samples = set()
            previous_key = None
            next_line = src["sample_lines"][0]
            for w in r["sample_groups"]:
                lo,hi = w["lines"]
                n = hi-lo+1
                require(lo == next_line and n == w["multiplicity"] and n>0, "batch line coverage")
                next_line = hi+1
                key = numeric_key55(w)
                require(key != previous_key, "batch nonmaximal adjacent run")
                previous_key = key
                seen_samples.add(key)
                eligible = w["rebirth"] == 0 and w["level"] == 1
                zero = not any(w["reported_growth"])
                birth = [not lo<=v<=hi for v,(lo,hi) in zip(w["panel"],r["reported_birth_bounds"])] if eligible else None
                growth = [not cents(lo)<=cents(v)<=cents(hi) for v,(lo,hi) in zip(w["reported_growth"],r["reported_growth_bounds"])] if eligible and not zero else None
                delta = sum(cents(x) for x in w["reported_growth"][1:])-cents(w["reported_total"])
                match = tally[tuple(w["panel"])] if eligible else None
                require((birth,growth,zero,delta,match) == (w["birth_outside_fields"],w["growth_outside_rounded_fields"],w["zero_growth_unqualified"],w["total_delta_hundredths"],w["conditional_matches"]), "batch numeric replay")
                counts["sample_positions"] += n
                counts["eligible_unreborn_level1"] += n*eligible
                counts["joint_matches"] += n*(match is not None and match>0)
                counts["joint_exclusions"] += n*(match == 0)
                counts["birth_conflict_rows"] += n*bool(birth and any(birth))
                counts["growth_conflict_rows"] += n*bool(growth and any(growth))
                counts["zero_growth_rows"] += n*zero
                counts["printed_total_differences"] += n*(delta != 0)
                counts["non_level1_rows"] += n*(w["level"] != 1)
            counts["distinct_numeric_tuples"] = len(seen_samples)
            require(next_line == src["sample_lines"][1]+1 and counts["sample_positions"] == page_counts[i]
                    and dict(counts) == r["summary"], "batch page counts")
            totals.update(counts)
            totals["group_count"] += len(r["sample_groups"])
            totals["candidate_pages"] += 1
            totals["cn_positions"] += len(r["cn_compiled_positions"])
            totals["tw_positions"] += len(r["tw_compiled_positions"])
            totals["element_conflicts"] += not c["element_agreement"]
            add(receipt_pin,"rows",i,r,src,"PLAYER_CATALOGUE_FAMILY_CONTEXT",r["name"],[{k:c[k] for k in ("template_id","row_sha256","master_blob","role")}])
        require(all(batch["summary"][k] == v for k,v in totals.items())
                and (totals["sample_positions"],totals["group_count"],totals["distinct_numeric_tuples"],totals["joint_matches"],totals["joint_exclusions"]) == expected_totals
                and batch["summary"]["official_closures"] == 0, "batch totals")
        return batch
    cat27_pin = ("TW-catalogue-27-compressed.json","5fef701746d4d2bb75c88e81ecb95034458b1b4a")
    cat27 = verify_compressed_family(cat27_pin,209,[321,322,323,324,325,818,819,820],[178,179,180,181,182,302,303,304],{7},
            ["TW10_SAME_GRAPHIC_NAME"]*4+["TW10_GRAPHIC_OTHER_NAME"]+["NAME_ONLY_IN_TW85_GRID"]*3,{4:["拉可洛斯"]},
            ["史多拉奇顿","萨美洛斯","阿利给洛斯","达伊诺洛斯","拉可拉斯","莱姆洛斯","朱利洛斯","辛普洛斯"],[61,2,527,1,12,2,2,2],(609,68,68,5,15))
    require(cat27["rows"][2]["sample_groups"][-1]["panel"][2] == 12
            and cat27["rows"][2]["sample_groups"][-1]["reported_growth"][2] == 3.53
            and cat27["rows"][7]["reported_element_points"] == [0,0,6,4]
            and cat27["rows"][7]["candidate_comparisons"][0]["master_elements"] == [10,90,0,0], "cat27 anomaly guard")
    cat26_pin = ("TW-catalogue-26-compressed.json","eb57707b0d7c99b0a4c3eb063fb8af28d3bca29e")
    cat26 = verify_compressed_family(cat26_pin,201,[311,312,313,314,315,815,816,817],[173,174,175,176,177,299,300,301],set(),
            ["TW10_SAME_GRAPHIC_NAME"]*5+["NAME_ONLY_IN_TW85_GRID"]*3,{},
            ["布伊德","摩娜西普","卡伊霍恩","拉伊霍恩","邦达霍恩","布莱兹","布依伦斯","伊夫霍恩"],[2,21,117,19,11,5,1,2],(178,68,68,36,7))
    require(cat26["rows"][1]["sample_groups"][8]["panel"] == [8,7,6,15]
            and cat26["rows"][3]["sample_groups"][3]["panel"][0] == 111
            and cat26["rows"][3]["sample_groups"][3]["reported_growth"][0] == 32.17
            and cat26["rows"][6]["reported_growth_bounds"] == [[0,0]]*4, "cat26 anomalies")
    # Category 25: retain the historical prefix and reference the exact current-snapshot segments.
    cat25_pin = ("TW-catalogue-25-tyranno.json","41c766eb245ca04bd4f05b37c3ab6c9568f8d011")
    cat25 = load(PREFIX+cat25_pin[0],cat25_pin[1],read)
    no_promotion(cat25)
    require([r["web_id"] for r in cat25["rows"]]==list(range(193,201)), "cat25 index")
    red_segments = [("TW-catalogue-25-red-current-161-262.json", "9336fd5fb48cf6da2cb88423d59e43070d572656"),
                ("TW-catalogue-25-red-current-263-415.json", "cb4df808d9bdda680531f01ac6f67f73e9061632"),
                ("TW-catalogue-25-red-current-416-637.json", "63ed8cd7205d3ab5ab8b76fe545d738a08e99a53")]
    red_parts = [load(PREFIX+name,pin,read) for name,pin in red_segments]
    require([p["segment"]["lines"] for p in red_parts]==[[161,262],[263,415],[416,637]]
            and red_parts[-1]["status"]=="DRAFT_COMPLETE_DISPLAYED_NUMERIC_TABLE", "cat25 red coverage")
    expected_ids = [[100,301],[105,302],[106,303,724],[304],[811,979],[812,1036],[813],[814]]
    expected_counts = [224,204,565,374,570,246,44,59]
    for i,original in enumerate(cat25["rows"]):
        r = dict(original)
        src = dict(r["source"])
        candidates = r["candidate_comparisons"]
        require([c["template_id"] for c in candidates]==expected_ids[i], "cat25 candidate set")
        if i==2:
            # The original rows remain historical evidence; never describe them as the current raw snapshot.
            r["current_snapshot_segments"]=[{"path":PREFIX+name,"git_blob":pin,
                 "lines":part["segment"]["lines"],"counts":part["segment"]["counts"]}
                 for (name,pin),part in zip(red_segments,red_parts)]
            r["current_snapshot_prefix"] = red_parts[0]["prefix_reuse"]
            r["current_snapshot_source"] = red_parts[-1]["source"]
            n = r["numeric_summary"]["sample_positions"]+sum(p["segment"]["counts"]["positions"] for p in red_parts)
        else:
            n = r["numeric_summary"]["sample_positions"]
            require(src["sample_coverage"]=="COMPLETE_DISPLAYED_NUMERIC_TABLE", "cat25 complete table")
        require(n==expected_counts[i] and len(r["cn_compiled_positions"])==2 and len(r["tw_compiled_positions"])==4, "cat25 counts")
        r["query_coverage"]={"complete_displayed_numeric_table":True,"sample_positions":n,
                             "official_deployment_verified":False}
        add(cat25_pin,"rows",i,r,src,"PLAYER_CATALOGUE_FAMILY_CONTEXT",r["name"],
            [{k:c[k] for k in ("template_id","row_sha256","master_blob","role")} for c in candidates])
    require(sum(expected_counts)==2286 and cat25["summary"]["official_closures"]==0,"cat25 full totals")
    cat24_pin = ("TW-catalogue-24-birds.json","76c5a6c6b283ced6ccbfafe96e841cdf37e176d1")
    cat24 = load(PREFIX+cat24_pin[0],cat24_pin[1],read)
    check24 = load(PREFIX+"TW-catalogue-24-independent-replay.json","d57b0681ecf10a8c81167b891c3e2e30c2052162",read)
    no_promotion(cat24)
    no_promotion(check24)
    require(check24["source_receipt"]["blob"]==cat24_pin[1] and check24["pins"]==cat24["pins"], "cat24 replay provenance")
    require([r["web_id"] for r in cat24["rows"]]==list(range(185,193)), "cat24 index")
    require([r["numeric_positions"] for r in cat24["rows"]]==[33,11,948,205,1,6,36,5], "cat24 page counts")
    require(cat24["summary"]["official_closures"]==check24["official_closures"]==0, "cat24 boundary")
    for i, original in enumerate(cat24["rows"]):
        r=dict(original)
        require(r["source"]["sample_coverage"]=="COMPLETE_DISPLAYED_NUMERIC_TABLE", "cat24 coverage")
        require(len(r["cn_compiled_positions"])==2 and len(r["tw_compiled_positions"])==4, "cat24 carriers")
        r["query_coverage"]={"complete_displayed_numeric_table":True,"sample_positions":r["numeric_positions"],"official_deployment_verified":False}
        r["independent_replay"]={"path":PREFIX+"TW-catalogue-24-independent-replay.json","git_blob":"d57b0681ecf10a8c81167b891c3e2e30c2052162","pointer":["rows",i]}
        add(cat24_pin,"rows",i,r,r["source"],"PLAYER_CATALOGUE_FAMILY_CONTEXT",r["name"],
            [dict({k:c[k] for k in ("template_id","row_sha256","role")},master_blob=cat24["pins"]["master"]) for c in r["candidate_comparisons"]])
    compact_families = (
        (("TW-catalogue-23-flying-dragons.json", "953a755fbbeb1e49ab4b7d1a11b0f3d9ecd1c94d"),
         range(177, 185), [15, 14, 6, 116, 19, 4, 1, 21]),
        (("TW-catalogue-22-elephants.json", "7a61c7be5955e266d26147f01a6b724a6b5e380b"),
         range(169, 177), [100, 15, 5, 41, 1, 2, 1, 2]),
        (("TW-catalogue-21-thunder-dragons.json", "e3644d1922a486ef5f6a90d994c0bac9565b865d"),
         range(161, 169), [109, 49, 388, 18, 64, 4, 4, 16]),
        (("TW-catalogue-20-sea-masters.json", "fc8072bb767dd5ef490f626395f9d022ee602410"),
         range(153, 161), [354, 54, 1, 8, 0, 3, 2, 1]),
        (('TW-catalogue-19-flying-frogs.json', '0d92efe01faa8c0c9e809022225624f977718505'),
         range(145, 153), [87, 5, 732, 19, 1, 3, 1, 21]),
        (('TW-catalogue-18-sharks.json', '42d4bece1c2d03b9d495be9b5b192ab565c2b617'),
         range(137, 145), [180, 3, 542, 0, 0, 2, 2, 130]),
        (('TW-catalogue-17-rhinoceroses.json', 'eaebdf25592b82335f65781a10e38fa67906b86a'),
         range(129, 137), [6, 0, 1, 0, 2, 1, 514, 0]),
        (('TW-catalogue-16-tigers.json', '4792578c3a2f7256e390c202fc3ce8444a2a8929'),
         [121, 122, 123, 124, 125, 127, 128, 1000], [312, 377, 114, 157, 58, 66, 18, 19]),
        (('TW-catalogue-15-kakels.json', '9abbc61968e0a9c68f88bb30408430f45c92097a'),
         range(113, 121), [8, 28, 7, 44, 0, 15, 1, 0]),
        (('TW-catalogue-14-buke.json', '205974fbd29a1c0ad92e5b36686ac34955905151'),
         range(105, 113), [6, 6, 6, 309, 1, 1, 3, 0]),
        (("TW-catalogue-13-gorillas.json", "0f5d200d79c9ddc88284ac9e19d0a2d961455563"),
         range(97, 105), [205, 10, 154, 73, 31, 27, 2, 46]),
        (("TW-catalogue-12-kebit.json", "9b2beb1d52427d7b55dc93ec98fb2f33060d5ef3"),
         range(89, 97), [51, 13, 129, 237, 1, 0, 1, 1]),
        (("TW-catalogue-11-rabbits.json", "bee1ab7082b9aeb4c12ca8fc6c74040dff205799"),
         range(81, 89), [76, 1, 4, 850, 6, 5, 14, 5]),
        (("TW-catalogue-09-skateboards.json", "789c4565e840ceaa278a51b2bea97db057cf9ab0"),
         range(65, 73), [308, 1313, 8, 313, 11, 0, 2, 0]),
        (("TW-catalogue-08-dogs.json", "ba11c988b29e717789e94278f383a97f42298bfb"),
         range(57, 65), [95, 7, 3, 80, 97, 1, 1, 1]),
        (("TW-catalogue-07-telokun.json", "c13d688bc6f1f9db0001a4d1b7e96e86054e45cb"),
         range(49, 57), [5, 12, 4, 20, 14, 3, 1, 0]),
        (("TW-catalogue-06-turtles.json", "d9f3ebf4ac2ec027796f3b38e98983d1be550706"),
         range(41, 49), [89, 32, 9, 73, 10, 165, 1047, 10]),
        (("TW-catalogue-05-belo.json", "161d17ee28905a1fe86db33636749babb68e7dd6"),
         range(33, 41), [251, 7, 84, 3, 3, 0, 1, 16]),
        (("TW-catalogue-04-wubaby.json", "32c81c316fc1960a28c2ef48ae6cffc3c07e3a60"),
         range(25, 33), [18, 7, 878, 2, 34, 1, 4, 1]),
        (("TW-catalogue-03-kami.json", "9a6fbfeb6d75a7e6217413e8e85ebc5aa24ceacd"),
         range(17, 25), [20, 4, 148, 1, 0, 0, 0, 1]),
        (("TW-catalogue-02-bui.json", "33a4e5b95b627f65c89cc31c09aa013f8a3a5560"),
         [*range(9, 17), 425], [315, 10, 14, 4, 2, 79, 1, 2, 7]),
        (("TW-catalogue-01-uribo.json", "912ac438bd7a8501f83043a4b2d606b34b6a976e"),
         [*range(1, 9), 399], [106, 168, 172, 7, 14, 21, 1, 3, 23]),
    )
    for family_pin, web_ids, page_counts in compact_families:
        family = load(PREFIX + family_pin[0], family_pin[1], read)
        no_promotion(family)
        records = family["rows"]
        require([r["web_id"] for r in records] == list(web_ids),
                "catalogue family index: " + family_pin[0])
        require([r["numeric_positions"] for r in records] == page_counts, "catalogue family page counts")
        require(family["summary"]["official_closures"] == family["replay"]["official_closures"] == 0,
                "catalogue family boundary")
        for i, original in enumerate(records):
            r = dict(original)
            require(r["source"]["sample_coverage"] in ("COMPLETE_DISPLAYED_NUMERIC_TABLE", "EMPTY_DISPLAYED_NUMERIC_TABLE"),
                    "catalogue family coverage")
            expected_carriers = {425: (2, 3), 1000: (0, 0)}.get(r["web_id"], (2, 4))
            require((len(r["cn_compiled_positions"]), len(r["tw_compiled_positions"])) == expected_carriers,
                    "catalogue family carriers")
            r["query_coverage"] = {"complete_displayed_numeric_table": True,
                                   "sample_positions": r["numeric_positions"], "official_deployment_verified": False}
            candidates = [{"template_id": c["template_id"], "row_sha256": c["row_sha256"], "role": c["role"],
                           "master_blob": family["pins"]["master"]} for c in r["candidate_comparisons"]]
            add(family_pin, "rows", i, r, r["source"], "PLAYER_CATALOGUE_FAMILY_CONTEXT", r["name"], candidates)
    human_pin = ("TW-catalogue-10-human-dragons.json", "6b6fa54ab2b7c036b2a3c7afb9fa8b829cfd70e0")
    human = load(PREFIX + human_pin[0], human_pin[1], read)
    no_promotion(human)
    require(human["pins"]["master"] == MASTER and human["summary"]["traceable_verified_positions"] == 2546
            and human["summary"]["traceable_verified_full_pages"] == 14
            and human["summary"]["traceable_pending_positions"] == 0, "human-dragon readback")
    require([r["web_id"] for r in human["rows"]] == [73, 74, 75, 76, 77, 78, 79, 80, 410, 411, 412, 413, 414, 423],
            "human-dragon index")
    for i, original in enumerate(human["rows"]):
        r = dict(original)
        candidates = [{"template_id": c["template_id"], "row_sha256": c["row_sha256"],
                       "role": c["role"], "master_blob": human["pins"]["master"]}
                      for c in r["master_exact_label_candidates"]]
        require(len(candidates) == (1 if i < 9 else 0), "human-dragon exact-name identity")
        # The cumulative receipt is authoritative; older rows need not duplicate it
        # in a per-page summary (e.g. modified page 411).
        start, end = r["source"]["sample_lines"]
        covered = set()
        for proof in human["source_readback"]["traceable_audit"]["receipts"]:
            if proof["web_id"] != r["web_id"]:
                continue
            lo, hi = proof["range"]
            positions = set(range(lo, hi + 1))
            require(not (covered & positions) and len(positions) == proof["positions"],
                    "human-dragon readback overlap")
            covered.update(positions)
        require(covered == set(range(start, end + 1)) and len(covered) == r["numeric_positions"],
                "human-dragon table scope")
        r["query_coverage"] = {"complete_displayed_numeric_table": True,
                               "sample_positions": r["numeric_positions"], "official_deployment_verified": False}
        add(human_pin, "rows", i, r, r["source"], "PLAYER_CATALOGUE_FAMILY_CONTEXT", r["name"], candidates)
    pig_pin = ("TW2019-spring-pig-event-context.json", "a0a4398caa0d23fd4816a22d32c65ebb0189a1d1")
    event = load(PREFIX + pig_pin[0], pig_pin[1], read)
    no_promotion(event)
    saved_path = PREFIX + BLACK_ULI_KING_SAVED_ROUTES[0]
    saved_routes = load(saved_path, BLACK_ULI_KING_SAVED_ROUTES[1], read)
    no_promotion(saved_routes)
    event_parent = saved_routes["event_parent"]
    require(event_parent["path"] == PREFIX + pig_pin[0] and event_parent["git_blob"] == pig_pin[1],
            "Black Uli King saved configuration points to the existing event receipt")
    inputs = event["inputs"]
    require(inputs["master_blob"] == MASTER and inputs["direct_http_status"] == 403, "TW2019 indexed source scope")
    prior = {}
    for key, pin in inputs["prior"].items():
        raw = read(pin["path"])
        require(git_blob(raw) == pin["git_blob"], "TW2019 prior source pin")
        prior[key] = json.loads(raw)
    for ref in inputs["prior_event_source_refs"]:
        section, position = ref["pointer"]
        require(prior[ref["source_pin"]][section][position]["url"] == inputs["preserved_alias_url"],
                "TW2019 previously recorded event link")
    for i, row in enumerate(event["rows"]):
        source = event["sources"][row["source_id"]]
        require(source["url"] == inputs["current_thread_url"] and row["qualification"] == source["qualification"],
                "TW2019 source role")
        candidate = row["candidate_reference"]
        target = row.get("target_candidate_reference")
        refs = [(candidate, row["name"])]
        if target:
            refs.append((target, row["printed_target"]))
        for ref, printed_name in refs:
            section, position = ref["source_pointer"]
            old = prior[ref["source_pin"]][section][position]
            identity = old if ref["source_pin"] == "r103" else old["candidate_comparisons"][0]
            require(old["name"] == ref["name"] and identity["template_id"] == ref["template_id"]
                    and identity["row_sha256"] == ref["row_sha256"] and ref["master_blob"] == MASTER,
                    "TW2019 exact prior candidate identity")
            require(printed_name == ref["name"] and ref["role"] == "EXACT_NAME_REFERENCE"
                    or printed_name.replace("伊", "依") == ref["name"]
                    and ref["role"] == "EXPLICIT_YI_GRAPH_VARIANT_CANDIDATE", "TW2019 printed name relation")
        add(pig_pin, "rows", i, row, source, "REPORTED_EVENT_CONTEXT", row["name"], [candidate])
        if event_parent["pointer"] == ["rows", i]:
            require(row["name"] == "黑烏力王" and candidate["template_id"] == saved_routes["later_template"]["template_id"],
                    "Black Uli King comparison applies only to the exact event subject")
            out[-1]["later_configuration_comparison"] = {
                "receipt": {"path": saved_path, "git_blob": BLACK_ULI_KING_SAVED_ROUTES[1]},
                "scope": saved_routes["scope"],
                "instance": saved_routes["later_level1_instance"],
                "group": saved_routes["shared_group"],
                "encounter_rows": saved_routes["later_encounter_rows"],
                "reward_pools": saved_routes["later_reward_pool_configurations"],
                "event_reward_matches_later_pool_verified": saved_routes["reused_2019_context"]["event_reward_matches_later_pool_verified"],
            }
            exhibit_path = PREFIX + "TW2004-dark-uli-exhibition-package-candidate.json"
            exhibit_blob = "8e3edeebd499c4c2f9501b06bd42523b4c2637b4"
            exhibit = load(exhibit_path, exhibit_blob, read)
            no_promotion(exhibit)
            require(exhibit["prior"]["later_comparison"]["git_blob"] == BLACK_ULI_KING_SAVED_ROUTES[1]
                    and exhibit["prior"]["later_comparison"]["template_id"] == candidate["template_id"]
                    and exhibit["finding"]["same_identity_verified"] is False
                    and exhibit["finding"]["actual_grant_verified"] is False
                    and exhibit["preflight"]["active_hits"] == exhibit["preflight"]["historical_hits"] == [0, 0],
                    "separate 2004 promotional context, not the 2019 event or verified template identity")
            out[-1]["earlier_documentary_context_identity_unverified"] = {
                "receipt": {"path": exhibit_path, "git_blob": exhibit_blob},
                "scope": exhibit["scope"], "sources": exhibit["sources"], "finding": exhibit["finding"],
            }
    seasonal = load(PREFIX + PERIOD_CN_SEASONAL[0], PERIOD_CN_SEASONAL[1], read)
    no_promotion(seasonal)
    require(seasonal["master_blob"] == MASTER and seasonal["archive"] == {
        k: archive[k] for k in ("repository", "commit", "tree")
    }, "seasonal archive scope")
    for field in ("saved_skill_definition_source", "conditional_panel_source"):
        pin = seasonal[field]
        require(archive_files[pin["path"]] == (pin["git_blob_sha"], pin["bytes"]),
                "seasonal archive field pin")
    prior = {key: load(pin["path"], pin["git_blob"], read)
             for key, pin in seasonal["existing_context_pins"].items()}
    sources = seasonal["sources"]
    for source in sources.values():
        require(source["http_status"] == 200 and source["html_bytes"] > 0
                and re.fullmatch("[0-9a-f]{64}", source["html_sha256"]), "seasonal source receipt")
        if "prior_reference" in source:
            pin = source["prior_reference"]
            section, index = pin["pointer"]
            require(load(pin["path"], pin["git_blob"], read)[section][index]["url"] == source["url"],
                    "seasonal previously recorded source")
    images = seasonal["promotion_images"]
    used_images = set()
    for i, row in enumerate(seasonal["rows"]):
        event = seasonal["events"][row["event_id"]]
        source = sources[row["source_id"]]
        require(row["source_id"] in event["source_ids"] and row["qualification"] == source["qualification"],
                "seasonal event source")
        candidates = row["candidate_comparisons"]
        require(bool(candidates) == bool(row["accepted_context"])
                and all(c["master_blob"] == MASTER for c in candidates), "seasonal candidate master scope")
        for key in ("accepted_context", "related_prior_context", "separate_dated_acquisition_context"):
            ref = row.get(key)
            if ref is None:
                continue
            section, index = ref["pointer"]
            prior_row = prior[ref["pin"]][section][index]
            if key == "accepted_context":
                previous = {(c["template_id"], c["row_sha256"], tuple(c["master_pointer"]))
                            for c in prior_row["candidate_comparisons"]}
                require(all((c["template_id"], c["row_sha256"], tuple(c["master_pointer"])) in previous
                            for c in candidates), "seasonal previously pinned template")
            elif key == "related_prior_context":
                require(row["name"] == "黑暴" + prior_row["name"] and not candidates,
                        "seasonal black variant stays distinct")
            else:
                require(row["name"] == prior_row["name"], "seasonal separate same-name route")
        proofs = {}
        for image_id in row.get("promotion_image_ids", []):
            proof = images[image_id]
            require(image_id not in used_images and proof["name"] == row["name"]
                    and proof["original_asset_published"] is False
                    and re.fullmatch("[0-9a-f]{64}", proof["sha256"])
                    and all(item["source_id"] in event["source_ids"] for item in proof["source_images"]),
                    "seasonal screenshot provenance")
            used_images.add(image_id)
            proofs[image_id] = proof
        add(PERIOD_CN_SEASONAL, "rows", i, row, source, "OPERATOR_EVENT_CONTEXT", row["name"], candidates)
        out[-1]["event"] = event
        if proofs:
            out[-1]["promotion_images"] = proofs
    require(used_images == set(images) and len({proof["sha256"] for proof in images.values()}) == len(images),
            "seasonal distinct screenshot coverage")
    sheep = load(PREFIX + PERIOD_SHEEP_HONOR[0], PERIOD_SHEEP_HONOR[1], read)
    no_promotion(sheep)
    shop_scope = sheep["honor_shop_version_evidence"]
    require(shop_scope["version_where_shop_is_explicitly_advertised"] == "CN85"
            and shop_scope["item_level_exact_version"] is None and shop_scope["item_level_cost"] is None
            and shop_scope["item_lanes_proven"] is False, "honor shop feature versus item version scope")
    shop_reference = {"path": PREFIX + PERIOD_SHEEP_HONOR[0], "git_blob": PERIOD_SHEEP_HONOR[1],
                      "pointer": ["honor_shop_version_evidence"],
                      "feature_advertised_for": shop_scope["version_where_shop_is_explicitly_advertised"],
                      "item_exact_version_verified": shop_scope["item_lanes_proven"]}
    horse_history = load(PREFIX + PERIOD_CN_HORSE_HISTORY[0], PERIOD_CN_HORSE_HISTORY[1], read)
    no_promotion(horse_history)
    horse_sources = horse_history["sources"]
    require(horse_history["archive_pins"]["master"]["git_blob_sha"] == MASTER
            and all(archive_files[pin["path"]] == (pin["git_blob_sha"], pin["bytes"])
                    for pin in horse_history["archive_pins"].values()), "horse history saved-model input pins")
    earlier = horse_history["prior_context"]
    require(earlier["seasonal"] == {"path": PREFIX + PERIOD_CN_SEASONAL[0], "git_blob": PERIOD_CN_SEASONAL[1]},
            "horse history source release scope")
    tw_catalogues = {key: load(earlier[key]["path"], earlier[key]["git_blob"], read)
                     for key in ("tw_part1", "tw_part2")}
    candidates_by_name = {}
    for i, row in enumerate(horse_history["profile_rows"]):
        context = row["accepted_tw_catalogue"]
        section, index = context["pointer"]
        archived = tw_catalogues[context["source_id"]][section][index]
        candidate = row["candidate_reference"]
        original, = archived["candidate_comparisons"]
        keys = ("template_id", "row_sha256", "master_pointer", "master_name", "master_blob")
        require(all(candidate[k] == original[k] for k in keys) and candidate["master_blob"] == MASTER
                and row["benchmark"]["element_points"] == archived["reported_element_points"],
                "horse history exact candidate and element scope")
        candidates_by_name[row["name"]] = [candidate]
        add(PERIOD_CN_HORSE_HISTORY, "profile_rows", i, row, horse_sources[row["source_id"]],
            "REPORTED_BENCHMARK", row["name"])
        out[-1]["product_date_context"] = horse_history["product_date_context"]
    capture_update = horse_history["capture_window_update"]
    section, event_id = capture_update["prior_event_pointer"]
    capture_event = seasonal[section][event_id]
    for i, row in enumerate(horse_history["honor_rows"]):
        section, index = row["prior_capture_source_pointer"]
        earlier_row = seasonal[section][index]
        require(earlier_row["name"] == row["name"] and earlier_row["event_id"] == event_id
                and earlier_row["version_scope"] == "CN25" and row["exact_version"] is None
                and row["honor_cost"] is None and row["route"] == "HONOR_SHOP_EXCHANGE",
                "horse honor shop and earlier exact-version acquisition stay distinct")
        add(PERIOD_CN_HORSE_HISTORY, "honor_rows", i, row, horse_sources[row["source_id"]],
            "OPERATOR_EVENT_CONTEXT", row["name"], candidates_by_name[row["name"]])
        out[-1]["earlier_capture_context"] = {"version": earlier_row["version_scope"],
                                                "role": earlier_row["role"], "update": capture_update}
        out[-1]["shop_feature_context"] = shop_reference
    require(capture_event["round_target_names"] == [] and capture_update["capture_targets"] is None,
            "horse history capture target remains unknown")
    for i, row in enumerate(horse_history["panel_rows"]):
        add(PERIOD_CN_HORSE_HISTORY, "panel_rows", i, row, horse_sources[row["source_id"]],
            "OPERATOR_PROMO_PANEL", row["name"], candidates_by_name[row["name"]])
    require(sheep["archive_pins"]["master"]["git_blob_sha"] == MASTER
            and all(archive_files[p["path"]] == (p["git_blob_sha"], p["bytes"])
                    for p in sheep["archive_pins"].values()), "sheep archive inputs")
    prior_sheep = sheep["prior_context"]
    require(prior_sheep["horse_history"] == {"path": PREFIX + PERIOD_CN_HORSE_HISTORY[0],
                                           "git_blob": PERIOD_CN_HORSE_HISTORY[1]}
            and shop_scope["archived_horse_route_pointers"] == [["honor_rows", i] for i in range(len(horse_history["honor_rows"]))],
            "pinned older horse shop items")
    legacy = load(prior_sheep["legacy"]["path"], prior_sheep["legacy"]["git_blob"], read)
    before = prior_sheep["feb24_laifu"]
    raw = read(before["path"])
    require(git_blob(raw) == before["git_blob"], "previous February 24 article pin")
    laifu = json.loads(raw)
    sheep_sources = sheep["sources"]
    require(laifu["source"]["url"] == sheep_sources["named_feb24"]["url"], "February 24 source reused")
    for i, row in enumerate(sheep["legacy_rows"]):
        section, index = row["prior_legacy_pointer"]
        old = legacy[section][index]
        candidate = row["candidate_reference"]
        saved = old["candidate_templates"][0]
        require(old["name"] == row["cn_catalogue_label"] and old["number"] == row["catalogue_number"]
                and old["source"]["birth"] is None
                and (saved["template_id"], saved["row_sha256"], saved["pointer"]) ==
                    (candidate["template_id"], candidate["row_sha256"], candidate["master_pointer"]),
                "sheep source-local old labels and newly available example")
        require(len(row["cn_album_positions"]) == 2 and len(row["tw_album_positions"]) == 4
                and len({p["portrait_id"] for p in row["cn_album_positions"] + row["tw_album_positions"]}) == 1,
                "sheep portrait identifiers agree across pinned lanes")
        add(PERIOD_SHEEP_HONOR, "legacy_rows", i, row, sheep_sources[row["source_id"]], "REPORTED_BENCHMARK", row["name"])
    for i, row in enumerate(sheep["honor_rows"]):
        require(row["route"] == "HONOR_SHOP_EXCHANGE" and row["announced_version"] is None and row["honor_cost"] is None,
                "named February 24 shop item does not inherit a version")
        add(PERIOD_SHEEP_HONOR, "honor_rows", i, row, sheep_sources[row["source_id"]],
            "OPERATOR_EVENT_CONTEXT", row["name"], row["candidate_references"])
        out[-1]["shop_feature_context"] = shop_reference
    for i, row in enumerate(sheep["panel_rows"]):
        if "prior_open_panel_pointer" in row:
            section, field = row["prior_open_panel_pointer"]
            require(laifu[section]["name"] == row["name"] and laifu[section][field] is None,
                    "new readback for earlier Laifu source")
        add(PERIOD_SHEEP_HONOR, "panel_rows", i, row, sheep_sources[row["source_id"]],
            "OPERATOR_PROMO_PANEL", row["name"], row["candidate_references"])
    card_program = sheep["mainland_card_program"]
    for i, row in enumerate(sheep["card_prize_rows"]):
        require(row["draw_window"] == card_program["unchanged_draw_window"]
                and row["exact_template_id"] is None and row["delivery_verified"] is False,
                "mainland card announcement scope")
        add(PERIOD_SHEEP_HONOR, "card_prize_rows", i, row, sheep_sources[row["source_id"]], "OPERATOR_EVENT_CONTEXT", row["name"])
        out[-1]["same_card_set_context"] = card_program
    evolution_pin = ("CN2003-2004-evolution-panel-conflicts.json", "994220513a8fa9b5e28b676e42bbad8642a3c6a6")
    evolution = load(PREFIX + evolution_pin[0], evolution_pin[1], read)
    no_promotion(evolution)
    require(evolution["pins"]["master"] == MASTER, "evolution master pin")
    for i, row in enumerate(evolution["rows"]):
        add(evolution_pin, "rows", i, row, evolution["sources"][row["source_id"]],
            "REPORTED_EVOLUTION_PANEL", row["name"], row["candidate_references"])
    bruton = load(PREFIX + BRUTON_SAVED_JOIN[0], BRUTON_SAVED_JOIN[1], read)
    no_promotion(bruton)
    for pin_name, pointer, name in (
        ("parent", bruton["parent_pointer"], "布鲁顿"),
        ("tw_player_catalogue", bruton["player_catalogue_panel_comparison"]["catalogue_pointer"], "布魯頓"),
    ):
        pin = bruton["pins"][pin_name]
        matches = [row for row in out if row["source"]["path"] == pin["path"]
                   and row["source"]["git_blob"] == pin["git_blob"] and row["source"]["pointer"] == pointer]
        require(len(matches) == 1 and matches[0]["name"] == name, "Bruton exact comparison parent")
        matches[0]["saved_configuration_and_visual_comparison"] = {
            "source": {"path": PREFIX + BRUTON_SAVED_JOIN[0], "git_blob": BRUTON_SAVED_JOIN[1]},
            "record": bruton,
        }
    trajectory = load(PREFIX + PERIOD_BRUTON_REBIRTH[0], PERIOD_BRUTON_REBIRTH[1], read)
    no_promotion(trajectory)
    row, = trajectory["rows"]
    add(PERIOD_BRUTON_REBIRTH, "rows", 0, row, trajectory["sources"][0],
        "REPORTED_REBIRTH_TRAJECTORY", row["name"])
    out[-1]["linked_final_panel"] = trajectory["linked_image"]
    out[-1]["nearby_catalogue_comparison"] = trajectory["nearby_catalogue_comparison"]
    forum_dana = load(PREFIX + PERIOD_BRUTON_FORUM_DANA[0], PERIOD_BRUTON_FORUM_DANA[1], read)
    no_promotion(forum_dana)
    forum_source, dana_source = forum_dana["sources"]
    forum, = forum_dana["index_context"]
    add(PERIOD_BRUTON_FORUM_DANA, "index_context", 0, forum, forum_source,
        "REPORTED_PERIOD_UNCONTROLLED_CONTEXT", forum["name"])
    out[-1]["conditional_panel_comparison"] = forum_dana["conditional_comparison"]
    for i, actor in enumerate(forum_dana["actors"]):
        add(PERIOD_BRUTON_FORUM_DANA, "actors", i, actor, dana_source,
            "OPERATOR_EVENT_CONTEXT", actor["name"])
        out[-1]["dana_rite_context"] = forum_dana["dana_rite"]
    thunder_frog = load(PREFIX + PERIOD_CN_THUNDER_FROG[0], PERIOD_CN_THUNDER_FROG[1], read)
    no_promotion(thunder_frog)
    discussion_sources = {source["id"]: source for source in thunder_frog["sources"]}
    for field, kind in (("trajectories", "REPORTED_TRAJECTORY"), ("encounter_contexts", "REPORTED_WILD_CAPTURE")):
        for i, row in enumerate(thunder_frog[field]):
            add(PERIOD_CN_THUNDER_FROG, field, i, row, discussion_sources[row["source_id"]], kind, row["name"])
    bangen = load(PREFIX + PERIOD_CN2001_BANGEN[0], PERIOD_CN2001_BANGEN[1], read)
    no_promotion(bangen)
    row, = bangen["encounter_contexts"]
    add(PERIOD_CN2001_BANGEN, "encounter_contexts", 0, row, bangen["source"], "REPORTED_WILD_CAPTURE", row["name"])
    out[-1]["saved_route_comparison"] = bangen["comparison"]
    spirit = load(PREFIX + PERIOD_CN2003_SPIRIT_KING[0], PERIOD_CN2003_SPIRIT_KING[1], read)
    no_promotion(spirit)
    for i, row in enumerate(spirit["reward_rows"]):
        add(PERIOD_CN2003_SPIRIT_KING, "reward_rows", i, row, spirit["source"], "REPORTED_QUEST_REWARD", row["name"])
    for i, row in enumerate(spirit["wild_capture_contexts"]):
        add(PERIOD_CN2003_SPIRIT_KING, "wild_capture_contexts", i, row, spirit["source"], "REPORTED_WILD_CAPTURE", row["name"])
    yanggesi = load(PREFIX + PERIOD_CN2002_YANGGESI[0], PERIOD_CN2002_YANGGESI[1], read)
    no_promotion(yanggesi)
    row, = yanggesi["encounter_contexts"]
    add(PERIOD_CN2002_YANGGESI, "encounter_contexts", 0, row, yanggesi["source"], "REPORTED_WILD_CAPTURE", row["name"])
    out[-1]["later_static_comparison"] = yanggesi["comparison"]
    gold_black = load(PREFIX + PERIOD_CN2003_GOLD_BLACK[0], PERIOD_CN2003_GOLD_BLACK[1], read)
    no_promotion(gold_black)
    sources = {s["id"]: s for s in gold_black["sources"]}
    for i, row in enumerate(gold_black["context_rows"]):
        add(PERIOD_CN2003_GOLD_BLACK, "context_rows", i, row, sources[row["source_id"]],
            "REPORTED_GROWTH_CONTEXT", row["name"])
        out[-1]["historical_static_comparison"] = gold_black["comparison"]["black" if i == 0 else "gold"]
    for i, row in enumerate(gold_black["partial_numeric_rows"]):
        add(PERIOD_CN2003_GOLD_BLACK, "partial_numeric_rows", i, row, sources[row["source_id"]],
            "REPORTED_PARTIAL_PANEL", row["name"])
    uli = load(PREFIX + PERIOD_TW2006_ULI_KING[0], PERIOD_TW2006_ULI_KING[1], read)
    no_promotion(uli)
    trade = load(PREFIX + ULI_KING_TRADE_COMPARISON[0], ULI_KING_TRADE_COMPARISON[1], read)
    no_promotion(trade)
    require(trade["quest_receipt"] == {"path": PREFIX + PERIOD_TW2006_ULI_KING[0],
            "git_blob": PERIOD_TW2006_ULI_KING[1], "pointer": ["reward_comparison"]},
            "Uli King trade comparison quest receipt")
    trade_comparison = trade["trade_panel_comparison"]
    row, = uli["reward_rows"]
    add(PERIOD_TW2006_ULI_KING, "reward_rows", 0, row, uli["source"], "REPORTED_QUEST_REWARD", row["name"])
    out[-1]["historical_static_comparison"] = {"capture": uli["capture_comparison"],
        "reward": {**uli["reward_comparison"], "trade_panel_comparison": trade_comparison}}
    acquisition_path = PREFIX + ULI_KING_ACQUISITION_COMPARISON[0]
    acquisition = load(acquisition_path, ULI_KING_ACQUISITION_COMPARISON[1], read)
    no_promotion(acquisition)
    parent = acquisition["pet_parent"]
    require((parent["path"], parent["git_blob"], parent["pointer"]) ==
            (out[-1]["source"]["path"], out[-1]["source"]["git_blob"], out[-1]["source"]["pointer"]),
            "Uli King acquisition comparison applies to its exact reward context")
    out[-1]["acquisition_source_comparison"] = {
        "receipt": {"path": acquisition_path, "git_blob": ULI_KING_ACQUISITION_COMPARISON[1]},
        "qualification": acquisition["qualification"],
        "bracelet_route": acquisition["bracelet_route"],
        "pet_talk_comparison": acquisition["pet_talk_comparison"],
        "anniversary_reward_box_verified": acquisition["anniversary_search"]["official_reward_box_contents_verified"],
    }
    capture, = uli["input_capture_rows"]
    add(PERIOD_TW2006_ULI_KING, "input_capture_rows", 0, capture, uli["source"],
        "REPORTED_WILD_CAPTURE", capture["name"])
    out[-1]["exact_source_labels"] = row["requested_pet_names"]
    out[-1]["historical_static_comparison"] = {"capture": uli["capture_comparison"]}
    panel_pin = trade["trade_panel"]
    panel, = [r for r in out if r["source"]["git_blob"] == panel_pin["git_blob"]
              and r["source"]["path"] == panel_pin["path"]
              and r["source"]["pointer"] == panel_pin["pointer"]]
    require(panel["kind"] == "REPORTED_PANEL" and panel["name"] == row["name"], "Uli King trade panel pointer")
    panel["conditional_birth_comparison"] = {
        "receipt": {"path": PREFIX + ULI_KING_TRADE_COMPARISON[0], "git_blob": ULI_KING_TRADE_COMPARISON[1],
                    "pointer": ["trade_panel_comparison"]},
        "record": trade_comparison,
    }
    attach_duanwu_red_comparisons(out, read, "catalogue")
    return out


def attach_duanwu_red_comparisons(rows, read, lane):
    """Attach comparisons to exact historical parents, never create observations."""
    skill_path = PREFIX + "TW-CN-duanwu-red-dinosaur-skill-role-boundary.json"
    skill_blob = "4cbed2e5561e093f1d0fc66b25e89b87035742b6"
    reward_path = PREFIX + "TW-CN-duanwu-red-reward-generation-comparison.json"
    reward_blob = "962d29937c39bc30a8aed869ac8ee5a131859f9e"
    skills = load(skill_path, skill_blob, read)
    rewards = load(reward_path, reward_blob, read)
    for doc in (skills, rewards):
        no_promotion(doc)
        require(doc["summary"]["official_closures"] == 0, "skill and reward evidence boundary")
    require(rewards["pins"][0]["path"] == skill_path and
            rewards["pins"][0]["git_blob"] == skill_blob and
            skills["pins"][0]["git_blob"] == MASTER and
            len(skills["rows"]) == len(rewards["rows"]) == 7,
            "skill-reward parent chain")
    def fingerprint(c):
        return c["template_id"], c["row_sha256"], tuple(c["master_pointer"])
    groups = {}
    for i, (skill, reward) in enumerate(zip(skills["rows"], rewards["rows"])):
        require(reward["parent_pointer"] == ["rows", i] and
                skill["label"] == reward["label"] and fingerprint(skill) == fingerprint(reward) and
                skill["saved_configured_slots"] == reward["configured_slots"],
                "skill and reward candidate fingerprint")
        pin = skills["pins"][skill["parent_pin"]]
        key = (pin["path"], pin["git_blob"], tuple(skill["parent_pointer"]))
        groups.setdefault(key, []).append((i, skill, reward))
    catalogue = PREFIX + "TW-catalogue-51-duanwu-family.json"
    red = PREFIX + "CN2004-70-first-person-growth-witness.json"
    require(set(k[0] for k in groups) == {catalogue, red} and len(groups) == 5,
            "five distinct existing evidence parents")
    expected_path = catalogue if lane == "catalogue" else red
    require(lane in ("catalogue", "recent"), "unknown derivative lane")
    parents = {(r["source"]["path"], r["source"]["git_blob"], tuple(r["source"]["pointer"])): r
               for r in rows if r["source"]["path"] == expected_path}
    selected = {k: v for k, v in groups.items() if k[0] == expected_path}
    require(len(selected) == (4 if lane == "catalogue" else 1) and
            set(selected).issubset(parents), "exact derivative parent coverage")
    if lane == "catalogue":
        quest_path = PREFIX + "CN2003-snake-armor-encounter.json"
        quest_blob = "db58991297ab3590d788d0975c0f6f86940a2cc2"
        quest = load(quest_path, quest_blob, read)
        no_promotion(quest)
        card_path = PREFIX + "TW-CN2002-duanwu-card-context.json"
        card_blob = "55f7cef40c90a8d5d8f1f1f167fa4d1d898d71ff"
        cards = load(card_path, card_blob, read)
        no_promotion(cards)
        require(cards["official_closures"] == 0 and len(cards["rows"]) == len(selected),
                "four distribution context records")
        require(quest["pins"]["role_parent"]["path"] == reward_path and
                quest["pins"]["role_parent"]["git_blob"] == reward_blob and
                quest["summary"]["official_closures"] == 0 and len(quest["rows"]) == len(selected),
                "snake armor source and role chain")
        for i, quest_row in enumerate(quest["rows"]):
            require(quest_row["role_parent_pointer"] == ["rows", i] and
                    quest_row["label"] == rewards["rows"][i]["label"] and
                    fingerprint(quest_row) == fingerprint(rewards["rows"][i]),
                    "snake armor candidate fingerprint")
            card = cards["rows"][i]
            require(card["label"] == quest_row["label"] and fingerprint(card) == fingerprint(quest_row),
                    "card context uses the same candidate without verifying distribution")
    for key, items in selected.items():
        parent = parents[key]
        raw_candidates = parent["record"]["candidate_comparisons" if lane == "catalogue" else "candidate_references"]
        require([fingerprint(c) for c in raw_candidates] == [fingerprint(s) for _, s, _ in items] and
                [(c["template_id"], c["row_sha256"]) for c in parent["candidate_references"]] ==
                [(s["template_id"], s["row_sha256"]) for _, s, _ in items],
                "derivative agrees with original query candidate references")
        if lane == "catalogue":
            require(parent["name"] == items[0][1]["label"] and len(items) == 1 and
                    parent["record"]["reported_initial_skills"] == items[0][1]["reported_catalogue_initial_skills"] and
                    parent["record"]["reported_learnable_skills"] == items[0][1]["reported_catalogue_learnable_skills"],
                    "snake exact catalogue skill roles")
        else:
            require(parent["name"] == "红暴" and
                    [s["template_id"] for _, s, _ in items] == [106, 303, 724] and
                    all(s["reported_player_skill_absence"]["scope"] ==
                        "ONE_PLAYER_OWNED_RED_DINOSAUR_NOT_A_VERIFIED_BIRTH_SNAPSHOT" for _, s, _ in items),
                    "red source label and individual skill context")
        parent["skill_role_comparison"] = {
            "source": {"path": skill_path, "git_blob": skill_blob},
            "qualification": QUAL,
            "rows": [{"pointer": ["rows", i], "record": s} for i, s, _ in items],
            "source_context": [x for x in skills["sources"] if
                               (x["id"] == "CN20040118") == (lane == "recent")],
            "limits": skills["limits"]}
        parent["reward_generation_comparison"] = {
            "source": {"path": reward_path, "git_blob": reward_blob},
            "qualification": QUAL,
            "rows": [{"pointer": ["rows", i], "record": r} for i, _, r in items],
            "code_semantics": rewards["code_semantics"], "limits": rewards["limits"]}
        if lane == "catalogue":
            i = items[0][0]
            parent["quest_encounter_comparison"] = {
                "source": {"path": quest_path, "git_blob": quest_blob, "pointer": ["rows", i]},
                "qualification": QUAL,
                "record": quest["rows"][i],
                "source_context": quest["sources"],
                "limits": quest["limits"],
            }
            parent["distribution_context"] = {
                "source": {"path": card_path, "git_blob": card_blob, "pointer": ["rows", i]},
                "qualification": QUAL,
                "record": cards["rows"][i],
                "source_context": cards["sources"],
                "limits": cards["limits"],
            }
        if lane == "recent":
            parent["reward_generation_comparison"]["red_reward"] = rewards["red_reward"]
            parent["skill_role_comparison"]["red_variant_context"] = skills["red_variant_context"]


# Recent accepted receipts: exact source labels and separate role/state lanes.
# Attach derivative comparisons to their source observation, never count them as new samples.
def recent_period_context(read=read_local):
    pins = (
        ("TW2016-riding-enhancement-growth-context.json", "6e6d855b243040af67b77d21c7e118793ba74d3e"),
        ("TW2016-2022-riding-state-boundary.json", "4870acd61ab8ea3087c8498c656dd756fbb4295f"),
        ("TW2004-WAYI-hunting-reward-context.json", "f53d85972e91dc0ea7787d3056a560b873f847c2"),
        ("TW2004-2005-airway-skill-actor-context.json", "232e50c38b8ff1e185cedab5081663f6372d2d54"),
        ("CN2003-lobite-quest-reward-context.json", "f78ae2f1a3832f6ef535e7fc68db04213e8b4bb7"),
        ("CN2003-sea-reference-panel-comparison.json", "0403b2f6a15246d265bda228d4137e32ad84545a"),
        ("CN2004-shikejie-partial-birth-report.json", "200f8cf318c1fbbb12892ba4b41259da9053aec2"),
        ("CN2004-70-first-person-growth-witness.json", "d53f389d6a3a78b1965bb92254816281a409126f"),
        ("CN2001-2002-TW2011-2012-growth-witness-screen.json", "f6cef16c66b2f59238d8567d83a6435ecdcad279"),
        ("TW2016-duanwu-zero-rebirth-growth-delta.json", "53cb2357248af56e22485f994823033d79792e8a"),
        ("TW2004-snake-hunter-and-christmas-context.json", "5d0d430faa5fced4e1e427be21bb4f9401d0968d"),
        BRAWL_REWARDS,
        DADI_LOST_SEA,
        DADI_LAUNCH,
        SHENGSI_GOLD,
    )
    docs = [load(PREFIX + path, blob, read) for path, blob in pins]
    riding, state, hunt, airway, lobite, sea, partial, witness, growth_screen, duanwu, snake_hunt, brawl, dadi, launch, shengsi = docs
    joint_path = "evidence/asset-comparison/TW2004-airway-joint-birth-witness.json"
    joint_blob = "ad274aa61a2b2afa308a2c738aa72824e56cf2de"
    raw = read(joint_path)
    require(git_blob(raw) == joint_blob, "Airway joint receipt blob")
    joint = json.loads(raw)
    for doc in (*docs, joint):
        no_promotion(doc)
        require(doc["summary"]["official_closures"] == 0 and doc["original_assets_published"] is False,
                "recent source boundary")
    require(state["pins"][0]["git_blob"] == pins[0][1] and
            state["state_boundary"]["parent_sample_pointer"] == ["paired_endpoint"], "enhanced endpoint parent")
    require(joint["pins"][0]["git_blob"] == pins[3][1] and
            joint["sample_pointer"] == ["pet_sample", "reported_level1_samples"], "Airway sample parent")
    out = []
    def add(index, pointer, row, kind, labels, candidates=(), extra=None):
        path, blob = pins[index]
        require(all(isinstance(x, str) and x for x in labels), "exact source labels")
        refs = []
        for c in candidates:
            ptr = c["master_pointer"]
            require(type(c["template_id"]) is int and len(ptr) == 2 and
                    ptr[0] == "pet_flag_1_field_projections" and type(ptr[1]) is int and 0 <= ptr[1] < 467
                    and re.fullmatch("[0-9a-f]{64}", c["row_sha256"]), "recent candidate fingerprint")
            refs.append({"template_id": c["template_id"], "row_sha256": c["row_sha256"],
                         "master_pointer": ptr, "master_blob": MASTER,
                         "role": "CONDITIONAL_REFERENCE_NOT_OFFICIAL_IDENTITY"})
        doc = docs[index]
        result = {"kind": kind, "name": labels[0], "exact_source_labels": labels,
                  "source": {"path": PREFIX + path, "git_blob": blob, "pointer": pointer},
                  "source_context": doc.get("sources", [doc.get("source")]), "qualification": QUAL,
                  "candidate_references": refs, "official_identity_verified": False, "record": row}
        if extra:
            result.update(extra)
        out.append(result)
    for i, row in enumerate(riding["rows"]):
        require(row["candidate_scope"] == "BASE_NAME_ONLY_NOT_ENHANCED_TEMPLATE", "enhancement identity")
        add(0, ["rows", i], row, "REPORTED_ENHANCEMENT_ROUTE", [row["label"]], row["candidate_references"],
            {"reported_rules": riding["reported_rules"]})
    endpoint = riding["paired_endpoint"]
    require(endpoint["state"] == "ENHANCED_ZERO_REBIRTH_PLAYER_REPORT" and
            endpoint["prediction_is_observation"] is False and endpoint["base_template_fit_attempted"] is False,
            "enhancement endpoint distinct")
    require(state["state_boundary"]["sample_label"] == endpoint["label"] and
            all(c["enhanced_reported_panel"] == endpoint["level1"] for c in state["state_boundary"]["comparison"]),
            "state comparison does not introduce a new sample")
    add(0, ["paired_endpoint"], endpoint, "REPORTED_ENHANCED_TRAJECTORY", [endpoint["label"]],
        extra={"state_comparison": {"source": {"path": PREFIX + pins[1][0], "git_blob": pins[1][1],
                                              "pointer": ["state_boundary"]},
                                    "record": state["state_boundary"], "conflicts": state["conflicts"],
                                    "source_context": state["sources"]}})
    for i, row in enumerate(hunt["rows"]):
        require(row["actual_delivery_verified"] is False, "announced reward not delivered")
        add(2, ["rows", i], row, "REPORTED_HISTORIC_REWARD_ROLE", [row["label"]], row["candidate_master_rows"],
            {"historical_event": hunt["historical_event"]})
    sample = airway["pet_sample"]
    require([c["template_id"] for c in sample["comparisons"]] == [121, 995], "Airway same-name candidates")
    for comparison, replay in zip(sample["comparisons"], joint["rows"]):
        require((comparison["template_id"], comparison["row_sha256"], comparison["master_pointer"]) ==
                (replay["template_id"], replay["row_sha256"], replay["master_pointer"]) and
                [h["panel"] for h in replay["hits"]] == sample["reported_level1_samples"],
                "Airway exact source and comparison identity")
    add(3, ["pet_sample"], sample, "REPORTED_LEVEL1_ACQUISITION_SAMPLE", [sample["label"]], sample["comparisons"],
        {"joint_birth_comparison": {"source": {"path": joint_path, "git_blob": joint_blob, "pointer": ["rows"]},
                                   "rows": joint["rows"], "summary": joint["summary"]}})
    for i, row in enumerate(airway["skill_routes"]):
        labels = ([row["reported_drop_actor"]] if "reported_drop_actor" in row else
                  row["eligible_labels"] if "eligible_labels" in row else [row["eligible_label"]])
        # A drop actor and a recipient are not interchangeable; spelling candidates are not query aliases.
        add(3, ["skill_routes", i], row, "REPORTED_SKILL_ROUTE_ROLE", labels,
            extra={"role_boundary": airway["role_boundary"]})
    # Attach the accepted saved-configuration comparison to its exact parent.
    # Never create a new historical observation or join a skill-drop actor.
    cross_path = PREFIX + "TW2004-airway-hunt-saved-config-crosscheck.json"
    cross_blob = "9e68dffbd177df0934255399304ae98fbae6ae7a"
    cross = load(cross_path, cross_blob, read)
    no_promotion(cross)
    require(cross["summary"]["official_closures"] == 0 and
            cross["airway_joint_prior"]["git_blob"] == joint_blob and
            cross["airway_joint_prior"]["reevaluated"] is False,
            "crosscheck evidence boundary")
    cross_pins = {p["path"]: p["git_blob"] for p in cross["pins"]}
    parents = {(r["source"]["path"], tuple(r["source"]["pointer"])): r for r in out
               if r["kind"] in ("REPORTED_HISTORIC_REWARD_ROLE",
                                "REPORTED_LEVEL1_ACQUISITION_SAMPLE")}
    require(len(parents) == len(cross["rows"]) == 8, "crosscheck parent coverage")
    seen = set()
    for i, comparison in enumerate(cross["rows"]):
        key = (comparison["source"]["path"], tuple(comparison["source"]["pointer"]))
        require(key in parents and key not in seen, "crosscheck unique source pointer")
        seen.add(key)
        parent = parents[key]
        require(parent["name"] == comparison["label"] and
                cross_pins[key[0]] == parent["source"]["git_blob"],
                "crosscheck parent label and source fingerprint")
        def identity(c):
            return c["template_id"], c["row_sha256"], tuple(c["master_pointer"])
        require([identity(c) for c in comparison["candidates"]] ==
                [identity(c) for c in parent["candidate_references"]],
                "crosscheck candidate fingerprints")
        parent["saved_configuration_crosscheck"] = {
            "source": {"path": cross_path, "git_blob": cross_blob, "pointer": ["rows", i]},
            "qualification": QUAL, "record": comparison, "limits": cross["limits"]}
    require(seen == set(parents), "all crosscheck parents attached")
    panel_path = "evidence/source-screen/CN70-lobite-reference-panel-comparison.json"
    panel_blob = "adc5b74f3cbc4ebbbc6ad8e16814246a02628087"
    panel = load(panel_path, panel_blob, read)
    no_promotion(panel)
    require(panel["summary"]["official_closures"] == 0 and
            panel["summary"]["measured_individual_samples"] == 0 and
            panel["original_assets_published"] is False, "Lobite panel boundary")
    require(panel["pins"][0]["git_blob"] == pins[4][1] and
            panel["pins"][0]["pointer"] == ["rows", 0], "Lobite quest parent")
    require(len(lobite["rows"]) == 1, "Lobite quest count")
    row = lobite["rows"][0]
    require(row["label"] == panel["reference"]["label"] == "洛比特" and
            row["reported_level"] == panel["reference"]["level"] == 1 and
            row["role"] == "REPORTED_LEVEL_ONE_QUEST_REWARD" and
            panel["reference"]["acquisition_role"] == "QUEST_REWARD_NOT_WILD_COORDINATE",
            "Lobite exact reward subject")
    require(len(row["candidate_references"]) == 1 and
            identity(row["candidate_references"][0]) == identity(panel["candidate"]),
            "Lobite same candidate fingerprint")
    add(4, ["rows", 0], row, "REPORTED_QUEST_REWARD", [row["label"]], row["candidate_references"],
        {"reference_panel_comparison": {"source": {"path": panel_path, "git_blob": panel_blob},
                                        "record": panel}})
    require(sea["summary"]["source_labels"] == len(sea["rows"]) == 14 and
            sea["summary"]["measured_individual_samples"] == 0, "marine source family")
    for i, row in enumerate(sea["rows"]):
        require(row["reported_level"] == 1 and not row["individual_measurement_verified"],
                "marine reference is not a measured sample")
        add(5, ["rows", i], row, "REPORTED_MARINE_REFERENCE", [row["label"]],
            row["candidate_references"], {"source_family": sea["source_family"]})
    # Both accepted marine replays are derivatives of the same 14 reference rows.
    # Preserve unmatched coordinates and conditional candidate identity.
    floor_path = PREFIX + "CN2003-marine-same-carrier-named-floor-replay.json"
    floor_blob = "a96bd5bad14e328c3eacfff8725e8c92987f6a0f"
    capture_path = PREFIX + "CN2003-marine-capture-gate-priority-replay.json"
    capture_blob = "42a593510565b036e3134ee4edd2309368b82043"
    floor = load(floor_path, floor_blob, read)
    capture = load(capture_path, capture_blob, read)
    for doc in (floor, capture):
        no_promotion(doc)
        require(doc["summary"]["official_closures"] == 0 and
                doc["original_assets_published"] is False, "marine derivative boundary")
    require(floor["pins"][0]["path"] == PREFIX + pins[5][0] and
            floor["pins"][0]["git_blob"] == pins[5][1] and
            capture["pins"][0]["path"] == floor_path and
            capture["pins"][0]["git_blob"] == floor_blob,
            "marine derivative parent chain")
    marine = [r for r in out if r["kind"] == "REPORTED_MARINE_REFERENCE"]
    require(len(marine) == len(floor["rows"]) == len(capture["rows"]) == 14,
            "marine derivative coverage")
    for i, (parent, frow, crow) in enumerate(zip(marine, floor["rows"], capture["rows"])):
        require(parent["source"]["pointer"] == frow["parent_pointer"] == crow["parent_pointer"] == ["rows", i] and
                parent["name"] == frow["label"] == crow["label"] and
                [identity(c) for c in parent["candidate_references"]] ==
                [identity(c) for c in frow["candidate_references"]] ==
                [identity(c) for c in crow["candidate_references"]],
                "marine exact parent and candidate fingerprints")
        require([p["point"] for p in crow["points"]] == frow["reported_points"] and
                crow["floor"] == frow["expected_comparison_floor"],
                "marine printed points and conditional floor")
        parent["named_floor_comparison"] = {
            "source": {"path": floor_path, "git_blob": floor_blob, "pointer": ["rows", i]},
            "qualification": QUAL, "record": frow, "limits": floor["limits"]}
        parent["capture_configuration_comparison"] = {
            "source": {"path": capture_path, "git_blob": capture_blob, "pointer": ["rows", i]},
            "qualification": QUAL, "record": crow, "limits": capture["limits"]}
    require(len(partial["rows"]) == 1 and partial["pins"][0]["git_blob"] == pins[5][1],
            "partial report separate source")
    row = partial["rows"][0]
    parent_index = partial["pins"][0]["pointer"][1]
    sea_row = sea["rows"][parent_index]
    require(row["label"] == sea_row["label"] == "史克杰" and
            row["same_page_reference_panel"] == sea_row["reference_panel"] and
            row["same_page_reference_panel_already_counted"] is True and
            row["reported_panel"] == [None, 11, 8, 13] and row["reported_hp"] is None and
            len(row["candidate_references"]) == len(sea_row["candidate_references"]) == 1 and
            identity(row["candidate_references"][0]) == identity(sea_row["candidate_references"][0]),
            "partial report must not duplicate or fill missing HP")
    add(6, ["rows", 0], row, "REPORTED_MARINE_PARTIAL_BIRTH", [row["label"]],
        row["candidate_references"])
    require(witness["pins"][0]["git_blob"] == MASTER and
            witness["summary"]["source_records"] == len(witness["rows"]) == 4 and
            witness["summary"]["independently_recomputed_growth"] == 0,
            "first-person growth scope")
    for i, row in enumerate(witness["rows"]):
        require(row["source_pointer"] == ["body", "growth_report", i] and
                row["reported_end_panel"] is None and row["reported_rebirth_count"] is None,
                "first-person exact position and absent endpoints")
        add(7, ["rows", i], row, "REPORTED_FIRST_PERSON_GROWTH", [row["label"]],
            row["candidate_references"], {"limits": witness["limits"]})
    # Direct historical reference values and indexed leads are distinct grades.
    sources = {r["id"]: r for r in growth_screen["sources"]}
    require(len(sources) == 3 and len(growth_screen["rows"]) == 9 and
            growth_screen["summary"]["verified_new_independent_paired_measurements"] == 0,
            "growth screen source boundary")
    for i, row in enumerate(growth_screen["rows"]):
        source = sources[row["source_id"]]
        require(row["template_join"] is None and source["access"] == "DIRECT_WEB_TEXT_READ",
                "direct period context does not establish template identity")
        kind = ("REPORTED_PERIOD_GROWTH_REFERENCE" if row["kind"].startswith("AUTHOR_")
                else "REPORTED_PERIOD_GROWTH_AGGREGATE" if row["kind"] == "REPORTED_INDIVIDUAL_AGGREGATE_ONLY"
                else "REPORTED_PERIOD_UNCONTROLLED_CONTEXT")
        add(8, ["rows", i], row, kind, [row["label"]], extra={
            "source_context": [source], "source_grade": "DIRECT_DATED_PLAYER_TEXT",
            "limits": growth_screen["limits"]})
    def candidate_parent(pin, candidates, label):
        parent = load(pin["path"], pin["git_blob"], read)
        pointer = pin["pointer"]
        require(pointer[0] == "rows" and len(pointer) == 2, "catalogue row pointer")
        parent_row = parent["rows"][pointer[1]]
        require(parent_row["name"] == label and
                [identity(c) for c in candidates] ==
                [identity(c) for c in parent_row["candidate_comparisons"]],
                "exact catalogue name and candidate fingerprints")
        return parent_row
    for i, row in enumerate(growth_screen["indexed_leads"]):
        comparison = row["comparison"]
        pin = growth_screen["pins"][comparison["parent_pin"]]
        candidate_parent(pin, comparison["candidate_references"], row["label"])
        require(row["access"] == "SEARCH_INDEX_ONLY_DIRECT_ORIGINAL_FAILED" and
                comparison["identity_confirmed"] is False,
                "indexed trajectory not authenticated")
        add(8, ["indexed_leads", i], row, "INDEXED_GROWTH_ENDPOINT_LEAD", [row["label"]],
            comparison["candidate_references"], {"source_context": [{"url": row["url"], "access": row["access"]}],
            "source_grade": "SEARCH_INDEX_ONLY", "limits": growth_screen["limits"]})
    water = growth_screen["additional_index_lead"]
    named = water["named_crosscheck"]
    comp = named["comparison"]
    candidate_parent(comp, [comp["candidate"]], named["reported_name"])
    require(water["template_join"] is None and water["initial_level"] is None and
            comp["identity_confirmed"] is False and named["source_family_count"] == 1,
            "water snake conditional name only")
    add(8, ["additional_index_lead"], water, "INDEXED_ACQUISITION_GROWTH_LEAD", [water["label"]],
        [comp["candidate"]], {"source_context": [{"url": water["url"], "access": water["access"]},
        {"url": named["source_url"], "access": named["access"]}], "source_grade": "SEARCH_INDEX_ONLY",
        "limits": growth_screen["limits"]})
    parent_pin = duanwu["comparison_parent"]
    parent = load(parent_pin["path"], parent_pin["git_blob"], read)
    require(duanwu["source"]["source_families"] == 1 and
            duanwu["summary"]["new_source_families"] == duanwu["summary"]["paired_endpoint_positions"] ==
            duanwu["summary"]["verified_independent_observations"] == 0 and len(duanwu["rows"]) == 6,
            "Duanwu one known source family and no paired trajectory")
    for i, row in enumerate(duanwu["rows"]):
        ptr = row["parent_pointer"]
        parent_row = parent["rows"][ptr[1]]
        require(ptr[0] == "rows" and row["source_position"] == i and
                parent_row["name"] == row["label"] and
                [identity(row["candidate"])] == [identity(c) for c in parent_row["candidate_comparisons"]] and
                row["rebirth"] == 0 and row["paired_individual_id"] is None and
                row["existing_exact_tuple"] is False,
                "Duanwu exact row and conditional template, not paired individual")
        add(9, ["rows", i], row, "INDEXED_ZERO_REBIRTH_PANEL", [row["label"]], [row["candidate"]],
            {"source_grade": "SEARCH_INDEX_ONLY", "limits": duanwu["limits"]})
    require(snake_hunt["pins"]["candidate_master"]["git_blob"] == MASTER and
            snake_hunt["pins"]["airway_sample"]["git_blob"] == pins[3][1] and
            snake_hunt["pins"]["airway_comparison"]["git_blob"] == cross_blob and
            len(snake_hunt["rows"]) == 4, "snake hunter evidence chain")
    for i, row in enumerate(snake_hunt["rows"]):
        add(10, ["rows", i], row, "REPORTED_SNAKE_HUNTER_REWARD_CONTEXT", [row["label"]],
            row["candidate_references"], {"christmas": snake_hunt["christmas"] if row["christmas_reward_reports"] else None,
                                          "related_sightings": snake_hunt["related_sightings"],
                                          "limits": snake_hunt["limits"]})
    floor_context = snake_hunt["separate_airway"]
    airway_parent = parents[(PREFIX + pins[3][0], tuple(floor_context["earlier_sample_pointer"]))]
    require(floor_context["template_id"] == airway_parent["candidate_references"][0]["template_id"] and
            floor_context["reported_point"] == sample["reported_level1_acquisition_location"]["xy"] and
            floor_context["reported_floor_name"] == sample["reported_level1_acquisition_location"]["map"] and
            floor_context["later_rect"] ==
            cross["rows"][0]["candidates"][0]["later_comparison"]["first_lv1_route"]["rect"],
            "named floor attaches only to the earlier Airway report")
    airway_parent["later_named_floor_context"] = {
        "source": {"path": PREFIX + pins[10][0], "git_blob": pins[10][1], "pointer": ["separate_airway"]},
        "qualification": QUAL, "record": floor_context}
    attach_duanwu_red_comparisons(out, read, "recent")
    for i, row in enumerate(brawl["rows"]):
        prize = brawl["redemption_list"]["rows"][row["position"] - 1]
        require(prize["label"] == row["item_label"] and prize["points"] == row["listed_points"],
                "brawl prize row matches printed listing")
        name = row["pet_name"]
        labels = [name, row["item_label"]] if name else [row["item_label"]]
        dojo = [{"box_label": route["box_label"], **item}
                for route in brawl["dojo"]["routes"] for item in route["contents"]
                if name and item["item_label"] == name + "盒子"]
        revision = brawl["event"]["point_revision"]
        add(-4, ["rows", i], row, "OPERATOR_EVENT_CONTEXT", labels, extra={
            "listed_route": "BRAWL_POINTS_EXCHANGE",
            "list_dated": brawl["redemption_list"]["list_dated"],
            "point_revision": revision if row["item_label"] == revision["example_item_label"] else None,
            "dojo_box_contents": dojo,
        })
    capture = dadi["event"]["community_first_position_claim"]
    for i, row in enumerate(dadi["rows"]):
        web_id = row["catalogue_web_id"]
        add(-3, ["rows", i], row, "OPERATOR_FAMILY_CONTEXT", [row["name"]], extra={
            "realm": "大地女神",
            "community_capture_context": capture if row["operator_body_div_index"] == capture["operator_body_div_index"] else None,
            "catalogue_sample_readback": [r for r in dadi["growth_page_readbacks"] if r["web_id"] == web_id],
        })
    for i, row in enumerate(launch["rows"]):
        add(-2, ["rows", i], row, "OPERATOR_EVENT_CONTEXT", [row["name"]],
            extra={"realm": launch["realm_settings"]["scope"]})
    early_gold = load(PREFIX + GOLD_EARLY_ROUTE[0], GOLD_EARLY_ROUTE[1], read)
    no_promotion(early_gold)
    require(early_gold["prior"]["blob"] == SHENGSI_GOLD[1]
            and early_gold["summary"]["official_closures"] == 0
            and early_gold["capture_context"]["reported_points"] == shengsi["coordinate_report"]["reported_points"]
            and early_gold["capture_context"]["independent_coordinate_increment"] == 0,
            "early capture guide reuses exact later coordinate set")
    def early_context(field):
        return {"source": {"path": PREFIX + GOLD_EARLY_ROUTE[0], "git_blob": GOLD_EARLY_ROUTE[1],
                           "pointer": [field]}, "record": early_gold[field], "source_context": early_gold["sources"]}
    for i, row in enumerate(shengsi["panel_rows"]):
        add(-1, ["panel_rows", i], row, "OPERATOR_PROMO_PANEL", [row["name"]])
    route = shengsi["route"]
    add(-1, ["route"], route, "OPERATOR_EVENT_CONTEXT", [route["name"]],
        extra={"older_wild_battle_context": shengsi["wild_battle_context"],
               "early_mainland_skill_context": early_context("skill_context"),
               "early_mainland_growth_context": early_context("growth_context")})
    coordinates = shengsi["coordinate_report"]
    add(-1, ["coordinate_report"], coordinates, "REPORTED_WILD_CAPTURE", [coordinates["name"]],
        extra={"early_mainland_capture_context": early_context("capture_context")})
    chicken = load(PREFIX + CHICKEN_REWARD_DELTA[0], CHICKEN_REWARD_DELTA[1], read)
    source_readback = chicken_source_readback(chicken, read)
    no_promotion(chicken)
    require(chicken["summary"]["new_threshold_conflicts"] == chicken["summary"]["official_closures"] == 0,
            "chicken evidence scope")
    crosswalk = chicken["catalogue_crosswalk"]
    catalogue = load(crosswalk["path"], crosswalk["blob"], read)
    require(crosswalk["new_numeric_positions"] == 0
            and crosswalk["prior_zero_rebirth_level1_positions"] == catalogue["summary"]["zero_rebirth_level1_rows"] == 59
            and chicken["other_acquisition"]["prior_weekly_context_pointer"]["blob"] == crosswalk["blob"]
            and catalogue["historical_context"][0]["url"] == next(r["url"] for r in chicken["sources"] if r["id"] == "jan04"), "reuse chicken catalogue, no new sample or weekly reward count")
    for c in crosswalk["rows"]:
        original = catalogue["rows"][c["catalogue_pointer"][1]]
        require(c["catalogue_label"] == original["name"]
                and c["face"] == original["cn_compiled_positions"][0]["face"]
                and c["master_exact_label_matches"] == original["master_exact_label_matches"] == 0
                and c["identity_join_verified"] is False, "chicken name and face evidence only")
    for field, labels in (("other_acquisition", ["波奇肯"]),
                          ("chicken_family_competition", chicken["chicken_family_competition"]["reported_names"])):
        row = chicken[field]
        require(row["actual_grant_verified"] is False, "chicken grant boundary")
        out.append({"kind": "OPERATOR_CHICKEN_REWARD_CONTEXT", "name": labels[0], "exact_source_labels": labels,
                    "source": {"path": PREFIX + CHICKEN_REWARD_DELTA[0], "git_blob": CHICKEN_REWARD_DELTA[1],
                               "pointer": [field]}, "source_context": chicken["sources"],
                    "source_readback": source_readback,
                    "qualification": QUAL, "candidate_references": [], "official_identity_verified": False, "record": row,
                    "catalogue_reference": {"path": crosswalk["path"], "blob": crosswalk["blob"],
                                             "rows": [c for c in crosswalk["rows"] if c["cn_reported_label"] in labels]}})
    return out


def verify_recent_period_context(rows):
    require(Counter(r["kind"] for r in rows) == {
        "REPORTED_ENHANCEMENT_ROUTE": 29, "REPORTED_ENHANCED_TRAJECTORY": 1,
        "REPORTED_HISTORIC_REWARD_ROLE": 7, "REPORTED_LEVEL1_ACQUISITION_SAMPLE": 1,
        "REPORTED_SKILL_ROUTE_ROLE": 5, "REPORTED_QUEST_REWARD": 1,
        "REPORTED_MARINE_REFERENCE": 14, "REPORTED_MARINE_PARTIAL_BIRTH": 1,
        "REPORTED_FIRST_PERSON_GROWTH": 4,
        "REPORTED_PERIOD_GROWTH_REFERENCE": 6, "REPORTED_PERIOD_GROWTH_AGGREGATE": 2,
        "REPORTED_PERIOD_UNCONTROLLED_CONTEXT": 1, "INDEXED_GROWTH_ENDPOINT_LEAD": 2,
        "INDEXED_ACQUISITION_GROWTH_LEAD": 1, "INDEXED_ZERO_REBIRTH_PANEL": 6,
        "REPORTED_SNAKE_HUNTER_REWARD_CONTEXT": 4, "OPERATOR_EVENT_CONTEXT": 13,
        "OPERATOR_FAMILY_CONTEXT": 4, "OPERATOR_PROMO_PANEL": 2, "REPORTED_WILD_CAPTURE": 1,
        "OPERATOR_CHICKEN_REWARD_CONTEXT": 2},
        "recent context counts")
    require(len({(r["source"]["git_blob"], tuple(r["source"]["pointer"])) for r in rows}) == len(rows),
            "recent context pointer uniqueness")
    brawl = [row for row in rows if row["source"]["git_blob"] == BRAWL_REWARDS[1]]
    require([row["record"]["listed_points"] for row in brawl] == [10] * 8 + [180, 200]
            and all(not row["record"]["actual_grant_verified"] and not row["candidate_references"]
                    and not row["list_dated"] for row in brawl), "brawl listing and grant boundary")
    require(not select_period_numeric(brawl, name="柏洛德")
            and select_period_numeric(brawl, name="格洛德盒子")[0]["record"]["pet_name"] is None,
            "source item label must not alias to 柏洛德")
    robot, = select_period_numeric(brawl, name="帖伊諾斯")
    bull, = select_period_numeric(brawl, name="布爾摩")
    require(robot["point_revision"]["points_before"] == 100
            and robot["point_revision"]["points_after"] == robot["record"]["listed_points"] == 200
            and robot["point_revision"]["effective_local"] == "2012-10-19T00:01:00+08:00"
            and robot["dojo_box_contents"] == [{"box_label": "道場一號箱", "item_label": "帖伊諾斯盒子", "stated_percent": 5}]
            and bull["point_revision"] is None
            and bull["dojo_box_contents"] == [{"box_label": "道場二號箱", "item_label": "布爾摩盒子", "stated_percent": 5}],
            "brawl points and dojo box routes remain separate")
    dadi = [row for row in rows if row["source"]["git_blob"] == DADI_LOST_SEA[1]]
    first, second = select_period_numeric(dadi, name="那提拉")
    require(first["record"]["operator_body_div_index"] == 246
            and first["record"]["catalogue_web_id"] == 327
            and first["community_capture_context"]["reported_location"] == "飼養森林"
            and second["record"]["operator_body_div_index"] == 256
            and second["record"]["catalogue_web_id"] is None
            and second["community_capture_context"] is None
            and second["catalogue_sample_readback"] == [], "two printed 那提拉 positions remain distinct")
    require(all(row["realm"] == "大地女神" and row["record"]["operator_level1_route"] is None
                and row["record"]["operator_release_status"] is None
                and not row["record"]["actual_grant_verified"] and not row["candidate_references"] for row in dadi)
            and sum(len(row["catalogue_sample_readback"]) for row in dadi) == 9
            and all(r["numeric_sample_positions"] == 0
                    for row in dadi for r in row["catalogue_sample_readback"]),
            "Dadi name-only and empty catalogue tables do not become an acquisition or growth record")
    launch = [row for row in rows if row["source"]["git_blob"] == DADI_LAUNCH[1]]
    tiger, = select_period_numeric(launch, name="普魯夏")
    tyranno, = select_period_numeric(launch, name="斑尼迪克")
    require(tiger["record"]["condition"]["deadline_local_date"] == "2017-05-31"
            and tiger["record"]["other_announced_item"] == "藍虎騎證"
            and tyranno["record"]["required_item_label_context"] == "魔法鑽戒[火LV3-1]"
            and tyranno["record"]["operator_list_encounter_location"] == "帕拉火之眼"
            and tyranno["record"]["exact_encounter_coordinates"] is None
            and not tyranno["record"]["community_capture_context"]["actual_consumption_verified"]
            and tyranno["record"]["dadi_native_item_id"] is None
            and tyranno["record"]["mixed25_comparison"]["item_present_only_in_alternate_table"]
            and all(row["realm"] == "大地女神" and not row["record"]["actual_grant_verified"]
                    and not row["candidate_references"] for row in launch),
            "Dadi launch gift and capture item stay realm and source scoped")
    shengsi = [row for row in rows if row["source"]["git_blob"] == SHENGSI_GOLD[1]]
    pictures = select_period_numeric(shengsi, kind="OPERATOR_PROMO_PANEL")
    route, = select_period_numeric(shengsi, kind="OPERATOR_EVENT_CONTEXT")
    coordinates, = select_period_numeric(shengsi, kind="REPORTED_WILD_CAPTURE")
    require([row["record"]["panel"] for row in pictures] == [[63, 17, 10, 9], [63, 14, 8, 5]]
            and all(row["record"]["level"] == 1 and row["record"]["rebirth_count"] is None
                    and not row["record"]["capture_executed"] and not row["candidate_references"]
                    for row in pictures), "two distinct pictured level-one vectors")
    map_window = pictures[1]["record"]["map_window"]
    require(map_window["xy"] == [47, 52] and map_window["capture_xy"] is None
            and map_window["xy"] not in coordinates["record"]["reported_points"]
            and len(coordinates["record"]["reported_points"]) == 5
            and route["older_wild_battle_context"]["area_enemy_level_range"] == [135, 140]
            and route["older_wild_battle_context"]["actor_specific_level_range"] is None
            and route["record"]["item_ui"]["item_consumed_on_pet_capture"] is None,
            "map window, reported level-one coordinates and older wild battle stay distinct")
    early = coordinates["early_mainland_capture_context"]
    require(early["source"]["git_blob"] == GOLD_EARLY_ROUTE[1]
            and early["record"]["reported_points"] == coordinates["record"]["reported_points"]
            and not early["record"]["actual_capture_executed"]
            and early["record"]["reported_steps"][-1]["equipment_required"] is False
            and early["record"]["reported_steps"][-1]["reported_consumed_on_success"] is True
            and route["early_mainland_skill_context"]["record"]["innate_skill_verified"] is False
            and route["early_mainland_growth_context"]["record"]["actual_paired_endpoints"] is None,
            "early mainland context adds no independent coordinate or specimen count")
    chicken = select_period_numeric(rows, kind="OPERATOR_CHICKEN_REWARD_CONTEXT")
    require(len(chicken) == 2 and chicken[0]["record"]["reported_cadence"] == "WEEKLY"
            and chicken[0]["record"]["exact_rank"] is None
            and chicken[1]["record"]["reported_version"] == "CN8.5"
            and chicken[1]["record"]["individual_grant_guaranteed"] is None
            and not any(r["candidate_references"] for r in chicken), "separate chicken reward roles")
    dog = select_period_numeric(rows, name="拉奇魯哥")
    require(len(dog) == 2 and len(select_period_numeric(dog, template=71)) == 1 and
            not dog[1]["candidate_references"], "enhanced sample does not inherit base template")
    require([c["template_id"] for c in dog[1]["state_comparison"]["record"]["comparison"]] == [71, 99],
            "enhanced exclusions remain visible")
    air = [r for r in select_period_numeric(rows, name="艾柏瑞")
           if r["kind"] in ("REPORTED_LEVEL1_ACQUISITION_SAMPLE", "REPORTED_SKILL_ROUTE_ROLE")]
    require(len(air) == 2 and len(select_period_numeric(air, template=121)) == 1 and
            [h["matching_combinations"] for h in air[0]["joint_birth_comparison"]["rows"][0]["hits"]]
            == [694, 961, 126, 0, 835] and not air[1]["candidate_references"], "Airway source roles and joint match")
    require(len(select_period_numeric(rows, name="樂多", kind="REPORTED_SKILL_ROUTE_ROLE")) == 1 and
            not select_period_numeric(rows, name="瑞里西爾", kind="REPORTED_SKILL_ROUTE_ROLE") and
            not select_period_numeric(rows, name="摩洛索思", kind="REPORTED_SKILL_ROUTE_ROLE"),
            "exact printed skill subjects only")
    require(not select_period_numeric(rows, name="卡芙娜")[0]["candidate_references"], "unmatched reward identity")
    require(sum(len(r["candidate_references"]) for r in rows) == 81, "conditional candidate reference count")
    snake_rewards = select_period_numeric(rows, kind="REPORTED_SNAKE_HUNTER_REWARD_CONTEXT")
    require([r["record"]["catalogue_number"] for r in snake_rewards] == [256, 257, 258, 259] and
            [[c["template_id"] for c in r["candidate_references"]] for r in snake_rewards] ==
            [[135, 993], [136, 994], [121, 995], [996]], "exact snake reward labels and conditional variants")
    matching = [c for r in snake_rewards for c in r["record"]["candidate_references"] if c["catalogue_fields_match"]]
    require([c["template_id"] for c in matching] == [993, 994, 995, 996] and
            [c["later_instances"][0]["instance_id"] for c in matching] == [1988, 1989, 1990, 1991] and
            all(c["later_instances"][0]["group_reference_count"] == 0 for c in matching) and
            all(r["record"]["reported_hunt"]["eligibility"] is None for r in snake_rewards),
            "saved instances and unknown hunt eligibility")
    require([r["name"] for r in snake_rewards if r["christmas"]] == ["艾柏瑞", "拉特利"] and
            len([r for r in rows if "later_named_floor_context" in r]) == 1 and
            air[0]["later_named_floor_context"]["record"]["later_floor"] == 8000 and
            not any(r["record"].get("official_acquisition_verified") for r in snake_rewards),
            "Christmas alternative prize context and distinct Airway floor")
    attached = [r for r in rows if "saved_configuration_crosscheck" in r]
    require(len(attached) == 8 and not any(r["kind"] == "REPORTED_SKILL_ROUTE_ROLE" for r in attached),
            "crosscheck only acquisition and reward parents")
    candidates = [c for r in attached for c in r["saved_configuration_crosscheck"]["record"]["candidates"]]
    require(len(candidates) == 8 and
            sum(c["mixed25"]["match_status"] == "EXACT_SHARED_TEMPLATE_ROW" for c in candidates) == 7 and
            sum(c["mixed25"]["positive_routes"] > 0 for c in candidates) == 0 and
            sum(c["later_comparison"]["positive_routes"] > 0 for c in candidates) == 4 and
            not any(c["reward_crosswalk_matches"] for c in candidates),
            "crosscheck distinct carrier and reward boundaries")
    ac = air[0]["saved_configuration_crosscheck"]["record"]["candidates"]
    require([c["template_id"] for c in ac] == [121, 995] and
            ac[0]["later_comparison"]["reported_point_inside_ordered_rectangle"] is True and
            ac[0]["later_comparison"]["saved_floor_reference"] is None and
            ac[1]["later_comparison"]["positive_routes"] == 0,
            "Airway geometry agreement is not map identity")
    require(not select_period_numeric(rows, name="卡芙娜")[0]["saved_configuration_crosscheck"]["record"]["candidates"],
            "no candidate invented for unmatched reward")
    lobite = select_period_numeric(rows, name="洛比特", template=1069, kind="REPORTED_QUEST_REWARD")
    require(len(lobite) == 1 and not select_period_numeric(rows, name="洛克侨", kind="REPORTED_QUEST_REWARD"),
            "Lobite reward and battle actor separated")
    panel = lobite[0]["reference_panel_comparison"]["record"]
    require(panel["reference"]["panel"] == [51, 10, 9, 5] and
            panel["candidate"]["computed_marginals"] == [[48, 62], [9, 13], [8, 11], [4, 7]] and
            panel["candidate"]["enumerated"] == 178750 and panel["candidate"]["matching_combinations"] == 2201 and
            not panel["reference"]["individual_measurement_verified"],
            "Lobite reference and conditional witness")
    marine = select_period_numeric(rows, kind="REPORTED_MARINE_REFERENCE")
    require(len(marine) == 14 and sum(r["record"]["reference_panel"] is not None for r in marine) == 12
            and len(select_period_numeric(marine, name="史卡鲁")) == 1
            and not select_period_numeric(marine, name="史卡魯")
            and not select_period_numeric(marine, name="洛比特"),
            "one source family; exact printed labels; no Lobite duplication")
    require(all("named_floor_comparison" in r and "capture_configuration_comparison" in r for r in marine)
            and not any("capture_configuration_comparison" in r for r in rows if r["kind"] != "REPORTED_MARINE_REFERENCE"),
            "marine derivatives only on exact reference parents")
    capture_rows = [r["capture_configuration_comparison"]["record"] for r in marine]
    points = [p for r in capture_rows for p in r["points"]]
    candidates = [c for r in capture_rows for c in r["candidate_references"]]
    require(len(points) == 17 and sum(bool(p["selected_candidate_hits"]) for p in points) == 14 and
            [(r["label"], p["point"]) for r in capture_rows for p in r["points"] if not p["selected_candidate_hits"]]
            == [("史卡特", [127, 180]), ("斯达克", [367, 114]), ("罗特克拉", [151, 439])] and
            len(candidates) == 15 and sum(c["level1_route_count"] for c in candidates) ==
            sum(c["route_no_item_gate_count"] for c in candidates) ==
            sum(c["route_no_event_replacement_count"] for c in candidates) == 40 and
            not any(c["capture_item_table_match"] or c["official_capture_verified"] for c in candidates),
            "marine route counts and unresolved points retained")
    air_ref = select_period_numeric(marine, name="艾柏瑞")[0]["record"]
    require(air_ref["reference_panel"] == [69, 13, 10, 12] and
            air_ref["variant_reference_panel"] == [69, 13, 9, 12] and
            [c["template_id"] for c in air_ref["candidate_references"]] == [121, 995] and
            [h["matching_combinations"] for h in air_ref["candidate_references"][1]["conditional_birth"]["hits"]] == [0, 0],
            "Airway reference variants and rejected candidate preserved")
    partial = select_period_numeric(rows, name="史克杰", template=133, kind="REPORTED_MARINE_PARTIAL_BIRTH")
    require(len(partial) == 1 and partial[0]["record"]["reported_panel"] == [None, 11, 8, 13] and
            partial[0]["record"]["candidate_references"][0]["conditional_birth"]["matching_combinations"] == 19271,
            "partial panel retains unknown HP")
    growth = select_period_numeric(rows, kind="REPORTED_FIRST_PERSON_GROWTH")
    require([r["name"] for r in growth] == ["克克尔", "绿虎", "红暴", "绿章鱼"] and
            [r["record"]["reported_total_growth"] for r in growth] == ["4.5", "4.7", "5.0", "5.56"] and
            [r["record"]["reported_level"] for r in growth] == [40, 77, 42, None] and
            growth[-1]["record"]["reported_level_bounds"] == [60, 69] and
            all(r["record"]["reported_end_panel"] is None and r["record"]["reported_rebirth_count"] is None
                for r in growth) and
            not select_period_numeric(growth, name="奧特普") and
            [c["template_id"] for c in growth[2]["candidate_references"]] == [106, 303, 724],
            "first-person original labels and unknown level/state retained")
    red = growth[2]["record"]
    require(red["reported_birth_panel"] == [51, 12, 7, 8] and
            [c["conditional_birth"]["matching_combinations"] for c in red["candidate_references"]] == [1640, 1640, 0] and
            all(c["conditional_birth"]["enumerated"] == 178750 for c in red["candidate_references"]) and
            all(r["record"]["reported_birth_panel"] is None for r in (growth[0], growth[1], growth[3])),
            "red dinosaur conditional matches not growth trajectory")
    ref = select_period_numeric(rows, kind="REPORTED_PERIOD_GROWTH_REFERENCE")
    agg = select_period_numeric(rows, kind="REPORTED_PERIOD_GROWTH_AGGREGATE")
    context = select_period_numeric(rows, kind="REPORTED_PERIOD_UNCONTROLLED_CONTEXT")
    require(len(ref) == 6 and len(agg) == 2 and len(context) == 1 and
            all(not r["candidate_references"] and r["source_grade"] == "DIRECT_DATED_PLAYER_TEXT"
                for r in ref + agg + context) and context[0]["record"]["reported_hp_growth_upper_inclusive"] == 9,
            "benchmarks, aggregate-only and uncontrolled context distinct")
    indexed = select_period_numeric(rows, kind="INDEXED_GROWTH_ENDPOINT_LEAD")
    require([r["name"] for r in indexed] == ["朵巴奈特", "金格薩貝魯"] and
            [r["record"]["reported_rebirth"] for r in indexed] == [None, 1] and
            [r["record"]["calculation"]["total_numerator"] for r in indexed] == [618, 727] and
            [len(r["candidate_references"]) for r in indexed] == [2, 1],
            "indexed endpoint and rebirth state")
    water = select_period_numeric(rows, kind="INDEXED_ACQUISITION_GROWTH_LEAD")
    require(len(water) == 1 and water[0]["name"] == "水蛇" and
            water[0]["record"]["initial_level"] is None and
            [c["template_id"] for c in water[0]["candidate_references"]] == [958] and
            not select_period_numeric(water, name="卡恩米茲"),
            "water snake exact source label; no implicit alias")
    snakes = select_period_numeric(rows, kind="INDEXED_ZERO_REBIRTH_PANEL")
    require([r["record"]["conditional_joint_matches"] for r in snakes] ==
            [2727, 947, 1682, None, 2556, 2269] and
            [r["record"]["existing_same_panel"] for r in snakes if r["record"]["existing_same_panel"]] ==
            [[{"line": 74, "reported_total": 4.88}]] and
            snakes[0]["record"]["reported_total"] == 4.87 and
            len(select_period_numeric(snakes, template=958)) == 2 and
            all(r["record"]["paired_individual_id"] is None for r in snakes),
            "Duanwu conditional joint counts, conflict and no pairing")
    require(all(r["source_grade"] == "SEARCH_INDEX_ONLY" for r in indexed + water + snakes) and
            all(r["official_identity_verified"] is False for r in rows),
            "index grade remains visible; no official promotion")
    joined = [r for r in rows if "skill_role_comparison" in r or "reward_generation_comparison" in r]
    require(len(joined) == 1 and joined[0] is growth[2], "red derivative only on exact historical parent")
    red_skills = joined[0]["skill_role_comparison"]
    red_generation = joined[0]["reward_generation_comparison"]
    require([x["record"]["saved_configured_slots"][:3] for x in red_skills["rows"]] ==
            [[1, 2, 110], [1, 2, None], [1, 2, None]] and
            [x["record"]["conditional_birth_matches"] for x in red_skills["rows"]] == [1640, 1640, 0] and
            red_generation["red_reward"]["template_id"] == 303 and
            red_generation["red_reward"]["award_instance_id"] == 352 and
            red_generation["red_reward"]["same_carrier_instance"]["level"] == [1, 1] and
            red_generation["red_reward"]["later_script"]["skill_override_field_present"] is False and
            red_generation["code_semantics"]["creation"]["skill_copy_lines"] == [1665, 1667] and
            red_generation["code_semantics"]["runtime_executed"] is False,
            "red configured skills, exact reward instance and static generation boundaries")
    require([x["record"]["later_comparison"]["positive_routes"] for x in red_generation["rows"]] == [0, 9, 0] and
            all(not x["record"]["later_comparison"]["lv1_routes"] for x in red_generation["rows"]),
            "red reward distinct from level-one encounter")
    print("PET_RECENT_PERIOD_CONTEXT_PASS", len(rows), "source-scoped records; official closures=0")


def select_period_numeric(rows, name=None, template=None, kind=None):
    # Exact printed name only. No implicit regional alias or simplified/traditional join.
    return [r for r in rows if (name is None or name==r["name"] or name in r.get("exact_source_labels", ()))
            and (kind is None or kind==r["kind"])
            and (template is None or any(c["template_id"]==template for c in r["candidate_references"]))]


def replay_gold_joint_birth(rows, pictured_panels):
    from itertools import product
    from struct import pack, unpack
    allocations = [(a,b,c,10-a-b-c) for a in range(11)
                   for b in range(11-a) for c in range(11-a-b)]
    for index,(base,scale,distinct,bounds) in enumerate((
            ((26,48,21,29),30,897,[[59,76],[15,19],[8,12],[8,12]]),
            ((27,49,22,30),31,1091,[[63,81],[16,21],[9,13],[8,13]]))):
        panels = Counter()
        def project(internal):
            v,s,t,q = internal
            hp = unpack("<f",pack("<f",(4*v+s+t+q)*0.01))[0]
            return (int(hp),int(s*.01+t*.01*.1+v*.01*.1+q*.01*.05),
                    int(t*.01+s*.01*.1+v*.01*.1+q*.01*.05),int(q*.01))
        for offsets in product(range(-2,3), repeat=4):
            for alloc in allocations:
                panels[project([(v+o+a)*scale for v,o,a in zip(base,offsets,alloc)])] += 1
        require(sum(panels.values()) == 178750 and len(panels) == distinct and
                [[min(p[i] for p in panels),max(p[i] for p in panels)] for i in range(4)] == bounds,
                "gold complete conditional panel distribution")
        for row in rows:
            hit = row["conditional_joint_birth_replay"][index]["record"]
            panel = tuple(hit["panel"])
            require(panels[panel] == hit["matching_combinations"], "gold exact joint count")
            w = hit["witness"]
            if w is None:
                require(panels[panel] == 0, "gold absent witness")
            else:
                require(len(w["offsets"]) == len(w["allocation"]) == 4
                        and all(-2 <= o <= 2 for o in w["offsets"])
                        and min(w["allocation"]) >= 0 and sum(w["allocation"]) == 10
                        and w["internal"] == [(v+o+a)*scale for v,o,a in zip(base,w["offsets"],w["allocation"])]
                        and project(w["internal"]) == panel, "gold joint witness reconstruction")
        for row in pictured_panels:
            comparison = row["conditional_comparisons"][index]
            expected_template = (812, 1036)[index]
            stats = ("max_hp", "attack", "defense", "agility")
            outside = [stat for stat, value, (lo, hi) in zip(stats, row["panel"], bounds)
                       if not lo <= value <= hi]
            require(comparison["template_id"] == expected_template
                    and panels[tuple(row["panel"])] == comparison["matching_combinations"]
                    and outside == comparison["outside_marginal_stats"],
                    "Shengsi pictured level-one panel conditional comparison")
    print("PET_GOLD_JOINT_BIRTH_PASS 357500 combinations; 6 existing records and 2 pictured panels; official closures=0")


def verify_period_numeric(rows):
    require(Counter(r["kind"] for r in rows)=={"REPORTED_RANGE":5,"REPORTED_TRAJECTORY":5,"REPORTED_PANEL":13,"REPORTED_BENCHMARK":23,"REPORTED_REBIRTH":4,"REPORTED_PARTIAL_PANEL":4,"REPORTED_RIDING":11,"REPORTED_WILD_CAPTURE":17,"REPORTED_QUEST_REWARD":2,"REPORTED_GROWTH_CONTEXT":8,"OPERATOR_PROMO_PANEL":36,"OPERATOR_FAMILY_CONTEXT":10,"OPERATOR_EVENT_CONTEXT":72,"REPORTED_REBIRTH_ENDPOINT":1,"OPERATOR_PET_SKILL_CONTEXT":1,"OPERATOR_VIP_SHOP_LISTING":8,"REPORTED_REBIRTH_TRAJECTORY":4,"REPORTED_REBIRTH_GROWTH_PAIR":6,"REPORTED_LATE_PET_TRAJECTORY":32,"PLAYER_CATALOGUE_FAMILY_CONTEXT":408,"REPORTED_EVENT_CONTEXT":14,"REPORTED_EVOLUTION_PANEL":12,"REPORTED_PERIOD_UNCONTROLLED_CONTEXT":1,"MARE_PERIOD_EVIDENCE":6,"KIRIN_PERIOD_EVIDENCE":5,"BEETLE_PERIOD_EVIDENCE":5,"ICE_DRAGON_PAIRED_ENDPOINT":3,"GOLD_TYRANNO_PERIOD_GROWTH":13,"DOUBLE_WOLF_CAPTURE_CONTEXT":2,"BOVINE_CROCODILE_PERIOD_GROWTH":4,"YAQIER_ZERO_REBIRTH_CONTEXT":1,"HUMAN_DRAGON_EVOLUTION_TRAJECTORY":9}, "period counts")
    require(len({(r["source"]["git_blob"],tuple(r["source"]["pointer"])) for r in rows})==len(rows),"period pointer uniqueness")
    require(len([r for r in rows if r["kind"]=="REPORTED_PANEL" and r["record"]["level"]==1 and r["record"]["rebirth"]==0])==8,"period level-one count")
    human = select_period_numeric(rows, kind="HUMAN_DRAGON_EVOLUTION_TRAJECTORY")
    require(len(human) == 9 and all(not r["candidate_references"] and not r["official_identity_verified"] for r in human),
            "nine material trajectories without official joins")
    yaqier = select_period_numeric(rows, kind="YAQIER_ZERO_REBIRTH_CONTEXT")
    require(len(yaqier) == 1 and yaqier[0]["name"] == "亞奇兒"
            and not yaqier[0]["candidate_references"] and not yaqier[0]["official_identity_verified"],
            "yaqier one new field position only")
    bovine = select_period_numeric(rows, kind="BOVINE_CROCODILE_PERIOD_GROWTH")
    require([r["name"] for r in bovine] == ["水鱷魚","風牛人","琥珀齊格","羅特萊恩"]
            and all(not r["candidate_references"] and not r["official_identity_verified"] for r in bovine),
            "bovine crocodile separate nickname and named records")
    wolves = select_period_numeric(rows, kind="DOUBLE_WOLF_CAPTURE_CONTEXT")
    require([r["name"] for r in wolves] == ["薩德迪比","薩德斯凱"]
            and all(not r["candidate_references"] and not r["official_identity_verified"] for r in wolves),
            "double wolf source context without deployment join")
    gold = select_period_numeric(rows, kind="GOLD_TYRANNO_PERIOD_GROWTH")
    require(len(gold) == 13 and len(select_period_numeric(gold, name="斑尼迪克")) == 13
            and all(not r["candidate_references"] and not r["official_identity_verified"] for r in gold),
            "gold tyranno unjoined documentary context")
    joint = [r for r in gold if "conditional_joint_birth_replay" in r]
    require(len(joint) == 6 and
            [[x["record"]["matching_combinations"] for x in r["conditional_joint_birth_replay"]] for r in joint]
            == [[909,571],[505,615],[163,913],[909,571],[505,615],[238,0]],
            "gold exact joint matches; no new observations")
    replay_gold_joint_birth(joint, load(PREFIX + SHENGSI_GOLD[0], SHENGSI_GOLD[1], read_local)["panel_rows"])
    ice = select_period_numeric(rows, kind="ICE_DRAGON_PAIRED_ENDPOINT")
    require(len(ice) == 3 and len(select_period_numeric(ice, name="艾斯卓恩")) == 3
            and not select_period_numeric(ice, name="多奇")
            and all(not r["candidate_references"] and not r["official_identity_verified"] for r in ice),
            "ice dragon exact name and three unjoined endpoints")
    beetle = select_period_numeric(rows, kind="BEETLE_PERIOD_EVIDENCE")
    require(len(beetle) == 5 and len(select_period_numeric(beetle, name="甲蟲")) == 1
            and len(select_period_numeric(beetle, name="卡沃寇恩")) == 2
            and len(select_period_numeric(beetle, name="卡沃裴特")) == 2
            and all(not r["candidate_references"] and not r["official_identity_verified"] for r in beetle),
            "beetle family claim not an individual identity")
    kirin = select_period_numeric(rows, kind="KIRIN_PERIOD_EVIDENCE")
    require(len(kirin) == 5 and len(select_period_numeric(kirin, name="摩洛索思")) == 2
            and len(select_period_numeric(kirin, name="摩洛索恩")) == 1
            and all(not r["candidate_references"] and not r["official_identity_verified"] for r in kirin),
            "Kirin exact names without template promotion")
    mare = select_period_numeric(rows, kind="MARE_PERIOD_EVIDENCE")
    require([row["record"]["level"] for row in mare if "panel" in row["record"]] == [15, 79, 1]
            and len(select_period_numeric(mare, name="瑪蕾菲雅")) == 2
            and all(not row["candidate_references"] and not row["official_identity_verified"] for row in mare),
            "Mare source-scoped panels and second-generation context")
    growth_pairs = select_period_numeric(rows, kind="REPORTED_REBIRTH_GROWTH_PAIR")
    require([r["name"] for r in growth_pairs] == ["机暴","黄虎","机暴","机暴","机暴","风魔"]
            and [r["record"]["recomputed_delta"] for r in growth_pairs] ==
                [["1.83","0.958"],["1.95","0.995"],["1.86","0.95"],["1.72","0.93"],["2.13","1.08"],None]
            and [r["record"]["delta_agrees"] for r in growth_pairs] == [False,True,True,False,True,None]
            and all(not r["candidate_references"] and not r["official_identity_verified"] for r in growth_pairs),
            "dated 2002-2003 exact and approximate growth-rate pairs")
    compared = [r for r in rows if "historical_birth_comparison" in r]
    require([r["name"] for r in compared] == ["黄虎","红人龙"]
            and [[c["matching_compositions"] for c in r["historical_birth_comparison"]["record"]["candidates"]]
                 for r in compared] == [[1454,0],[1246,175]]
            and all(not r["candidate_references"] for r in compared), "2002 exact two-row overlay isolation")
    gold=select_period_numeric(rows,name="斑尼迪克")
    previous_gold=[r for r in gold if r["kind"]!="GOLD_TYRANNO_PERIOD_GROWTH"]
    added_gold=[r for r in gold if r["kind"]=="GOLD_TYRANNO_PERIOD_GROWTH"]
    require(len(gold)==18 and len(previous_gold)==5 and len(added_gold)==13
            and {c["template_id"] for r in previous_gold for c in r["candidate_references"]}=={812,1036}
            and all(not r["candidate_references"] for r in added_gold),
            "ambiguous gold reference and separate historical observations")
    require(len(select_period_numeric(rows,template=812))==3,"do not join player panel to candidate")
    conflict=select_period_numeric(rows,template=968)
    prior_conflict=[r for r in conflict if r["kind"]!="PLAYER_CATALOGUE_FAMILY_CONTEXT"]
    require(len(conflict)==2 and len(prior_conflict)==1 and prior_conflict[0]["candidate_references"][0]["element_exact"] is False,"element conflict retained")
    require(len(select_period_numeric(conflict,name="艾迪希洛",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT"))==1,"separate current catalogue 968 context")
    require(not select_period_numeric(rows,name="摩门斯") and len(select_period_numeric(rows,name="摩門斯"))==1,"no inferred spelling alias")
    require(all(r["official_identity_verified"] is False for r in rows),"official identity promotion")
    require(len(select_period_numeric(rows,name="蓝人龙",kind="REPORTED_BENCHMARK"))==1 and len(select_period_numeric(rows,name="蓝人龙",kind="REPORTED_RIDING"))==1,"two independent printed benchmarks retained")
    require(len(select_period_numeric(rows,name="机豹"))==2,"machine leopard contexts")
    require(select_period_numeric(rows,name="青龙",kind="REPORTED_REBIRTH")[0]["record"]["qualification"]=="HEARSAY_AUTHOR_NOT_STUDIED","hearsay boundary")
    require(select_period_numeric(rows,name="小火狼")[0]["record"]["panel"][2] is None,"unknown defense preserved")
    require(len([r for r in rows if r["kind"]=="REPORTED_RIDING" and r["record"]["reported_unreborn_growth"]["lower"] is None])==3,"upper only retained")
    require(all(not r["candidate_references"] for r in rows if r["kind"] in ("REPORTED_BENCHMARK","REPORTED_REBIRTH","REPORTED_PARTIAL_PANEL","REPORTED_RIDING")),"no new speculative join")
    require(len(select_period_numeric(rows,name="红人龙",kind="REPORTED_WILD_CAPTURE"))==1,"wild encounter lookup")
    new_discussions = [row for row in rows if row["source"]["git_blob"] == PERIOD_CN_THUNDER_FROG[1]]
    require(len(select_period_numeric(new_discussions, name="邦恩多斯", kind="REPORTED_TRAJECTORY")) == 3,
            "Three dated gold thunder dragon source rows")
    gold_route, frog_route = [row["record"] for row in select_period_numeric(new_discussions, kind="REPORTED_WILD_CAPTURE")]
    gold_saved = gold_route["saved_configuration"]
    frog_saved = frog_route["saved_configuration"]
    require(gold_route["reported_item_id"] is None and gold_saved["item_gate_literals"] == [-1, -1]
            and gold_saved["level_one_route"]["raw_rectangle"] == [614, 409, 481, 621]
            and gold_saved["level_one_route"]["rectangle_inverted"]
            and frog_route["original_requirement_event_id"] is None
            and frog_saved["level_one_route"]["enemy_instance_id"] == 1624
            and frog_saved["later_map_header"]["native_map_name"] == "天空之岛火之界"
            and not frog_route["one_reported_lv1_panel"]["new_independent_panel"], "Capture and map evidence boundaries")
    capture, = [r for r in rows if r["source"]["git_blob"] == PERIOD_CN2001_BANGEN[1]]
    context, comparison = capture["record"], capture["saved_route_comparison"]
    require(capture["source"]["date"] == "2001-11-15" and capture["name"] == "邦恩多斯"
            and context["reported_level"] == 1 and context["required_for_lv1_encounter"] is None
            and context["official_item_id"] is None and not context["official_capture_verified"]
            and comparison["prior_receipt_blob"] == PERIOD_CN_THUNDER_FROG[1]
            and comparison["raw_rectangle"] == gold_saved["level_one_route"]["raw_rectangle"]
            and comparison["rectangle_inverted"] and not comparison["native_rectangle_semantics_verified"]
            and not comparison["same_item_identity_verified"], "2001 capture gate separation")
    a, b, c, d = comparison["raw_rectangle"]
    bounds = [min(a,c), min(b,d), max(a,c), max(b,d)]
    require(bounds == comparison["comparison_only_normalized_bounds"]
            and context["reported_capture_vicinities"] == [[510,502],[503,573]]
            and [bounds[0] <= x <= bounds[2] and bounds[1] <= y <= bounds[3] for x,y in context["reported_capture_vicinities"]]
            == comparison["reported_capture_points_inside_normalized_bounds"] == [True,True], "conditional rectangle check")
    spirit_rows = [r for r in rows if r["source"]["git_blob"] == PERIOD_CN2003_SPIRIT_KING[1]]
    reward, = select_period_numeric(spirit_rows, name="黑羊", kind="REPORTED_QUEST_REWARD")
    require(reward["record"]["printed_panel"] == [9,10,9,52]
            and not reward["record"]["order_of_other_three_fields_explicit"]
            and reward["record"]["earlier_reward_already_documented"]
            and reward["record"]["rebirth_count"] is None
            and not reward["record"]["official_reward_verified"], "Spirit King reward evidence boundary")
    wild = select_period_numeric(spirit_rows, kind="REPORTED_WILD_CAPTURE")
    require([(r["name"], r["record"]["floor"], r["record"]["group"]) for r in wild]
            == [("洛克司",30692,847),("里昂蛙",30693,848)]
            and all(r["record"]["not_direct_quest_reward"] and not r["record"]["official_capture_verified"]
                    and [a["level"] for a in r["record"]["instances"]] == [[1,1],[100,100]]
                    for r in wild), "Spirit King wild versus reward roles")
    yang, = [r for r in rows if r["source"]["git_blob"] == PERIOD_CN2002_YANGGESI[1]]
    context, comparison = yang["record"], yang["later_static_comparison"]
    later = comparison["later_configuration"]
    replay = later["exact_group_replay"]
    projection = replay["projection"]
    require(yang["name"] == "杨格斯" and yang["source"]["date"] == "2002-10-06"
            and context["reported_point"] == [29,14] and context["reported_level"] == 1
            and not context["official_capture_verified"] and not context["mandatory_spawn_gate_verified"]
            and not context["same_deployment_verified"], "Yanggesi player evidence boundary")
    require(replay["conclusion"] == "success" and projection["floor"] == later["floor"] == 60341
            and projection["encounter_row_ordinal"] == 811 and projection["encounter_index"] == 854
            and projection["rectangle"] == later["rectangle"] == [29,14,26,16]
            and projection["event_fields"] == [-1,-1,-1]
            and not projection["runtime_executed"] and not projection["same_deployment_verified"]
            and not projection["original_assets_published"] and not projection["official_capture_verified"],
            "Yanggesi static source boundary")
    require([(x["blob"],x["bytes"],x["rows"]) for x in projection["source"]] == [
        ("1be75eb3e56ab16d4b433146ec59538ad651c874",77339,1392),
        ("bf245a391adeace09915b6e425754b54ab69a8f6",309882,2958),
        ("89da97a15ea866a36f26ec3bb7ab5490f3eccc5f",84810,1197),
        ("a19a508975e3a982fada323861b35b2edab79349",262635,1816)]
        and all(re.fullmatch("[0-9a-f]{64}", x["sha256"]) for x in projection["source"]),
        "Yanggesi exact source fingerprints")
    groups = projection["groups"]
    require([(g["group_id"],g["weight"],len(g["members"])) for g in groups]
            == [(1042,1,2),(999,25,3),(1000,25,3),(1001,25,3),(1002,25,3)]
            and all(g["item_gate_literals"] == [-1,-1] for g in groups), "Yanggesi five positive group slots")
    require([(m["enemy_id"],m["template_id"],m["level"],m["weight"]) for m in groups[0]["members"]]
            == [(1930,755,[90,95],8),(1660,755,[1,1],1)]
            and all(m["level"][0] > 1 for g in groups[1:] for m in g["members"])
            and all(any(m["enemy_id"]==1930 for m in g["members"]) for g in groups[1:]),
            "Yanggesi same-template level-one group versus mixed groups")
    require(comparison["legacy_catalogue"]["element_points"] == [0,0,2,8]
            and comparison["taiwan_catalogue"]["element_points"] == [0,0,8,2]
            and comparison["taiwan_catalogue"]["prior_conditional_matches"] == 18
            and comparison["taiwan_catalogue"]["prior_conditional_exclusions"] == 28
            and comparison["taiwan_catalogue"]["new_numeric_positions"] == 0,
            "Yanggesi retained element conflict and prior numeric replay")
    gb_rows = [r for r in rows if r["source"]["git_blob"] == PERIOD_CN2003_GOLD_BLACK[1]]
    black, = select_period_numeric(gb_rows, name="朵巴奈特", kind="REPORTED_GROWTH_CONTEXT")
    gold, = select_period_numeric(gb_rows, name="朵拉比斯", kind="REPORTED_GROWTH_CONTEXT")
    endpoint, = select_period_numeric(gb_rows, name="朵拉比斯", kind="REPORTED_PARTIAL_PANEL")
    bc, gc = black["historical_static_comparison"], gold["historical_static_comparison"]
    require(black["record"]["stage_and_author_conflicts_retained"]
            and not black["record"]["actual_6_0_issuance_verified"]
            and bc["template_ids"] == [811,979] and bc["skills"] == [[1,2],[1,2,541]]
            and bc["matched_both"] + bc["excluded_both"] == bc["eligible_prior_positions"] == 147
            and bc["new_numeric_positions"] == 0 and not bc["exact_variant_identity_verified"],
            "Black tyranno historical skill boundary")
    require(gold["record"]["attack_upper_endpoint_conflict"] == [1.98,2.05]
            and gc["reported_marginal_intervals_contained"] == [True]*4
            and gc["recommendations_not_new_numeric_samples"]
            and not gc["reported_joint_population_verified"], "Gold flight range and recommendation boundary")
    require(endpoint["record"]["panel"] == [1209,None,None,None]
            and endpoint["record"]["level"] == 120 and endpoint["record"]["rebirth_count"] == 0
            and endpoint["record"]["initial_panel"] is None
            and endpoint["record"]["reported_combat_growth_total"] == "5.0222"
            and endpoint["record"]["matching_exact_endpoint_groups"] == []
            and not endpoint["record"]["individual_birth_or_full_trajectory_verified"],
            "Gold flight incomplete endpoint boundary")
    uli_rows = [r for r in rows if r["source"]["git_blob"] == PERIOD_TW2006_ULI_KING[1]]
    uli, = select_period_numeric(uli_rows, name="烏力王", kind="REPORTED_QUEST_REWARD")
    input_capture, = select_period_numeric(uli_rows, name="烏力", kind="REPORTED_WILD_CAPTURE")
    require(select_period_numeric(uli_rows, name="烏力斯坦", kind="REPORTED_WILD_CAPTURE") == [input_capture]
            and not select_period_numeric(uli_rows, name="烏力斯坦", kind="REPORTED_QUEST_REWARD")
            and not input_capture["candidate_references"]
            and input_capture["historical_static_comparison"]["capture"] == uli["historical_static_comparison"]["capture"],
            "Uli King input pet names resolve to one capture report separate from the reward")
    ur = uli["record"]
    require(uli["name"] == "烏力王" and uli["kind"] == "REPORTED_QUEST_REWARD"
            and uli["source"]["date"] == "2006-04-27"
            and not uli["candidate_references"] and not ur["official_reward_verified"]
            and not ur["official_birth_skill_verified"] and ur["reward_level"] is None,
            "Uli King reported quest reward boundary")
    require([len(s["scrolls"]) for s in ur["stages"]] == [4,5,5]
            and [x[0] for s in ur["stages"] for x in s["scrolls"]] == list(range(1,15))
            and all(len(x[1]) == s["stage"]+1 for s in ur["stages"] for x in s["scrolls"])
            and ur["correct_scroll_for_reward_not_specified"]
            and not ur["prior_index_full_body_verified"]
            and ur["third_stage_comparison_is_index_context_not_two_verified_primary_texts"]
            and ur["stages"][2]["scrolls"] != ur["prior_index_stage3_scrolls"],
            "Uli King scroll-source distinction")
    uc = uli["historical_static_comparison"]
    require(uc["reward"]["template_id"] == 170
            and uc["reward"]["configured_skill_ids"] == [1,2,631]
            and uc["reward"]["later_positive_encounter_routes"] == 0
            and uc["reward"]["catalogue"]["new_numeric_positions"] == 0
            and not ur["reported_skill"]["official_runtime_verified"],
            "Uli King historical static comparison boundary")
    acquisition = uli["acquisition_source_comparison"]
    bracelet = acquisition["bracelet_route"]
    require(bracelet["actor"]["name"] == ur["prerequisite_location"]["npc"]
            and bracelet["issued_item"]["name"] == ur["prerequisite_item"]
            and bracelet["issued_item"]["item_id"] == 2883
            and not bracelet["official_pet_reward_verified"]
            and not acquisition["anniversary_reward_box_verified"]
            and "acquisition_source_comparison" not in input_capture,
            "Uli King source confirms the prerequisite item configuration only")
    trade, = select_period_numeric(rows, name="烏力王", kind="REPORTED_PANEL")
    trade_replay = trade["conditional_birth_comparison"]["record"]
    require(trade["source"]["git_blob"] == PERIOD_PANELS[1] and trade["source"]["pointer"] == ["rows", 2]
            and not trade["candidate_references"] and trade["record"]["template_join"] is None
            and trade_replay == uc["reward"]["trade_panel_comparison"]
            and trade_replay["new_numeric_positions"] == 0, "Uli King birth comparison preserves the existing panel")
    require(len(uc["capture"]["rows"]) == 4 and not uc["capture"]["official_capture_verified"]
            and not uc["capture"]["native_overlapping_area_resolution_verified"]
            and all(len(r["route_evidence"]) == 2 for r in uc["capture"]["rows"]),
            "Uli King input-pet route references")
    require(len([r for r in rows if r["kind"]=="REPORTED_WILD_CAPTURE" and r["record"]["location_precision"]=="RELATIVE_UNRESOLVED_REFERENCE"])==7,"relative locations retained")
    require(all(not r["candidate_references"] for r in rows if r["kind"] in ("REPORTED_WILD_CAPTURE","REPORTED_GROWTH_CONTEXT")),"no wild template join")
    require(select_period_numeric(rows,name="奇宝",kind="REPORTED_GROWTH_CONTEXT")[0]["record"]["initial_panel"] is None,"selection reference not raw panel")
    require(len(select_period_numeric(rows,template=1178,kind="OPERATOR_PROMO_PANEL"))==1,"promo candidate lookup")
    require(not select_period_numeric(rows,name="沃比克"),"no inferred text-image alias")
    p2011=[r for r in rows if r["source"]["git_blob"]==PERIOD_CN2011_PROMO[1]]
    require(len(p2011)==7 and Counter(r["record"]["version_lane"] for r in p2011)=={"CN85":5,"CN25":2},"2011 source lane")
    require(sum(len(r["candidate_references"]) for r in p2011)==10,"2011 reference count")
    require(sum(c["panel_inside_all_marginals"] for r in p2011 for c in r["record"]["candidate_comparisons"])==7,"2011 incompatibilities retained")
    require(select_period_numeric(rows,name="加格",kind="OPERATOR_PROMO_PANEL")[0]["record"]["caption_name_conflict"] is True,"caption mismatch retained")
    require(not select_period_numeric(rows,name="邦奇诺",kind="OPERATOR_PROMO_PANEL"),"no caption-only panel")
    family=select_period_numeric(rows,kind="OPERATOR_FAMILY_CONTEXT")
    require(len(family)==10 and sum(len(r["candidate_references"]) for r in family)==7,"family context counts")
    require(sum(c["element_exact"] is True for r in family for c in r["candidate_references"])==4,"family element agreement")
    require(select_period_numeric(family,name="多鲁宝")[0]["record"]["acquisition_kind"]=="CHANCE_AFTER_CHARACTER_REBIRTH_NOT_PET_REBIRTH","character versus pet rebirth")
    require(select_period_numeric(family,name="卡达鲁卡斯")[0]["record"]["acquisition_kind"]=="CAPTURE_EXPLICIT","capture explicit")
    require(select_period_numeric(family,name="阿伊萨")[0]["record"]["acquisition_kind"]=="HABITAT_NOT_EXACT_CAPTURE","habitat not capture")
    require(select_period_numeric(family,name="阔米尔")[0]["record"]["reported_elements"]==[0,0,80,20],"explicit wolf ratio")
    evt=[r for r in rows if r["source"]["git_blob"]==PERIOD_CN2011_2012_EVENTS[1]]
    require(len(evt)==10 and Counter(r["kind"] for r in evt)=={"OPERATOR_PROMO_PANEL":1,"OPERATOR_EVENT_CONTEXT":9},"event context counts")
    require(sum(len(r["candidate_references"]) for r in evt)==2,"event gold candidate ambiguity")
    quest=select_period_numeric(evt,name="玛丽娜丝")[0]["record"]
    require(quest["quest"]["final_reward_name"] is None and quest["panel"] is None and quest["partial_image_observation"]["level"] is None,"unresolved quest role preserved")
    require(len([r for r in evt if r["record"]["acquisition_kind"]=="RANKING_REWARD_IN_ADDITION_TO_ALREADY_RECORDED_SHOP_AVAILABILITY"])==4,"new route not new pet")
    training_rows = [r for r in rows if r["source"]["git_blob"] == PERIOD_CN_TRAINING[1]]
    training = select_period_numeric(training_rows, kind="OPERATOR_EVENT_CONTEXT")
    require({(r["name"], r["record"]["version_lane"]) for r in training}
            == {("怀肯沃", "CN85"), ("塔斯夫", "CN25")}, "version-specific training rewards")
    announcements = training[0]["event"]["announcements"]
    require([a["minimum_training_level"] for a in announcements] == [120, 140, None]
            and [a["training_limit_days"] for a in announcements] == [7, None, None]
            and announcements[2]["participation_before_date"] == "2012-02-09",
            "dated announcement requirements and February participation deadline")
    wolf, bird = training
    require(not wolf["candidate_references"] and not select_period_numeric(training, name="坏肯沃")
            and wolf["record"]["reported_skill"] == "爆裂攻击", "black-wolf spelling and skill context")
    require([c["template_id"] for c in bird["candidate_references"]] == [810]
            and bird["record"]["reported_skill"] is None, "Tasufu candidate and unnamed advertised skill")
    birds = select_period_numeric(training_rows, name="塔斯夫", kind="OPERATOR_PROMO_PANEL")
    require([r["record"]["conditional_candidate_result"]["matching_compositions"] for r in birds] == [0, 70]
            and all(r["record"]["conditional_candidate_result"]["panel_inside_all_marginals"] for r in birds),
            "Tasufu marginal versus joint comparison")
    wolves = [r["record"] for r in select_period_numeric(training_rows, name="怀肯沃", kind="OPERATOR_PROMO_PANEL")]
    require(len(wolves) == 2 and wolves[0]["panel"] == wolves[1]["panel"]
            and wolves[0]["image_portrait_color"] != wolves[1]["image_portrait_color"],
            "wolf screenshots share displayed stats but differ visually")
    images = [r["image_evidence"] for r in select_period_numeric(training_rows, kind="OPERATOR_PROMO_PANEL")]
    require(len({r["sha256"] for r in images}) == len({r["pixel_sha256"] for r in images}) == 4
            and sum(len(r["republished_at"]) for r in images) == 2,
            "four distinct image payloads, two republished links")
    children = [r for r in rows if r["source"]["git_blob"] == PERIOD_CN_CHILDREN[1]]
    require({(r["name"],r["record"]["version_lane"]) for r in children} == {("阿米朵","CN85"),("迪基格斯","CN85"),("葛雷马恩","CN25"),("司尔顿","CN25")}, "children version-specific rewards")
    require(all(r["event"]["training_level"] is None and r["event"]["reward_probability"] is None and r["record"]["official_acquisition_verified"] is False for r in children), "children unknowns retained")
    national = [r for r in rows if r["source"]["git_blob"] == PERIOD_CN_NATIONAL[1]]
    require(len(national) == 4, "national day positions")
    card = [r for r in national if r["record"]["version_lane"] == "CN25_CN85_CONFLICT"]
    require(len(card) == 2 and all(r["record"]["resolved_version"] is None and len({c["version"] for c in r["record"]["version_claims"]}) == 2 for r in card), "card version conflicts retained")
    require(not select_period_numeric(national,name="鸡年兽")[0]["candidate_references"], "unspecified chicken family must not join")
    require(all(r["record"]["official_acquisition_verified"] is False for r in national), "national day grant boundary")
    seasonal = [r for r in rows if r["source"]["git_blob"] == PERIOD_CN_SEASONAL[1]]
    require(len(seasonal) == 13 and sum(bool(r["candidate_references"]) for r in seasonal) == 12
            and sum(len(r["candidate_references"]) for r in seasonal) == 13,
            "seasonal named and candidate positions")
    scorpions = [r for r in seasonal if r["record"]["role"] == "SCORPION_CHANCE_REWARD"]
    require([r["name"] for r in scorpions] == scorpions[0]["event"]["scorpion_exchange"]["random_one_from"]
            and [r["candidate_references"][0]["template_id"] for r in scorpions] == [35, 36, 37, 38]
            and all(r["record"]["candidate_comparisons"][0]["saved_positive_skill_ids"] == [1, 2] for r in scorpions)
            and scorpions[0]["promotion_images"]["scorpion_skills"]["observations"]["visible_skill_labels"]
            == {"3": "精准", "4": "深层注射"}
            and not any(r.get("promotion_images") for r in scorpions[1:]), "scorpion named versus family skill scope")
    tyranno, = select_period_numeric(seasonal, name="朵巴奈特")
    black, = select_period_numeric(seasonal, name="黑暴朵巴奈特")
    require(not black["candidate_references"] and black["record"]["version_scope"] == "CN85"
            and tyranno["record"]["version_scope"] == "CN_PC_VERSION_UNSPECIFIED"
            and tyranno["record"]["saved_skill_definition"]["skill_id"] == 541
            and tyranno["record"]["saved_skill_definition"]["candidate_template_with_slot"] == 979
            and [c["saved_positive_skill_ids"] for c in tyranno["record"]["candidate_comparisons"]]
            == [[1, 2], [1, 2, 541]], "seasonal tyranno skill and variant scope")
    tyranno_panel = tyranno["promotion_images"]["tyranno_status"]
    require(tyranno_panel["observations"]
            == {"level": 1, "current_hp": 61, "max_hp": 61, "attack": 13, "defense": 8, "agility": 8, "rebirth_count": None}
            and tyranno_panel["conditional_panel_comparison"]["compared_fields"] == ["max_hp", "attack", "defense", "agility"]
            and [c["matching_compositions"] for c in tyranno_panel["conditional_panel_comparison"]["candidate_results"]]
            == [754, 754], "seasonal full-size screen and tied candidates")
    uribo, = select_period_numeric(seasonal, name="乌力莱德")
    panel = uribo["promotion_images"]["uribo_status"]
    require(len(panel["source_images"]) == 2 and panel["observations"]
            == {"level": 1, "current_hp": 46, "max_hp": 46, "attack": 8, "defense": 6, "agility": 6, "rebirth_count": None}
            and panel["conditional_panel_comparison"]["candidate_results"][0]["matching_compositions"] == 1894,
            "seasonal deduplicated level-one panel")
    adoption = [r for r in seasonal if r["record"]["role"] == "ADOPTION_BOOK_EXCHANGE_CANDIDATE"]
    capture = adoption[0]["event"]
    require(len(adoption) == 4 and all(r["record"]["version_scope"] == "CN25" for r in adoption)
            and [r["name"] for r in adoption] == capture["version_rewards"]["CN25"]["possible_adoption_book_exchange_names"]
            and capture["version_rewards"]["CN85"] == {"advertised_reward": "宠物装备", "advertised_quantity": 1}
            and not capture["round_target_names"], "seasonal adoption versus capture target and version scope")
    mainland_horses = [r for r in rows if r["source"]["git_blob"] == PERIOD_CN_HORSE_HISTORY[1]]
    history = select_period_numeric(mainland_horses, kind="REPORTED_BENCHMARK")
    require([r["record"]["catalogue"]["source_catalogue_number"] for r in history] == [225, 226, 227, 228]
            and [r["record"]["benchmark"]["growth_as_printed"] for r in history] == ["5.6", "5.5", "5.6", "5.7"],
            "horse history 2002 catalogue and reported growth")
    specimens = [r["record"]["growth_compilation"] for r in history]
    require(sum(len(row["unreborn"]) for row in specimens) == 5
            and sum(len(row["reborn_rebirth_count_unspecified"]) for row in specimens) == 6
            and all(not row["sample_pairs_identified"] for row in specimens), "horse history unpaired growth cohorts")
    honor = select_period_numeric(mainland_horses, kind="OPERATOR_EVENT_CONTEXT")
    require([r["name"] for r in honor] == [r["name"] for r in history]
            and all(r["earlier_capture_context"]["update"]["reported_end_date"] == "2012-02-08" for r in honor),
            "horse history reported capture deadline and four honor shop positions")
    sheep = [r for r in rows if r["source"]["git_blob"] == PERIOD_SHEEP_HONOR[1]]
    offers = [r for r in sheep if r["source"]["pointer"][0] == "honor_rows"]
    require([r["name"] for r in offers] == ["查洛可利", "翟贝里恩", "夏克"]
            and all(r["shop_feature_context"]["feature_advertised_for"] == "CN85"
                    and not r["shop_feature_context"]["item_exact_version_verified"] for r in honor + offers),
            "honor shop feature scope and independent named items")
    benchmarks = select_period_numeric(sheep, kind="REPORTED_BENCHMARK")
    require([r["record"]["catalogue_number"] for r in benchmarks] == [302, 303, 304, 305]
            and [len(r["record"]["hf11_unreborn_pointers"]) for r in benchmarks] == [2, 2, 1, 1]
            and all(r["record"]["collection_claim"]["printed_count"] == 56
                    and not r["record"]["collection_claim"]["count_per_pet_verified"] for r in benchmarks),
            "sheep reported card count and reuse of growth pointers")
    card_revisions = [r for r in sheep if r["source"]["pointer"][0] == "card_prize_rows"]
    card_context = card_revisions[0]["same_card_set_context"]
    require([(r["source"]["date"], r["name"]) for r in card_revisions]
            == [("2003-07-10", "帖拉所伊朵"), ("2003-08-05", "蒙奇")]
            and card_context["announced_release_date"] == "2003-05-19"
            and len(card_context["unchanged_nine_card_set"]) == 9
            and card_context["distinct_task_card_types_reported"] == 30
            and card_context["same_program_as_legacy_sheep_table_verified"] is False,
            "mainland same-card-set prize revision stays separate from older sheep catalogue")
    goats = [r for r in rows if r["source"]["git_blob"] == PERIOD_TW_GOAT[1]]
    require([r["record"]["rebirth"] for r in goats] == [0,1,2] and
            [r["record"]["reported_total"] for r in goats] == ["5.81","6.54","7.18"],
            "goat rebirth separation")
    require(len(goats[0]["candidate_references"]) == 1 and not any(r["candidate_references"] for r in goats[1:]),
            "goat candidate restriction")
    late = [r["record"] for r in rows if r["source"]["git_blob"]==PERIOD_TW_LATE[1]]
    require(len(late)==18 and sum(r["end"] is not None for r in late)==13
            and sum(bool(r.get("forecast")) for r in late)==5,"late actual and forecast counts")
    require([r["candidate_comparisons"][0]["matching_compositions"] for r in late if r["candidate_comparisons"]]
            ==[842,306,361,247,300],"five conditional unreborn matches")
    require(all(not r["candidate_comparisons"] for r in late if r["rebirth"]!=0 or r["source_id"]=="CHICKEN"),
            "no rebirth or chicken model join")
    fp = [r["record"] for r in rows if r["source"]["git_blob"]==PERIOD_TW_FAIRY_PHOENIX[1]]
    require(len(fp)==4 and [r["rounded_total_matches"] for r in fp]==[False,False,True,True],
            "preserve source rounding mismatches")
    require(fp[0]["catalogue_birth_inside_all"] and fp[0]["catalogue_growth_inside_by_field"]==[False,False,False,True],
            "fairy exceeds three catalogue growth maxima")
    require(sum(bool(r["forecast"]) for r in fp)==1 and not any(r["candidate_comparisons"] for r in fp),
            "fairy phoenix no master or forecast promotion")
    wr=[r["record"] for r in rows if r["source"]["git_blob"]==PERIOD_TW_WOLF_RUDOLPH[1]]
    require(len(wr)==10 and Counter(r["terminal_kind"] for r in wr)==
            {"UNQUALIFIED_TERMINAL_PANEL_NOT_CERTIFIED_OBSERVED":8,"PLAYER_REPORTED_LEVEL140_ENDPOINT":1,
             "SOURCE_PREDICTION_NOT_OBSERVED":1}, "wolf Rudolph endpoint counts")
    require(sum(not r["reported_total_rounded_matches"] for r in wr)==5
            and all(not r["candidate_comparisons"] for r in wr), "retain arithmetic discrepancies and identity gap")
    hall=[r["record"] for r in rows if r["source"]["git_blob"]==PERIOD_TW_HALLOWEEN[1]]
    require([r["web_id"] for r in hall]==[524,525,537,538,539,540],"complete category positions")
    require(sum(r["summary"]["reported_rows"] for r in hall)==44
            and sum(r["summary"]["distinct_tuples"] for r in hall)==43
            and sum(r["summary"]["zero_rebirth_rows"] for r in hall)==17
            and sum(r["summary"]["birth_conflict_rows"] for r in hall)==5
            and sum(r["summary"]["growth_conflict_rows"] for r in hall)==5,"Halloween totals")
    require(sum(len(r["cn_compiled_positions"]) for r in hall)==8 and not any(r["tw_compiled_positions"] for r in hall),
            "Halloween carrier boundaries")
    land=[r["record"] for r in rows if r["source"]["git_blob"]==PERIOD_TW_LAND_BIRD[1]]
    require([r["web_id"] for r in land]==[363,364,586,587],"land bird category coverage")
    expected={"reported_rows":217,"distinct_tuples":209,"zero_rebirth_level1_rows":135,
              "non_level1_rows":2,"zero_growth_rows":1,"birth_conflict_rows":29,"growth_conflict_rows":32,
              "joint_matches":17,"joint_exclusions":6}
    require({k:sum(r["summary"][k] for r in land) for k in expected}==expected,"land bird totals")
    require([c["template_id"] for r in land for c in r["candidate_comparisons"]]==[90,96]
            and sum(len(r["cn_compiled_positions"]) for r in land)==4
            and sum(len(r["tw_compiled_positions"]) for r in land)==8,"land bird carrier boundaries")
    mermaid = [r["record"] for r in rows if r["source"]["git_blob"] == PERIOD_TW_MERMAID[1]]
    require([r["web_id"] for r in mermaid] == [347,348,349,350], "mermaid query coverage")
    expected = {"reported_rows":21,"distinct_tuples":21,"zero_rebirth_level1_rows":13,
                "zero_growth_rows":2,"birth_conflict_rows":5,"growth_conflict_rows":4,
                "joint_matches":0,"joint_exclusions":13}
    require({k:sum(r["summary"][k] for r in mermaid) for k in expected} == expected,
            "mermaid totals")
    require(sum(len(r["cn_compiled_positions"]) for r in mermaid)==8
            and sum(len(r["tw_compiled_positions"]) for r in mermaid)==16, "mermaid carrier boundaries")
    cat54 = [r["record"] for r in rows if r["source"]["git_blob"] == PERIOD_TW_CAT54[1]]
    require([r["web_id"] for r in cat54] == [126,230,358,517], "category 54 query coverage")
    expected = {"selected_rows":37,"distinct_tuples":32,"zero_rebirth_level1_rows":34,
                "non_level1_rows":2,"zero_growth_rows":2,"birth_conflict_rows":8,"growth_conflict_rows":9,
                "joint_matches":10,"joint_exclusions":15}
    require({k:sum(r["summary"][k] for r in cat54) for k in expected} == expected,
            "category 54 totals")
    require(sum(len(r["cn_compiled_positions"]) for r in cat54)==10
            and sum(len(r["tw_compiled_positions"]) for r in cat54)==17
            and len({p["face"] for p in cat54[2]["cn_compiled_positions"]})==2,
            "category 54 distinct client portraits")
    require(cat54[2]["reported_birth_bounds"][0][0] == 1.4
            and any(w["level"]==0 for w in cat54[3]["samples"])
            and not cat54[3]["candidate_comparisons"], "category 54 anomalies preserved")
    kane = [r["record"] for r in rows if r["source"]["git_blob"] == PERIOD_TW_KANE[1]]
    require(len(kane)==1 and kane[0]["summary"] == {"positions":105,"unique_tuples":94,"prior_positions":8,"new_positions":97,
            "rebirth_counts":[44,20,41],"zero_growth_rows":1,"birth_conflicts":4,"growth_conflicts":8,
            "joint_matches":18,"joint_exclusions":26,"total_arithmetic_differences":41},
            "Kane full-page totals")
    require(len(select_period_numeric(rows,name="凱恩",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT"))==2,
            "Kane historical summary and distinct delta query")
    phoenix = [r["record"] for r in rows if r["source"]["git_blob"] == PERIOD_TW_PHOENIX[1]]
    require(len(phoenix)==1 and phoenix[0]["summary"] == {"positions":91,"unique_tuples":84,"prior_positions":7,"new_positions":84,
            "rebirth_counts":[55,16,19,1],"zero_growth_rows":1,"birth_conflicts":0,"growth_conflicts":7,
            "joint_matches":1,"joint_exclusions":54,"total_arithmetic_differences":33}, "Phoenix full-page totals")
    require(len(select_period_numeric(rows,name="菲奇亞",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT"))==2,
            "Phoenix historical summary and distinct delta query")
    ice = [r["record"] for r in rows if r["source"]["git_blob"] == PERIOD_TW_ICE_DRAGON[1]]
    require(len(ice)==1 and ice[0]["summary"] == {"positions":119,"unique_tuples":104,"prior_positions":10,"new_positions":109,
            "rebirth_counts":[48,38,33],"zero_growth_rows":0,"birth_conflicts":5,"growth_conflicts":0,
            "joint_matches":0,"joint_exclusions":0,"total_arithmetic_differences":42}, "Ice Dragon full-page totals")
    require(len(select_period_numeric(rows,name="多奇",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT"))==2
            and all(w["conditional_matches"] is None for w in ice[0]["new_samples"]),
            "Ice Dragon query and absent conditional candidate")
    white = [r["record"] for r in rows if r["source"]["git_blob"] == PERIOD_TW_WHITE_TIGER[1]]
    require(len(white)==1 and white[0]["summary"] == {"positions":208,"unique_tuples":181,"prior_positions":12,"new_positions":196,
            "rebirth_counts":[84,81,43],"zero_growth_rows":0,"birth_conflicts":11,"growth_conflicts":28,
            "joint_matches":52,"joint_exclusions":31,"total_arithmetic_differences":65}, "White Tiger full-page totals")
    require(len(select_period_numeric(rows,name="佩露夏",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT"))==2,
            "White Tiger historical summary and distinct delta query")
    pages = (white[0],kane[0],phoenix[0],ice[0])
    require([sum(p["summary"][k] for p in pages) for k in ("positions","unique_tuples","prior_positions","new_positions","birth_conflicts","growth_conflicts","joint_matches","joint_exclusions","total_arithmetic_differences")]
            == [523,463,37,486,20,43,71,111,181], "category 54 aggregate totals")
    require(len(select_period_numeric(rows,name="塔拉古德",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")) == 1, "cat57 native query")
    require(len(select_period_numeric(rows,name="索維爾",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")) == 1, "cat57 remaining query")
    require(len(select_period_numeric(rows,name="布林特",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")) == 1, "cat58 query")
    require(len(select_period_numeric(rows,name="艾柏瑞",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")) == 1, "cat55 query")
    require(len(select_period_numeric(rows,name="司卡奇",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")) == 1, "cat51 query")
    snakes = [r for r in rows if "skill_role_comparison" in r or "reward_generation_comparison" in r]
    require([r["name"] for r in snakes] == ["卡恩格登", "卡恩米茲", "卡恩法爾", "卡恩修比"] and
            all(r["kind"] == "PLAYER_CATALOGUE_FAMILY_CONTEXT" for r in snakes),
            "only four exact snake catalogue parents get derivatives")
    skills = [r["skill_role_comparison"]["rows"][0]["record"] for r in snakes]
    routes = [r["reward_generation_comparison"]["rows"][0]["record"] for r in snakes]
    require([r["template_id"] for r in skills] == [957, 958, 959, 960] and
            all(r["saved_configured_slots"][:3] == [1, 2, 503] and
                r["reported_catalogue_initial_skills"] == ["攻擊", "防禦", "虛弱"] and
                r["reported_catalogue_learnable_skills"] == ["嗜血"] for r in skills),
            "saved configuration and later catalogue roles remain distinct")
    require(all(r["mixed25"]["positive_routes"] == 1 and
                r["mixed25"]["double_flag_routes"] == 0 and
                [v["floor"] for v in r["later_comparison"]["lv1_routes"]] == [7025, 147] and
                [len(v["map_candidates"]) for v in r["later_comparison"]["lv1_routes"]] == [1, 2] and
                not r["official_acquisition_verified"] for r in routes),
            "eight later routes and four conflicting headers, no official capture")
    require(all("red_reward" not in r["reward_generation_comparison"] for r in snakes),
            "no reward transfer from red dinosaur to snakes")
    quest_rows = [r["quest_encounter_comparison"]["record"] for r in snakes]
    require([r for r in rows if "quest_encounter_comparison" in r] == snakes and
            [r["mixed_archive"]["floor_id"] for r in quest_rows] == [20801, 20802, 20803, 20804] and
            [r["mixed_archive"]["enemy_instance_id"] for r in quest_rows] == [2202, 2203, 2204, 2205] and
            all(r["mixed_archive"]["level"] == [50, 50] and r["mixed_archive"]["instance_pet_flag"] == 0
                for r in quest_rows) and
            [r["later_comparison"]["configured_enemy_item_id"] for r in quest_rows] == [1703, 1704, 1705, 1706] and
            all(not r["official_capture_verified"] and not r["official_reward_verified"] for r in quest_rows),
            "four quest opponents remain distinct from later level-one encounters")
    card_rows = [r["distribution_context"]["record"] for r in snakes]
    require([r for r in rows if "distribution_context" in r] == snakes and
            [r["mainland_2003_catalogue"]["listed_number"] for r in card_rows] == [233, 234, 235, 236] and
            card_rows[0]["mainland_2003_catalogue"]["element_literal"] == "地3水7" and
            card_rows[0]["taiwan_2005_player_excerpt"]["element_literal"] == "地7水3" and
            all(not r["official_acquisition_verified"] for r in card_rows),
            "reported card distribution preserves conflicting elements and no promotion")
    require(len(select_period_numeric(rows,name="翟貝里恩",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")) == 1, "cat47 query")
    require(len(select_period_numeric(rows,name="雷帝斯洛",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")) == 1, "neutral query")
    require(len(select_period_numeric(rows,name="洛奇斯德",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")) == 1 and len(select_period_numeric(rows,name="繆那",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")) == 1, "water wind queries")
    require(len(select_period_numeric(rows,name="貝里萊歐",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")) == 1 and len(select_period_numeric(rows,name="萊恩洛克",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")) == 1, "lion query")
    require(len(select_period_numeric(rows,name="帖尼布",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")) == 1 and len(select_period_numeric(rows,name="帖尼斯",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")) == 1, "dragon lizard query")
    require(len(select_period_numeric(rows,name="史卡皮諾",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")) == 1 and len(select_period_numeric(rows,name="史卡皮頓",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")) == 1, "scorpion query")
    require(len(select_period_numeric(rows,name="吉比",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")) == 1 and len(select_period_numeric(rows,name="鲁比",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")) == 1 and not select_period_numeric(rows,name="魯比",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT"), "GP exact label query")
    require(len(select_period_numeric(rows,name="哈利恩斯",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")) == 1 and len(select_period_numeric(rows,name="布里薩爾",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")) == 1, "holy dragon exact name query")
    require(len(select_period_numeric(rows,name="克雷多",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")) == 1 and len(select_period_numeric(rows,name="培羅多",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")) == 1, "crowned dragon exact name query")
    require(len(select_period_numeric(rows,name="多芬",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")) == 1 and len(select_period_numeric(rows,name="夏樂地",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")) == 1, "cetacean exact name query")
    require(len(select_period_numeric(rows,name="葛雷基歐",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")) == 1 and len(select_period_numeric(rows,name="葛雷洛比",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")) == 1, "horse-year exact name query")
    require(len(select_period_numeric(rows,name="羅多克雷",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")) == 1 and len(select_period_numeric(rows,name="羅特克拉",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")) == 1, "sea29 final exact-name queries")
    require(any(r["source"]["git_blob"] == "e133e455c09ea1f02d057218a88e64ed08a9dcb5" for r in select_period_numeric(rows,name="諾克斯",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")), "locks exact-name query")
    cat5 = [r for r in rows if r["source"]["git_blob"] == "161d17ee28905a1fe86db33636749babb68e7dd6"]
    require(len(cat5) == 8 and sum(r["record"]["query_coverage"]["sample_positions"] for r in cat5) == 365,
            "cat5 exact source coverage")
    for name, tid in zip(("貝洛恩", "貝洛洛克", "貝洛寶克爾", "貝洛寶利", "貝洛金", "貝洛格", "貝洛貝", "貝洛波波"),
                         (41, 42, 43, 44, 739, 740, 741, 742)):
        require(len(select_period_numeric(cat5, name=name, template=tid)) == 1, "cat5 exact lookup")
    require(select_period_numeric(cat5, name="貝洛格")[0]["record"]["query_coverage"]["sample_positions"] == 0,
            "cat5 empty source remains queryable")
    cat6 = [r for r in rows if r["source"]["git_blob"] == "d9f3ebf4ac2ec027796f3b38e98983d1be550706"]
    require(len(cat6) == 8 and sum(r["record"]["query_coverage"]["sample_positions"] for r in cat6) == 1435,
            "cat6 exact source coverage")
    for name, tids in zip(("龜之盾", "綠龜", "卡梅蘭恩", "石龜", "藍龜", "卡拉格爾", "龜之鋼", "卡拉龜"),
                          ([51, 560], [52], [53, 588], [54], [743], [744], [745], [746])):
        hits = select_period_numeric(cat6, name=name)
        require(len(hits) == 1 and [c["template_id"] for c in hits[0]["candidate_references"]] == tids, "cat6 exact lookup")
        require(all(len(select_period_numeric(cat6, name=name, template=tid)) == 1 for tid in tids), "cat6 template lookup")
    cat7 = [r for r in rows if r["source"]["git_blob"] == "c13d688bc6f1f9db0001a4d1b7e96e86054e45cb"]
    require(len(cat7) == 8 and sum(r["record"]["query_coverage"]["sample_positions"] for r in cat7) == 59,
            "cat7 exact source coverage")
    for name, tid in zip(("阿哥亞", "尼可斯", "特洛昆", "達克爾", "柏克爾", "尼加斯", "尼基斯", "特洛可斯"),
                         (61, 62, 63, 64, 65, 747, 748, 749)):
        require(len(select_period_numeric(cat7, name=name, template=tid)) == 1, "cat7 exact lookup")
    require(select_period_numeric(cat7, name="特洛可斯")[0]["record"]["query_coverage"]["sample_positions"] == 0,
            "cat7 empty source remains queryable")
    require(any(r["source"]["git_blob"] == "5fef701746d4d2bb75c88e81ecb95034458b1b4a" for r in select_period_numeric(rows,name="阿利給洛斯",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")), "cat27 compressed query")
    require(any(r["source"]["git_blob"] == "eb57707b0d7c99b0a4c3eb063fb8af28d3bca29e" for r in select_period_numeric(rows,name="摩娜西普",kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")), "cat26 compressed query")
    cat25 = [r for r in rows if r["source"]["git_blob"]=="41c766eb245ca04bd4f05b37c3ab6c9568f8d011"]
    require(len(cat25)==8 and sum(r["record"]["query_coverage"]["sample_positions"] for r in cat25)==2286
            and all(r["record"]["query_coverage"]["complete_displayed_numeric_table"] for r in cat25), "cat25 query coverage")
    require(len([r for r in select_period_numeric(rows,template=724) if r in cat25])==1
            and len([r for r in select_period_numeric(rows,name="巴朵蘭恩") if r in cat25])==1, "cat25 red candidate query")
    cat24 = [r for r in rows if r["source"]["git_blob"]=="76c5a6c6b283ced6ccbfafe96e841cdf37e176d1"]
    require(len(cat24)==8 and sum(r["record"]["query_coverage"]["sample_positions"] for r in cat24)==1245, "cat24 query coverage")
    require(len([r for r in select_period_numeric(rows,template=293) if r in cat24])==1 and len([r for r in select_period_numeric(rows,name="霍爾克") if r in cat24])==1, "cat24 query identity")
    cat23 = [r for r in rows if r["source"]["git_blob"]=="953a755fbbeb1e49ab4b7d1a11b0f3d9ecd1c94d"]
    require(len(cat23)==8 and sum(r["record"]["query_coverage"]["sample_positions"] for r in cat23)==196,"cat23 query coverage")
    require(len([r for r in select_period_numeric(rows,template=274) if r in cat23])==1 and len([r for r in select_period_numeric(rows,name="朵拉比斯") if r in cat23])==1,"cat23 query identity")
    cat22 = [r for r in rows if r["source"]["git_blob"] == "7a61c7be5955e266d26147f01a6b724a6b5e380b"]
    require(len(cat22) == 8 and sum(r["record"]["query_coverage"]["sample_positions"] for r in cat22) == 167,
            "cat22 query coverage")
    require(select_period_numeric(cat22, name="瑪恩摩", template=261) and not select_period_numeric(cat22, name="玛恩摩"),
            "cat22 exact catalogue name and separately stored CN spelling")
    cat21 = [r for r in rows if r["source"]["git_blob"] == "e3644d1922a486ef5f6a90d994c0bac9565b865d"]
    require(len(cat21) == 8 and sum(r["record"]["query_coverage"]["sample_positions"] for r in cat21) == 652,
            "cat21 query coverage")
    require(select_period_numeric(cat21, name="布拉奇多斯", template=253)
            and select_period_numeric(cat21, name="蒙哥拉斯", template=798), "cat21 exact names and candidates")
    cat20 = [r for r in rows if r["source"]["git_blob"] == "fc8072bb767dd5ef490f626395f9d022ee602410"]
    require(len(cat20) == 8 and sum(r["record"]["query_coverage"]["sample_positions"] for r in cat20) == 423,
            "cat20 query coverage")
    sea = select_period_numeric(cat20, name="莫拉司")
    require(len(sea) == 1 and [c["template_id"] for c in sea[0]["candidate_references"]] == [793, 908],
            "cat20 dual candidate identity")
    frog = [r for r in select_period_numeric(rows, name="尤里蛙") if r["source"]["git_blob"] == "0d92efe01faa8c0c9e809022225624f977718505"]
    require(len(frog) == 1 and [c["template_id"] for c in frog[0]["candidate_references"]] == [788, 917],
            "cat19 separate frog candidates")
    rhino = [r for r in select_period_numeric(rows, name="貝恩達斯") if r["source"]["git_blob"] == "eaebdf25592b82335f65781a10e38fa67906b86a"]
    require(len(rhino) == 1 and rhino[0]["record"]["query_coverage"]["sample_positions"] == 0,
            "cat17 empty table remains queryable")
    tiger = [r for r in select_period_numeric(rows, name="卡特利奴") if r["source"]["git_blob"] == "4792578c3a2f7256e390c202fc3ce8444a2a8929"]
    require(len(tiger) == 1 and [c["template_id"] for c in tiger[0]["candidate_references"]] == [524]
            and tiger[0]["record"]["other_name_graphic_reference"]["template_id"] == 193,
            "cat16 shared graphic and separate tiger names")
    kakel = [r for r in select_period_numeric(rows, name="卡克爾", template=181)
             if r["source"]["git_blob"] == "9abbc61968e0a9c68f88bb30408430f45c92097a"]
    require(len(kakel) == 1 and kakel[0]["record"]["query_coverage"]["sample_positions"] == 8
            and kakel[0]["record"]["reported_level1_acquisition_context"][0]["reported_coordinates"] == [[81, 1140]],
            "cat15 exact name and coordinates")
    buke = [r for r in select_period_numeric(rows, name="多洛加", template=174)
            if r["source"]["git_blob"] == "205974fbd29a1c0ad92e5b36686ac34955905151"]
    require(len(buke) == 1 and buke[0]["record"]["query_coverage"]["sample_positions"] == 309,
            "cat14 full table")
    cat13 = [r for r in rows if r["source"]["git_blob"] == "0f5d200d79c9ddc88284ac9e19d0a2d961455563"]
    require(len(cat13) == 8 and sum(r["record"]["query_coverage"]["sample_positions"] for r in cat13) == 548,
            "cat13 exact source coverage")
    gorilla = [r for r in select_period_numeric(rows, name="梅爾頓", template=767)
               if r["source"]["git_blob"] == "0f5d200d79c9ddc88284ac9e19d0a2d961455563"]
    require(len(gorilla) == 1 and gorilla[0]["record"]["query_coverage"]["sample_positions"] == 2
            and gorilla[0]["record"]["carrier_name_conflict"]["tw_original_label"] == "梅爾頓 ",
            "cat13 explicit trailing-space carrier distinction")
    cat12 = [r for r in rows if r["source"]["git_blob"] == "9b2beb1d52427d7b55dc93ec98fb2f33060d5ef3"]
    require(len(cat12) == 8 and sum(r["record"]["query_coverage"]["sample_positions"] for r in cat12) == 433,
            "cat12 exact source coverage")
    kebi = select_period_numeric(cat12, name="凱比")
    require(len(kebi) == 1 and [c["template_id"] for c in kebi[0]["candidate_references"]] == [112, 1062],
            "cat12 independent same-name candidates")
    empty = select_period_numeric(cat12, name="昆依特")
    require(len(empty) == 1 and empty[0]["record"]["query_coverage"]["sample_positions"] == 0,
            "cat12 empty table remains queryable")
    cat11 = [r for r in rows if r["source"]["git_blob"] == "bee1ab7082b9aeb4c12ca8fc6c74040dff205799"]
    require(len(cat11) == 8 and sum(r["record"]["query_coverage"]["sample_positions"] for r in cat11) == 961,
            "cat11 exact source coverage")
    for label, ids in (("克克爾", [102, 1063]), ("里斯基", [104, 589])):
        pair = select_period_numeric(cat11, name=label)
        require(len(pair) == 1 and [c["template_id"] for c in pair[0]["candidate_references"]] == ids,
                "cat11 same-name candidate identities")
    cat10 = [r for r in rows if r["source"]["git_blob"] == "6b6fa54ab2b7c036b2a3c7afb9fa8b829cfd70e0"]
    require(len(cat10) == 14 and sum(r["record"]["query_coverage"]["sample_positions"] for r in cat10) == 2546,
            "cat10 exact source coverage")
    for name, tid in (("利則諾頓", 91), ("揚奇洛斯", 92), ("邦浦洛斯", 93), ("邦奇諾", 94),
                      ("布魯頓", 95), ("邦諾斯娜", 754), ("楊格斯", 755), ("迪基格斯", 756), ("帖伊諾斯", 203)):
        require(len(select_period_numeric(cat10, name=name, template=tid)) == 1, "cat10 ordinary lookup")
    for name in ("利則諾頓改", "揚奇洛斯改", "邦奇諾改", "布魯頓改", "邦浦洛斯改"):
        modified = select_period_numeric(cat10, name=name)
        require(len(modified) == 1 and not modified[0]["candidate_references"], "cat10 modified identity boundary")
    cat9 = [r for r in rows if r["source"]["git_blob"] == "789c4565e840ceaa278a51b2bea97db057cf9ab0"]
    require(len(cat9) == 8 and sum(r["record"]["query_coverage"]["sample_positions"] for r in cat9) == 1955,
            "cat9 exact source coverage")
    for name, tid in zip(("卡達魯卡斯", "柯伊達", "柯洛加斯", "洛奇安", "洛克斯", "阿伊薩", "格洛格魯", "朵洛將恩"), range(81, 89)):
        require(len(select_period_numeric(cat9, name=name, template=tid)) == 1, "cat9 exact lookup")
    for name in ("阿伊薩", "朵洛將恩"):
        require(select_period_numeric(cat9, name=name)[0]["record"]["query_coverage"]["sample_positions"] == 0,
                "cat9 empty source remains queryable")
    cat8 = [r for r in rows if r["source"]["git_blob"] == "ba11c988b29e717789e94278f383a97f42298bfb"]
    require(len(cat8) == 8 and sum(r["record"]["query_coverage"]["sample_positions"] for r in cat8) == 285,
            "cat8 exact source coverage")
    double = select_period_numeric(cat8, name="拉奇魯哥")
    require(len(double) == 1 and [c["template_id"] for c in double[0]["candidate_references"]] == [71, 99],
            "cat8 same-label candidates remain separate")
    alias = select_period_numeric(cat8, name="薩多金格", template=73)
    require(len(alias) == 1 and alias[0]["record"]["identity_boundary"]["exact_name_candidates"] == 0
            and alias[0]["record"]["candidate_comparisons"][0]["master_name"] == "多薩金格",
            "cat8 explicit variant qualification")
    for name, tid in (("呼拔拔", 72), ("魯尼帖斯", 74), ("呼波波", 750), ("呼魯魯", 751),
                      ("魯拉其斯", 752), ("拉奇斯斯", 753)):
        require(len(select_period_numeric(cat8, name=name, template=tid)) == 1, "cat8 exact lookup")
    cat4 = [r for r in rows if r["source"]["git_blob"] == "32c81c316fc1960a28c2ef48ae6cffc3c07e3a60"]
    ukalu = select_period_numeric(cat4, name="烏卡魯", template=33)
    require(len(cat4) == 8 and len(ukalu) == 1
            and ukalu[0]["record"]["query_coverage"]["sample_positions"] == 878,
            "Wubaby exact source coverage")
    wei_bo = select_period_numeric(cat4, name="威伯")
    require(len(wei_bo) == 1 and [c["template_id"] for c in wei_bo[0]["candidate_references"]] == [34, 1064]
            and select_period_numeric(cat4, template=34) == select_period_numeric(cat4, template=1064) == wei_bo,
            "Wubaby same-label candidates remain separate")
    cat3 = [r for r in rows if r["source"]["git_blob"] == "9a6fbfeb6d75a7e6217413e8e85ebc5aa24ceacd"]
    kabi_o = select_period_numeric(cat3, name="加比奧", template=23)
    require(len(cat3) == 8 and len(kabi_o) == 1 and kabi_o[0]["record"]["query_coverage"]["sample_positions"] == 148,
            "Kami exact source coverage")
    require([r["name"] for r in cat3 if r["record"]["query_coverage"]["sample_positions"] == 0]
            == ["加加", "加斯奧", "加格雷依"], "Kami empty source tables remain queryable")
    cat2 = [r for r in rows if r["source"]["git_blob"] == "33a4e5b95b627f65c89cc31c09aa013f8a3a5560"]
    bui_ku = select_period_numeric(cat2, name="布伊酷", template=1182)
    require(len(cat2) == 9 and len(bui_ku) == 1 and bui_ku[0]["record"]["query_coverage"]["sample_positions"] == 7
            and bui_ku[0]["record"]["reported_capacity"] is None, "Bui exact source coverage")
    bu_bi = select_period_numeric(cat2, name="布比")
    require(len(bu_bi) == 1 and [c["template_id"] for c in bu_bi[0]["candidate_references"]] == [11, 587],
            "Bui same-label candidates remain separate")
    cat1 = [r for r in rows if r["source"]["git_blob"] == "912ac438bd7a8501f83043a4b2d606b34b6a976e"]
    stan = select_period_numeric(cat1, name="烏力斯坦", template=6)
    king = select_period_numeric(cat1, name="烏力王", template=170)
    require(len(cat1) == 9 and len(stan) == len(king) == 1
            and [c["template_id"] for c in stan[0]["candidate_references"]] == [3, 6, 586]
            and king[0]["record"]["web_id"] == 399, "Uribo exact names and separate candidates")
    locks = select_period_numeric(rows, name="邦洛洛克斯", template=331, kind="PLAYER_CATALOGUE_FAMILY_CONTEXT")
    require(len(locks) == 1 and len(locks[0]["record"]["samples"]) == 10
            and locks[0]["record"]["query_coverage"]["sample_positions"] == 2508
            and locks[0]["record"]["current_full_sample_table"]["record"]["web_id"] == 217,
            "Locks current full table and prior selection stay in one query record")
    by_page = {r["record"]["web_id"]: r["record"]["saved_acquisition_crosscheck"]["record"]
               for r in rows if "saved_acquisition_crosscheck" in r["record"]}
    require(sorted(by_page) == list(range(217, 225)), "Locks acquisition query pages")
    for page, floor, instance, other_level in ((217, 100, 153, [10, 10]), (218, 10702, 523, [27, 30]),
                                               (219, 20405, 469, [13, 15])):
        saved = by_page[page]["mixed25"]["level_one_route"]
        require((saved["floor_id"], saved["instance_id"], saved["level"]) == (floor, instance, [1, 1])
                and saved["other_levels_same_area"][0]["level"] == other_level
                and saved["older_guide_point_inside_rectangle"], "Locks distinct levels in same area")
    for page, instance, script in ((219, 365, "oev_ed1"), (220, 366, "oev_edb")):
        reward = by_page[page]["mixed25"]["reward_candidate"]
        require(reward["instance_id"] == instance and reward["script_path"] == "jaruga/event/" + script
                and reward["instance_level"] == [1, 1] and not reward["actual_award_verified"], "Locks scripted reward candidates")
    require([by_page[p]["mixed25"]["positive_routes"] for p in range(221, 225)] == [0, 0, 0, 0]
            and [by_page[p]["later_comparison"]["positive_routes"] for p in range(221, 225)] == [37, 0, 25, 10]
            and by_page[224]["later_comparison"]["printed_point_relation"]["rectangle_has_reversed_x_bounds"]
            and not by_page[224]["later_comparison"]["printed_point_relation"]["native_coordinate_matching_verified"],
            "Locks comparison-only routes and reversed coordinate bounds")
    pig = {r["name"]: r["record"] for r in select_period_numeric(rows, kind="REPORTED_EVENT_CONTEXT")}
    require(len(pig) == 14 and set(pig) >= {"布伊酷", "黑烏力", "烏力王", "黑烏力王"}, "TW2019 event subject coverage")
    require(Counter(row["role"] for row in pig.values()) == {
        "ANNOUNCED_CHANCE_BAG_REWARD": 2, "PLAYER_REPORTED_ENHANCED_SKILL": 2,
        "PLAYER_REPORTED_TRANSFORMATION": 8, "PLAYER_REPORTED_ENHANCEMENT_EXCLUSION": 2},
        "TW2019 distinct event roles")
    require(pig["布伊酷"]["reported_enhanced_skill"] == pig["黑烏力"]["reported_enhanced_skill"] == "鐵壁改"
            and pig["黑烏力王"]["player_reported_reward_skill_literal"] == "黑烏利化"
            and pig["黑烏力王"]["advertised_enhanced_skill"] == "黑烏力化改", "TW2019 skill-state boundary")
    black_uli, = select_period_numeric(rows, name="黑烏力王", kind="REPORTED_EVENT_CONTEXT")
    exhibit = black_uli["earlier_documentary_context_identity_unverified"]
    require(len(exhibit["sources"]) == 2
            and [s["date"] for s in exhibit["sources"]] == ["2004-07-21", "2004-08-02"]
            and exhibit["sources"][0]["announced_pet_label"] == "暗黑烏力王"
            and exhibit["sources"][0]["other_announced_pet"] == "猴年獸"
            and exhibit["sources"][0]["price_twd"] == 599
            and exhibit["sources"][1]["reported_sold_out"] is True
            and exhibit["finding"]["same_identity_verified"] is False
            and exhibit["finding"]["actual_grant_verified"] is False
            and exhibit["finding"]["new_numeric_positions"] == exhibit["finding"]["official_closures"] == 0
            and all("earlier_documentary_context_identity_unverified" not in r
                    for r in rows if r is not black_uli),
            "2004 exhibit context must stay distinct from 2019 grant and other pets")
    saved = black_uli["later_configuration_comparison"]
    require(saved["instance"]["template_id"] == 1147 and saved["instance"]["enemy_instance_id"] == 2493
            and saved["group"]["id"] == 1400 and saved["group"]["member_id"] == 2493
            and [(r["floor"], r["encounter_index"], r["group_id"]) for r in saved["encounter_rows"]] ==
            [(7025,1116,1400),(147,1186,1400)]
            and [{c["rectangle_fits_file_dimensions"] for c in r["map_files"]["candidates"]}
                 for r in saved["encounter_rows"]] == [{True},{False,True}], "Black Uli King shared group and floor geometry")
    require([(r["required_item"]["item_id"], r["black_instance_position_one_based"],
              r["accept_operand_readback"]["payload_bytes"]) for r in saved["reward_pools"]] ==
            [(20041,35,255),(20813,28,175)]
            and all(r["accept_operand_readback"]["black_instance_present"] for r in saved["reward_pools"])
            and not saved["event_reward_matches_later_pool_verified"], "Black Uli King later configured pools and event separation")
    require(pig["烏力固力"]["printed_target"] == "布伊布伊"
            and pig["烏力固力"]["target_candidate_reference"]["name"] == "布依布依"
            and not select_period_numeric(rows, name="布依布魯", kind="REPORTED_EVENT_CONTEXT")
            and select_period_numeric(rows, name="布伊布魯", template=728, kind="REPORTED_EVENT_CONTEXT"),
            "TW2019 reported target and spelling preserved")
    vip = [r for r in rows if r["source"]["git_blob"] == PERIOD_CN2011_VIP[1]]
    redemptions = select_period_numeric(vip, kind="OPERATOR_EVENT_CONTEXT")
    panels = select_period_numeric(vip, kind="OPERATOR_PROMO_PANEL")
    require({r["name"] for r in redemptions} == {"巴雅", "巴特", "维奇", "维特"}
            and len(redemptions) == 4 and len(panels) == 6
            and all(not r["candidate_references"] for r in vip), "VIP per-name evidence scope")
    require([r["record"]["listed_offer"]["points"] for r in redemptions
             if r["record"]["listed_offer"] is not None] == [50000, 50000]
            and [r["record"]["listed_offer"]["points"] for r in panels
                 if r["record"]["listed_offer"] is not None] == [80000] * 4, "VIP displayed points")
    require(select_period_numeric(panels, name="怀肯沃")[0]["record"]["panel"]
            == {"hp": 60, "attack": 17, "defense": 8, "agility": 9}, "VIP February wolf panel")
    offers = select_period_numeric(rows, kind="OPERATOR_VIP_SHOP_LISTING")
    require({r["name"]: r["record"]["points"] for r in offers if r["record"]["grid_row"] == 1}
            == {"古丁亚拉": 39900, "戈力拉": 39900, "洛奇斯德": 49900, "皮拉迪": 19900},
            "VIP single-pet displayed points")
    packages = select_period_numeric(offers, name="司卡奇")
    require(len(packages) == 4 and all(r["record"]["points"] == 50000 for r in packages)
            and {r["record"]["bundle_variant"] for r in packages} == {"碧华", None, "洛炎", "温特"},
            "VIP bundle variants")
    dated = [row for row in rows if row["source"]["git_blob"] == PERIOD_CN85_SNAKE_WATER[1]]
    panels = {row["name"]: row["record"] for row in select_period_numeric(dated, kind="OPERATOR_PROMO_PANEL")}
    expected_panels = {"司卡奇": (67, 14, 12, 13), "莫里卡奇": (61, 17, 8, 14), "洛奇斯德": (82, 20, 13, 10)}
    panel_fields = ("hp", "attack", "defense", "agility")
    require({name: tuple(row["panel"][field] for field in panel_fields) for name, row in panels.items()}
            == expected_panels, "dated snake and water beast panels")
    require(panels["司卡奇"]["exact_text_ratio"] == [2, 8, 0, 0]
            and panels["莫里卡奇"]["exact_text_ratio"] is None, "dated snake element source scope")
    replay = panels["洛奇斯德"]["claimed_tw75_name_only_candidates"]
    require(len(replay) == 1 and replay[0]["template_id"] == 1047
            and replay[0]["matching_compositions"] == 641
            and replay[0]["original_same_deployment_verified"] is False, "water beast source comparison")
    honor = select_period_numeric(dated, kind="OPERATOR_EVENT_CONTEXT")
    skill = select_period_numeric(dated, kind="OPERATOR_PET_SKILL_CONTEXT")
    require({row["name"] for row in honor} == {"司卡奇", "莫里卡奇"}
            and all(row["record"]["currency"] == "HONOR_VALUE" and row["record"]["point_price"] is None
                    and row["record"]["actual_grant_verified"] is False for row in honor)
            and len(skill) == 1 and skill[0]["name"] == "洛奇斯德"
            and skill[0]["record"]["skill_name"] == "水灵滋润"
            and skill[0]["record"]["advertised_effect"]["amount"] == 300
            and skill[0]["record"]["initial_skill_on_grant_verified"] is False,
            "dated honor route and skill effect")
    whale = [row for row in rows if row["source"]["git_blob"] == PERIOD_CN85_WHALE_HONOR[1]]
    require(len(whale) == 3 and {row["name"] for row in whale} == {"夏乐地", "夏波", "夏莫"}
            and all(row["kind"] == "OPERATOR_EVENT_CONTEXT" for row in whale), "whale offers by exact name")
    panda = [row for row in rows if row["source"]["git_blob"] == PERIOD_CN85_PANDA_HONOR[1]]
    panda_panels = select_period_numeric(panda, kind="OPERATOR_PROMO_PANEL")
    panda_offers = select_period_numeric(panda, kind="OPERATOR_EVENT_CONTEXT")
    expected = {"胖达利": ((48, 10, 9, 7), 108, 1651), "胖达多": ((49, 10, 8, 7), 115, 2424)}
    actual = {}
    for offer in panda_panels:
        row = offer["record"]
        replay = row["taiwan_candidate"]
        require(replay["original_same_deployment_verified"] is False, "panda candidate source scope")
        actual[offer["name"]] = (tuple(row["panel"][field] for field in ("hp", "attack", "defense", "agility")),
                                 replay["template_id"], replay["matching_compositions"])
    require(len(panda_panels) == len(panda_offers) == 2 and actual == expected
            and {row["name"] for row in panda_offers} == set(expected), "panda panel and offer query")
    new_routes = [r for r in rows if r["source"]["git_blob"] in
                  ("15083c696f18139f4773fcb3c0750d8ff2d80fca", "84b9399e45f5cac0d938ae73ef811d452ec0e93a")]
    require(len(new_routes) == 7 and {r["name"] for r in new_routes} ==
            {"巴朵兰恩", "史卡鲁", "乌拉拉", "格尔希洛", "奥卡洛斯", "奇卡宝斯", "左迪洛斯"}
            and all(r["kind"] == "OPERATOR_EVENT_CONTEXT" and not r["candidate_references"] for r in new_routes),
            "dated CN routes, no inferred template join")
    mine_rows = [r for r in new_routes if r["source"]["git_blob"] == "84b9399e45f5cac0d938ae73ef811d452ec0e93a"]
    require(all(r["record"]["advertised_version"] is None for r in mine_rows)
            and [r["record"]["route_id"] for r in mine_rows] == ["MINE_PERMIT", "MINE_PERMIT", "QUIZ_REWARD"]
            and mine_rows[0]["acquisition_route"] == mine_rows[1]["acquisition_route"]
            and mine_rows[2]["record"]["skill_is_innate"] is None, "mine and quiz field safety")
    comparisons = {r["name"]: r["conditional_field_comparison"]["candidates"] for r in new_routes}
    require({name: [c["template_id"] for c in cs] for name, cs in comparisons.items()} ==
            {"巴朵兰恩": [106,303,724], "史卡鲁": [1110], "乌拉拉": [738], "格尔希洛": [766],
             "奥卡洛斯": [100,301], "奇卡宝斯": [233], "左迪洛斯": [105,302]}, "field overlay candidate scope")
    bad = comparisons["巴朵兰恩"]
    require(bad[0]["conditional_level1_marginals"] == bad[1]["conditional_level1_marginals"]
            != bad[2]["conditional_level1_marginals"]
            and comparisons["史卡鲁"][0]["later_comparison_status"] == "SAME_ID_DIFFERENT_TAIL"
            and comparisons["史卡鲁"][0]["mixed25_positive_routes"] == 0,
            "variant and later-source boundaries")
    require(comparisons["奥卡洛斯"][1]["mixed25_lv1_double_flag_routes"][0]["rectangle"] == [36,36,39,39]
            and comparisons["奇卡宝斯"][0]["mixed25_lv1_double_flag_routes"][0]["rectangle"] == [3,5,7,9]
            and all(40 in c["configured_skill_slots"] for c in comparisons["左迪洛斯"]),
            "saved mine and quiz comparisons")
    dec21_panels = [r for r in p2011 if "attribute_revision_comparison" in r]
    require(len(dec21_panels) == 2 and
            [[c["matching_compositions"] for c in r["attribute_revision_comparison"]["record"]["candidates"]]
             for r in dec21_panels] == [[1224,1224],[0]], "DEC21 conditional joint replay")
    require(all(c["compositions"] == 178750 for r in dec21_panels
                for c in r["attribute_revision_comparison"]["record"]["candidates"]), "DEC21 composition count")
    require(len([r for r in rows if r["source"]["git_blob"] ==
                 "289d6d7b69d2a0a037c0c56768a597302d81510c"]) == 1, "DEC21 no duplicate panels")
    red = [r for r in rows if r["source"]["git_blob"] == "5120ab608bdb8dd1f605cc364886a941c2073894"]
    require(len(red) == 3 and all(r["name"] == "巴朵兰恩" and not r["candidate_references"] for r in red)
            and [len(r["source_reference_family"]) for r in red] == [2,1,2], "red-dragon publication grouping")
    q, ratio, ride = [r["record"] for r in red]
    require(q["advertised_version"] == "CN25" and q["route"]["minimum_character_level"] == 80
            and q["route"]["adult_rite_required"] and q["route"]["reward_instance_id"] is None
            and q["route"]["august_supplement"]["additional_reward"]["required_jades"] == 5
            and q["route"]["august_supplement"]["jade_exchange_required_for_pet"] is None,
            "red-dragon quest boundary")
    require(ratio["reported_elements"] == [0,20,80,0] and ratio["advertised_version"] is None
            and ratio["ratio_context"]["boss_label_differs_from_sep_mar"]
            and ride["advertised_version"] is None
            and ride["riding_context"]["reported_versions"] == ["CN25","CN85"]
            and ride["riding_context"]["applies_to_riding_only_not_proof_of_both_quest_deployments"],
            "red-dragon ratio and riding source scope")
    rb = [r for r in rows if r["source"]["git_blob"] == "ac61b10fe56e8b3ca67b1b57ca3c235f52801086"]
    require(len(rb) == 3 and all(not r["candidate_references"] for r in rb), "rebirth delta context only")
    endpoint, mm, tiger = [r["record"] for r in rb]
    require(endpoint["panel"] == [1967,429,336,285] and endpoint["level"] == 140
            and endpoint["rebirth_count_as_caption"] == 2 and endpoint["initial_panel"] is None
            and endpoint["individual_growth"] is None
            and endpoint["separate_prior_birth_observation"]["same_individual_verified"] is False,
            "rebirth endpoint is not a trajectory")
    require(mm["route"]["required_mm_level"] == 79 and mm["route"]["free_inventory_slots"] == 13
            and mm["route"]["volcano_passage_limit_seconds"] == 60 and mm["route"]["excludes_battle_time"]
            and mm["existing_context"]["git_blob"] == "763e933c49a20faa7f168ad2a5abc86d9a86f424",
            "MM prior source and detail scope")
    require(tiger["limited_time"] and tiger["initial_duration_days"] is None
            and tiger["extension_conditions"]["extension_days"] == 7
            and tiger["extension_conditions"]["minimum_pet_level"] == 120,
            "white tiger limited duration")
    zoo_cave = [r for r in rows if r["source"]["git_blob"] == PERIOD_CN_ZOO_CAVE[1]]
    require([r["name"] for r in zoo_cave] == ["巴洛洛克斯", "飞天蛙", "长毛象", "布鲁顿"]
            and all(r["record"]["capture_level"] is None and r["record"]["capture_coordinates"] is None
                    and r["record"]["advertised_version"] is None and not r["candidate_references"]
                    for r in zoo_cave), "dated names without unsupported build, coordinates or template")
    require(all(r["acquisition_route"]["entry_seconds_per_ticket"] == 180
                and r["acquisition_route"]["level_one_pets_advertised_for_venue"]
                and not r["acquisition_route"]["named_examples_have_level_one_confirmed"]
                for r in zoo_cave[:3]), "zoo venue-level evidence")
    require(zoo_cave[0]["source_scoped_comparison"]["exact_article_label_positions"] == []
            and not select_period_numeric(zoo_cave, name="邦洛洛克斯")
            and not select_period_numeric(zoo_cave, template=331), "zoo spelling is not an identity binding")
    bruton = zoo_cave[3]
    require(bruton["record"]["capture_place"] == "吉鲁岛" and bruton["record"]["exchange"]["pet_is_input"]
            and bruton["record"]["exchange"]["reward_payload"] is None
            and [p["ordinal"] for p in bruton["source_scoped_comparison"]["compiled_positions"]]
                == [144, 470, 144, 470]
            and bruton["source_scoped_comparison"]["candidate_selector"] is None,
            "Bruton capture and distinct exchange input; preserve both same-name positions per program")
    attached = [row for row in rows if "saved_configuration_and_visual_comparison" in row]
    require([row["name"] for row in attached] == ["布鲁顿", "布魯頓"], "Bruton two existing parents only")
    comparison = bruton["saved_configuration_and_visual_comparison"]["record"]
    config = comparison["saved_server"]
    require(config["encounters"]["level_one"]["enemy_instance_id"] == 981
            and config["reward"]["instance_id"] == 481
            and config["reward"]["template_id"] == config["template_id"] == 95
            and comparison["client_visual_comparison"]["selected_for_2012"] is None
            and not bruton["candidate_references"], "Bruton scope separation in query output")
    trajectory, = [row for row in rows if row["source"]["git_blob"] == PERIOD_BRUTON_REBIRTH[1]]
    reported = trajectory["record"]
    require(trajectory["name"] == "布魯頓" and reported["rebirth_count_as_printed"] == 1
            and not trajectory["candidate_references"] and reported["native_template_id"] is None
            and reported["initial"]["level"] == 1 and not reported["initial"]["screenshot_confirmed"]
            and reported["endpoint"]["level"] == 122 and reported["endpoint"]["screenshot_matches_text"],
            "Bruton rebirth and screenshot scope")
    start, end = reported["initial"]["panel"], reported["endpoint"]["panel"]
    gain = [b - a for a, b in zip(start, end)]
    intervals = reported["endpoint"]["level"] - reported["initial"]["level"]
    require(gain == reported["derived_arithmetic"]["panel_gain"]
            and intervals == reported["derived_arithmetic"]["level_intervals"]
            and [format(v / intervals, ".2f") for v in gain] == reported["reported_growth_per_level"]
            and format(sum(gain[1:]) / intervals, ".2f") == reported["reported_combat_growth_total"],
            "Bruton paired panel arithmetic")
    pin = trajectory["nearby_catalogue_comparison"]
    catalogue, = [row for row in rows if row["source"]["path"] == pin["path"]
                  and row["source"]["git_blob"] == pin["git_blob"] and row["source"]["pointer"] == pin["pointer"]]
    require(catalogue["record"]["numeric_positions"] == pin["checked_positions"]
            and all(group["values"][2:6] not in (start, end) for group in catalogue["record"]["sample_groups"])
            and reported["author_reply"]["zero_rebirth_initial_panel"] is None
            and reported["author_reply"]["zero_rebirth_final_panel"] is None,
            "Bruton catalogue dedup and isolated zero-rebirth reply")
    forum, *actors = [row for row in rows if row["source"]["git_blob"] == PERIOD_BRUTON_FORUM_DANA[1]]
    require(forum["name"] == "布鲁顿" and forum["record"]["level"] is None and forum["record"]["rebirth_count"] is None
            and len(forum["record"]["panels"]) == 14 and forum["source"]["date"] is None,
            "Bruton title numerals preserve unknown level, date and rebirth state")
    require([(row["name"], row["record"]["reported_material"]) for row in actors]
                == [("奇诺", "奇诺的脚爪"), ("扬奇洛斯", "扬奇洛斯的手爪"), ("布鲁顿", "布鲁顿的牙")]
            and all(row["record"]["individual_encounter_level"] is None and row["record"]["advertised_version"] is None
                    and not row["record"]["pet_reward_verified"] and not row["candidate_references"] for row in actors)
            and actors[-1]["dana_rite_context"]["regional_level_context"] == [50, 60]
            and actors[-1]["dana_rite_context"]["task_reward"]["reward_kind"] == "ITEM",
            "Dana named battle targets, regional level and item reward stay distinct")
    skills2004 = {r["name"]: r["reported_skill_context"]["record"] for r in rows
                  if r["source"]["git_blob"] == PERIOD_RANGES[1] and "reported_skill_context" in r}
    require(set(skills2004) == {"佩露夏","凯恩","艾迪希洛"}, "2004 skill overlay scope")
    require(skills2004["佩露夏"]["reported_special_skill_available"] is False
            and skills2004["凯恩"]["reported_effect"]["mp_denominator"] is None
            and skills2004["艾迪希洛"]["reported_effect"] == {"defense_change_percent":-30,"agility_change_percent":30}
            and all(r["official_innate_skill_verified"] is False for r in skills2004.values()),
            "2004 skill descriptions not runtime or innate skill verification")
    print("PET_PERIOD_NUMERIC_QUERY_PASS",len(rows),"source records; official closures=0")



def native_client_schema(read=read_local):
    """Expose accepted client-side contracts without creating per-pet records."""
    pins = {
        "labels": ("CN85-petlifetype-native-labels.json", "38b97556cd88d6b4577095dcbe056766fc23a991"),
        "status": ("CN85-CN25-petlifetype-status-origin.json", "a38e148d0e54ba2710a57db55e06a70fb34c1f42"),
        "shop": ("CN85-native-shop-and-auxiliary-tables.json", "085d1ccb00f20e2287b796e4d6809a4610e94d04"),
    }
    docs = {}
    for key, (filename, blob) in pins.items():
        raw = read("evidence/asset-comparison/" + filename)
        require(git_blob(raw) == blob, "native schema receipt pin: " + key)
        docs[key] = json.loads(raw)
        no_promotion(docs[key])
    def source(key, pointer):
        filename, blob = pins[key]
        return {"path": "evidence/asset-comparison/" + filename,
                "git_blob": blob, "pointer": pointer}
    labels, status, shop = (docs[k] for k in ("labels", "status", "shop"))
    types = labels["native_conversion"]["decoded_type_table"]
    require(labels["scope_limits"]["original_assets_published"] is False
            and status["original_assets_published"] is False
            and shop["mapping_limits"]["original_assets_published"] is False,
            "native client asset boundary")
    require(labels["sources"]["previous_status_origin"]["git_blob"] == pins["status"][1]
            and shop["sources"]["prior_original_reader"]["git_blob"] == pins["labels"][1],
            "native schema receipt relationships")
    require(types["qualified_labels"] == [{"index": i, "label": label + "类"}
            for i, label in enumerate("SABCDEF", 1)]
            and types["source_members"] == 1
            and types["independent_original_executable_builds"] == 2
            and labels["native_conversion"]["replay"]["decoded_type_table_identical_between_builds"]
            and labels["native_conversion"]["replay"]["exact_round_trip_for_each_build"],
            "original class labels and two-build replay")
    require(labels["scope_limits"]["pet_to_category_mapping"] is None
            and status["findings"]["pet_to_category_mapping"] is None
            and status["findings"]["network_origin_verified"] is False
            and shop["mapping_limits"]["pet_template_crosswalk"] is None
            and shop["mapping_limits"]["activity_and_quest_original_dispatch_unresolved"],
            "no per-pet category or reward inference")
    layouts = [{"build": b["build"], "record_stride": b["record_stride"],
                "helper_argument_index": b["helper_argument_index"],
                "delimiter": b["delimiter"],
                "source": source("status", ["builds", i])}
               for i, b in enumerate(status["builds"])]
    require([(b["build"], b["record_stride"], b["helper_argument_index"], b["delimiter"])
             for b in layouts] == [("CN85_FREE", 2912, 25, 124), ("CN25_PAYMENT", 132, 24, 124)],
            "version-specific status layouts")
    schemas = shop["first_read"]["plaintext_schemas"]
    require({k: (v["records"], v["column_count_histogram"]) for k, v in schemas.items()}
            == {"shopsellitems.bin": (551, {"9": 551}), "activities.bin": (15, {"11": 15}),
                "quest.bin": (2, {"13": 2})}, "verified source table shapes")
    parser = shop["native_shop_record"]
    require(parser["numeric_fields"] == [1, 2, 4, 5, 6, 7, 8]
            and parser["text_fields"] == [3, 9]
            and parser["field_9_native_split"] == {"delimiter": "|", "token_count_read": 3},
            "shop reader positions")
    require(shop["follow_up"]["completed_external_replays"] == 0
            and shop["follow_up"]["official_named_acquisitions_admitted"] == 0
            and all(v == 0 for v in (labels["scope_limits"]["official_field_closures"],
                                     status["official_field_closures"],
                                     shop["mapping_limits"]["official_field_closures"])),
            "no new official field closure")
    return {
        "scope": "AUTHENTICATED_CLIENT_CONTRACTS_NOT_PER_PET_MASTER",
        "category_labels": {"source": source("labels", ["native_conversion", "decoded_type_table"]),
                            "rows": types["qualified_labels"], "pet_to_category_mapping": None},
        "status_layouts": layouts,
        "status_origin": {"source": source("status", ["findings"]),
                          "server_sender_verified": False, "wire_token_numbering_verified": False},
        "auxiliary_tables": [{"filename": name, "source": source("shop", ["first_read", "plaintext_schemas", name]),
                              "record_shape": schema,
                              "official_pet_mapping": None} for name, schema in schemas.items()],
        "shop_reader": {"source": source("shop", ["native_shop_record"]),
                        "numeric_fields": parser["numeric_fields"], "text_fields": parser["text_fields"],
                        "field_9_native_split": parser["field_9_native_split"],
                        "product_to_pet_mapping": None},
        "new_pet_records": 0, "official_closures": 0,
        "original_assets_published": False,
    }



HF89_CONTEXT_PINS = {
    "documentary": ("HF89-eight-special-skill-effect-context-r1.json", "7c91ae7c61d5614997d8bd2eb352caccfcc2203d"),
    "fox_pig": ("HF89-fox-pig-comparison-handler-r1.json", "138a43c588ef5615901a2d0dde9cd05e3fe63195"),
    "pig_timer": ("HF89-pig-timer-antidote-comparison-r1.json", "1c900f4953f40796e67ffe4f4e05575dd01fb8ea"),
    "bee_regret": ("HF89-bee-regret-comparison-handler-r1.json", "e56c9ad2abf66cdbb82e7c56dc0684d0933726de"),
}


def hf89_saved_skill_context(special, read=read_local):
    """Expose exact-joined research context; never turn comparison into official effects."""
    docs = {}
    for key, (file, blob) in HF89_CONTEXT_PINS.items():
        raw = read("evidence/asset-comparison/" + file)
        require(git_blob(raw) == blob, "HF89 context receipt pin: " + key)
        docs[key] = json.loads(raw)
        no_promotion(docs[key])
        require(docs[key]["original_assets_published"] is False, "HF89 payload boundary")
        counts = docs[key]["summary"]
        require(counts.get("official_closures", counts.get("new_official_closures")) == 0,
                "HF89 closure boundary")
    def source(key, pointer):
        file, blob = HF89_CONTEXT_PINS[key]
        return {"path": "evidence/asset-comparison/" + file, "git_blob": blob, "pointer": pointer}
    saved = {r["skill_id"]: r for r in special["rows"]}
    result = {}
    doc = docs["documentary"]
    pages = {p["id"]: (i, p) for i, p in enumerate(doc["pages"])}
    require(len(pages) == len(doc["pages"]) == 8, "HF89 documentary page count")
    for i, row in enumerate(doc["rows"]):
        sid = row["skill_id"]
        r = saved[sid]
        require(sid not in result and row["definition_sha256"] == r["definition_row_sha256"]
                and row["saved_option_sha256"] == r["option"]["sha256"]
                and row["callback"] == r["callback"]
                and row["configured_positions"] == [{"template_id": p["template_id"], "name": p["name"]}
                                                    for p in r["configured_positions"]],
                "HF89 documentary exact fingerprint join")
        result[sid] = {
            "documentary_context": {
                "source": source("documentary", ["rows", i]),
                "qualification": "UNDATED_PLAYER_REFERENCE_NOT_OFFICIAL_EFFECT",
                "record": row,
                "pages": [{"source": source("documentary", ["pages", pages[p][0]]),
                           "record": pages[p][1]} for p in row["pages"]],
            },
            "comparison_handlers": [],
        }
    require(set(result) == {625, 627, 631, 632, 635, 637, 638, 640}, "HF89 documentary skill IDs")
    sections = {"fox_pig": {625: "fox", 631: "pig", 635: "pig"},
                "bee_regret": {638: "bee", 640: "regret"}}
    for key, mapping in sections.items():
        d = docs[key]
        require(d["comparison"]["qualification"] == "LATER_COMPARISON_SOURCE_ONLY"
                and d["comparison"]["runtime_executed"] is False, "HF89 comparison boundary")
        require(len(d["rows"]) == len(mapping) and {r["skill_id"] for r in d["rows"]} == set(mapping),
                "HF89 handler skill IDs")
        for i, row in enumerate(d["rows"]):
            sid = row["skill_id"]
            r = saved[sid]
            require(row["definition_sha256"] == r["definition_row_sha256"]
                    and row["saved_option_sha256"] == r["option"]["sha256"]
                    and row["configured_templates"] == [p["template_id"] for p in r["configured_positions"]]
                    and row["prior_documentary_grade"] == result[sid]["documentary_context"]["record"]["grade"],
                    "HF89 handler exact fingerprint join")
            result[sid]["comparison_handlers"].append({
                "source": source(key, [mapping[sid]]),
                "join_source": source(key, ["rows", i]),
                "comparison_source": d["comparison"],
                "record": d[mapping[sid]],
            })
    timer = docs["pig_timer"]
    require(timer["prior"]["path"] == source("fox_pig", [])["path"]
            and timer["prior"]["blob"] == HF89_CONTEXT_PINS["fox_pig"][1]
            and timer["comparison"]["commit"] == docs["fox_pig"]["comparison"]["commit"]
            and timer["comparison"]["qualification"] == "LATER_COMPARISON_SOURCE_ONLY"
            and timer["comparison"]["runtime_executed"] is False,
            "HF89 timer parent and comparison join")
    for sid in (631, 635):
        result[sid]["comparison_handlers"].append({
            "source": source("pig_timer", ["timer"]),
            "antidote_source": source("pig_timer", ["antidote"]),
            "comparison_source": timer["comparison"],
            "record": timer["timer"],
            "antidote": timer["antidote"],
        })
    require(sum(len(saved[sid]["configured_positions"]) for sid in result) == 12
            and sum(bool(r["comparison_handlers"]) for r in result.values()) == 5,
            "HF89 non-additive coverage")
    return result


def saved_skill_options(read=read_local, name=None, template=None, skill=None):
    """Join only exact saved-specimen fingerprints, never historical deployments."""
    pins = {
        "special": ("MIXED25-special-skill-option-projection.json", "b2b0b462d60fb45ec73859b1e341727f9e3790d9"),
        "compound": ("MIXED25-compound-skill-option-projection.json", "9ac5c1bba4ddbe093ebb6bc0e8b44ad3573e1bb4"),
        "magic": ("MIXED25-combined-magic-reference-links.json", "db9bf788e1867f4006df95aef810a66977f23ac4"),
    }
    docs = {}
    for key, (file, blob) in pins.items():
        raw = read("evidence/asset-comparison/" + file)
        require(git_blob(raw) == blob, "saved skill receipt pin: " + key)
        docs[key] = json.loads(raw)
        no_promotion(docs[key])
    def source(key, pointer):
        file, blob = pins[key]
        return {"path": "evidence/asset-comparison/" + file, "git_blob": blob, "pointer": pointer}
    special, compound, magic = (docs[k] for k in ("special", "compound", "magic"))
    research_context = hf89_saved_skill_context(special, read)
    require(special["original_payload_published"] is False
            and compound["raw_options_published"] is False
            and special["same_deployment_verified"] is False
            and compound["prior_blob"] == pins["special"][1]
            and magic["compound"]["git_blob"] == pins["compound"][1]
            and all(d["summary"]["official_closures"] == 0 for d in docs.values()),
            "saved skill source boundaries")
    require(special["pins"]["research/pets/PET-HIGH-FIRST-15-TW75-MASTER-FIELD-CATALOG-R1.json"] == MASTER,
            "saved skill master reference")
    require(special["members"] == compound["members"]
            and special["members"][0]["sha256"] == magic["source_hashes"]["petskill"],
            "same saved member fingerprints")
    by_id = {r["skill_id"]: (i, r) for i, r in enumerate(compound["rows"])}
    links = {r["skill_id"]: (i, r) for i, r in enumerate(magic["links"])}
    defs = {r["id"]: (i, r) for i, r in enumerate(magic["definitions"])}
    require(len(special["rows"]) == 19 and len(by_id) == len(compound["rows"]) == 14
            and set(links) == {627, 632, 637}
            and len(defs) == len(magic["definitions"]) == 8,
            "saved skill evidence counts")
    output = []
    seen = set()
    for i, row in enumerate(special["rows"]):
        sid = row["skill_id"]
        positions = row["configured_positions"]
        for pos in positions:
            k = (pos["position"], pos["slot_index"])
            require(k not in seen and 0 <= pos["position"] < 467
                    and re.fullmatch("[0-9a-f]{64}", pos["template_sha256"]), "saved slot fingerprint")
            seen.add(k)
        detail = None
        if sid in by_id:
            j, extra = by_id[sid]
            require(extra["definition_row_sha256"] == row["definition_row_sha256"]
                    and extra["configured_positions"] == positions
                    and extra["callback"] == row["callback"]
                    and extra["projection"]["option_sha256"] == row["option"]["sha256"],
                    "compound exact saved skill join")
            detail = {"source": source("compound", ["rows", j]), "projection": extra["projection"]}
        magic_detail = None
        if sid in links:
            j, link = links[sid]
            require(detail is not None and link["configured_positions"] == positions
                    and link["option_sha256"] == row["option"]["sha256"]
                    and link["magic_ids"] == detail["projection"]["combined"]["candidate_spell_ids"],
                    "combined magic exact saved skill join")
            magic_detail = {"source": source("magic", ["links", j]), "definitions": [
                {"source": source("magic", ["definitions", defs[mid][0]]), "record": defs[mid][1]}
                for mid in link["magic_ids"]]}
        selected = [p for p in positions if (name is None or p["name"] == name)
                    and (template is None or p["template_id"] == template)]
        if selected and (skill is None or skill == sid):
            output.append({"skill_id": sid, "source": source("special", ["rows", i]),
                           "definition_row_sha256": row["definition_row_sha256"],
                           "callback": row["callback"], "numeric_fields": row["numeric_fields"],
                           "option": row["option"], "matching_configured_positions": selected,
                           "compound": detail, "combined_magic": magic_detail,
                           "research_context": research_context.get(sid),
                           "qualification": "SAVED_MIXED25_SPECIMEN_NOT_OFFICIAL_DEPLOYMENT",
                           "official_birth_skill_verified": False, "official_runtime_verified": False})
    require(len(seen) == 37 and set(by_id) <= {r["skill_id"] for r in special["rows"]}
            and sum(len(r["configured_positions"]) for r in compound["rows"]) == 28
            and sum(len(r["configured_positions"]) for r in magic["links"]) == 5
            and sum(len(r["conditional_status_matrix"]) for r in magic["definitions"]) == 42,
            "nested evidence is not additive")
    return {"scope": "SAVED_CONFIGURATION_ONLY", "official_closures": 0,
            "new_pet_records": 0, "results": output}


def verify_saved_skill_options():
    all_rows = saved_skill_options()["results"]
    require(len(all_rows) == 19 and sum(len(r["matching_configured_positions"]) for r in all_rows) == 37,
            "saved skill result counts")
    tasufu, = saved_skill_options(name="塔斯夫", template=810, skill=210)["results"]
    require(tasufu["matching_configured_positions"][0]["template_id"] == 810
            and tasufu["compound"]["projection"]["marker_values"]["attack_pct"] == -30,
            "exact named saved configuration")
    require(not saved_skill_options(name="塔斯夫", template=1036)["results"],
            "filters must match the same position")
    lendi, = saved_skill_options(name="倫迪")["results"]
    require(len(lendi["combined_magic"]["definitions"]) == 6
            and not saved_skill_options(name="伦迪")["results"], "magic definitions and exact printed name")
    contexts = [r for r in all_rows if r["research_context"] is not None]
    require(len(contexts) == 8 and sum(len(r["matching_configured_positions"]) for r in contexts) == 12,
            "HF89 documentary coverage is non-additive")
    require(sum(bool(r["research_context"]["comparison_handlers"]) for r in contexts) == 5,
            "HF89 handler coverage")
    for sid in (631, 635):
        pig, = saved_skill_options(skill=sid)["results"]
        require(len(pig["research_context"]["comparison_handlers"]) == 2
                and pig["research_context"]["comparison_handlers"][1]["record"]["in_battle_expired_counter"] == 0,
                "exact pig timer join")
    bee, = saved_skill_options(template=1178, skill=638)["results"]
    require(bee["research_context"]["comparison_handlers"][0]["record"]["status_field"]["matched_label"] == "麻"
            and len(bee["matching_configured_positions"]) == 1
            and not saved_skill_options(template=1178, skill=640)["results"],
            "bee filter and handler identity")
    require(not tasufu["research_context"] and lendi["research_context"]["comparison_handlers"] == [],
            "do not transfer unrelated handlers")
    print("PET_SAVED_SKILL_OPTIONS_PASS 19 skills; 37 configured slots; 14 projections; 8 documentary contexts; 5 handler contexts; official closures=0")



NATIVE_IDENTITY_CONFLICT_RECEIPT = ("evidence/asset-comparison/R124-native-identity-conflict-query-r1.json", "049e9c05323cb8d50cd0afc2343f6d277e8e5d4d")


def native_identity_conflicts(name=None, template=None):
    path, expected = NATIVE_IDENTITY_CONFLICT_RECEIPT
    raw = read_local(path)
    require(git_blob(raw) == expected, "native conflict receipt fingerprint")
    obj = json.loads(raw)
    require(obj["schema"] == "stoneage.pet.r124_native_identity_conflict_query.r1"
            and obj["original_assets_published"] is False
            and obj["summary"]["official_closures"] == 0, "native conflict boundary")
    positions = {(r["program"], r["slot"]): r for r in obj["compiled_positions"]}
    masters = {r["template_id"]: r for r in obj["master_candidates"]}
    rows = obj["conflict_positions"]
    require(len(positions) == 14 and len(masters) == 4 and len(rows) == 6
            and len({r["key"] for r in rows}) == 6, "native conflict counts")
    for r in rows:
        c = positions[(r["program"], r["slot"])]
        m = masters[r["conflicting_template_id"]]
        require(r["compiled_row_sha256"] == c["original_row_sha256"]
                and r["compiled_name"] == c["original_name_cp950"]
                and r["portrait_alias"] == c["source_portrait_alias"]
                and r["conflicting_template_sha256"] == m["row_sha256"]
                and r["conflicting_template_name"] == m["name"]
                and r["graphic"] == m["graphic"]
                and r["compiled_name"] != m["name"]
                and r["transfer_template_fields"] is False
                and r["official_identity_verified"] is False, "native conflict join")
    selected = [r for r in rows if (name is None or name in
                (r["compiled_name"], r["conflicting_template_name"]))
                and (template is None or template == r["conflicting_template_id"])]
    return {"scope": "SOURCE_LOCAL_CONFLICTS_NOT_OFFICIAL_IDENTITIES",
            "receipt": {"path": path, "git_blob": expected},
            "official_closures": 0, "field_transfers": 0,
            "results": selected,
            "candidate_fields": [masters[i] for i in sorted({r["conflicting_template_id"] for r in selected})]}


def verify_native_identity_conflicts():
    require(len(native_identity_conflicts()["results"]) == 6
            and len(native_identity_conflicts(name="艾比斯", template=995)["results"]) == 3
            and len(native_identity_conflicts(name="奧斯卡", template=1177)["results"]) == 3
            and not native_identity_conflicts(name="艾比斯", template=1177)["results"]
            and not native_identity_conflicts(template=121)["results"],
            "native conflict query scope")
    print("PET_NATIVE_IDENTITY_CONFLICT_PASS 6 source positions; 0 field transfers; official closures=0")



REVERSE_TEMPLATE_COVERAGE_RECEIPT = ("evidence/asset-comparison/R124-reverse-template-coverage-r1.json", "2a7deac1cdd523a5da85ae33f2a703c3dab6fd3d")


REVERSE_ROLE_COHORT_RECEIPT = ("evidence/asset-comparison/R124-reverse-role-cohort-r1.json", "bd3913fdcf65fa775a0970bb142ddd5d06d51f29")


def reverse_role_cohort(reverse_rows):
    path, expected = REVERSE_ROLE_COHORT_RECEIPT
    raw = read_local(path)
    require(git_blob(raw) == expected, "reverse role cohort fingerprint")
    obj = json.loads(raw)
    roles = obj["rows"]
    require(obj["schema"] == "stoneage.pet.r124_reverse_role_cohort.r1"
            and not obj["original_assets_published"] and not obj["original_runtime_executed"]
            and obj["summary"]["official_identity_closures"] == 0
            and obj["summary"]["official_acquisition_closures"] == 0
            and obj["summary"]["reverse_gap_remaining"] == 42, "role evidence boundary")
    by_id = {r["template_id"]: r for r in reverse_rows}
    require([r["target"]["template_id"] for r in roles] == [97, 716, 161, 162, 163, 164], "role ids")
    visual_keys = set()
    deliveries = []
    for role in roles:
        t, o = role["target"], role["ordinary"]
        baseline = by_id[t["template_id"]]
        require(baseline["reverse_gap"] and role["reverse_gap"]
                and not role["official_identity_verified"] and not role["official_acquisition_verified"]
                and not role["field_transfer_allowed"]
                and t["row_sha256"] == baseline["row_sha256"]
                and t["graphic"] == o["graphic"] == baseline["graphic"]
                and t["name"] != o["name"] and t["row_sha256"] != o["row_sha256"]
                and t["positive_route_count"] == baseline["positive_route_count"], "distinct role")
        require(len(role["visual"]) == 4 and all(x["name"] == o["name"] and t["graphic"] in x["graphics"] for x in role["visual"]), "other-name reference only")
        visual_keys.update(x["key"] for x in role["visual"])
        if "delivery" in role:
            d = role["delivery"]
            require(role["role"] == "SAVED_SCRIPT_DELIVERY_VARIANT"
                    and o["template_id"] == t["template_id"] + 30
                    and d["instance"]["instance_id"] == t["template_id"] + 2320
                    and d["instance"]["level"] == [1, 1] and d["instance"]["pet_flag"] == 1
                    and len(d["lines"]) == 3 and len({x["line"] for x in d["lines"]}) == 3
                    and not d["runtime_executed"] and d["alternate_base_match"] == "ABSENT"
                    and all(x["positive_routes"] == 0 for x in d["group_variants"])
                    and t["positive_route_count"] == 0, "saved delivery only")
            a, b = t["conditional_panel"][0], o["conditional_panel"][0]
            lo, hi = max(a[0], b[0]), min(a[1], b[1])
            require(role["hp_overlap"] == ([lo, hi] if lo <= hi else None), "inclusive HP overlap")
            deliveries.append(role)
        else:
            e = role["encounter"]
            require(len(e["routes"]) == t["positive_route_count"], "route count")
            if t["template_id"] == 716:
                require(role["role"] == "SAVED_LEVEL1_ENCOUNTER_VARIANT"
                        and len(e["instances"]) == 1 and e["instances"][0]["id"] == 1476
                        and e["instances"][0]["level"] == [1, 1]
                        and len(e["routes"]) == 2
                        and all(x[4] == 1476 and x[5] > 0 and x[6] > 0 for x in e["routes"])
                        and {x["floor"] for x in e["areas"]} == {11304, 11305}, "saved encounter only")
            else:
                require(role["role"] == "SAME_GRAPHIC_DISTINCT_NAMED_TEMPLATE_NO_POSITIVE_ROUTE"
                        and not e["routes"] and not e["instances"], "no positive route in pinned scope")
    require(len(deliveries) == 4 and len(visual_keys) == 20
            and sum(len(r["visual"]) for r in roles) == 24
            and sum(r["hp_overlap"] is None for r in deliveries) == 3
            and [r["target"]["template_id"] for r in deliveries if r["hp_overlap"] == [30, 30]] == [163]
            and obj["correction"]["corrected_starter_hp_disjoint"] == 3
            and obj["correction"]["prior_starter_hp_disjoint"] == 4, "cohort correction")
    return roles, obj["correction"]


REVERSE_NAME_GRAPHIC_COHORT_RECEIPT = ("evidence/asset-comparison/R124-reverse-name-graphic-cohort-r1.json", "ae5db494f11083f07aa90402b3bf067ad6c17e76")


def reverse_name_graphic_cohort(reverse_rows):
    path, expected = REVERSE_NAME_GRAPHIC_COHORT_RECEIPT
    raw = read_local(path)
    require(git_blob(raw) == expected, "reverse name graphic cohort fingerprint")
    obj = json.loads(raw)
    rows = obj["rows"]
    require(obj["schema"] == "stoneage.pet.r124_reverse_name_graphic_cohort.r1"
            and not obj["original_assets_published"] and not obj["original_runtime_executed"]
            and obj["summary"]["official_identity_closures"] == 0
            and obj["summary"]["official_acquisition_closures"] == 0
            and obj["summary"]["reverse_gap_remaining"] == 42, "name graphic boundary")
    by_id = {r["template_id"]: r for r in reverse_rows}
    require(len(rows) == 15 and {r["template_id"] for r in rows} ==
            {r["template_id"] for r in reverse_rows if r["prior_gap_class"] == "NAME_AND_GRAPHIC_DISAGREE"}, "exact conflict cohort")
    require(Counter(r["observed_delta"] for r in rows) == {1: 10, -1: 4, 64: 1}, "local deltas only")
    for r in rows:
        b = by_id[r["template_id"]]
        require(b["reverse_gap"] and r["reverse_gap"] and not r["official_identity_verified"]
                and not r["official_acquisition_verified"] and not r["field_transfer_allowed"]
                and r["row_sha256"] == b["row_sha256"] and r["graphic"] == b["graphic"]
                and r["name"] == b["name"] and r["selected_table_grade"] == b["selected_table_grade"]
                and r["observed_native_same_name_graphic"] - r["graphic"] == r["observed_delta"], "no field transfer")
        same, other = r["tw85_same_name"], r["tw85_other_name_same_graphic"]
        require(same and other and all(x["name"] == r["name"] and r["graphic"] not in x["graphics"]
                    and r["observed_native_same_name_graphic"] in x["graphics"] for x in same)
                and all(x["name"] != r["name"] and r["graphic"] in x["graphics"] for x in other), "distinct TW85 references")
        native = r["tw85_native_same_name_route"]
        require(native["graphic"] == r["observed_native_same_name_graphic"], "native route scope")
        for x in same:
            program, slot = x["key"].split(":")
            n, = [z for z in native["programs"] if z["program"] == program]
            require(n["status"] == "SOURCE_LOCAL_NAMED_ROUTE" and n["slot"] == int(slot)
                    and n["name"] == x["name"] and n["alias"] == x["alias"]
                    and n["row_sha256"] == x["row_sha256"], "native named row")
        target_native = r["tw85_native_target_graphic_route"]
        if target_native is None:
            require(r["template_id"] == 335, "explicit native route absence")
        else:
            require(target_native["graphic"] == r["graphic"], "other native graphic")
            for x in other:
                program, slot = x["key"].split(":")
                n, = [z for z in target_native["programs"] if z["program"] == program]
                require(n["slot"] == int(slot) and n["name"] == x["name"]
                        and n["alias"] == x["alias"] and n["row_sha256"] == x["row_sha256"], "other named route")
        cn, wrong = r["cn85_same_label_alias_candidates"], r["cn85_same_numeric_tw85_slot_counterexamples"]
        slot = int(same[0]["key"].split(":")[1])
        require(len(cn) == len(wrong) == 2 and all(x["slot"] == slot - 57
                    and x["label"] == r["cn85_label_conversion"] and x["alias"] == same[0]["alias"]
                    and not x["native_selector_proven"] for x in cn)
                and all(x["slot"] == slot and x["label"] != r["cn85_label_conversion"]
                    and x["alias"] != same[0]["alias"] for x in wrong), "CN85 separate slot namespace")
    require(sum(len(r["tw85_same_name"]) for r in rows) == 46
            and sum(len(r["tw85_other_name_same_graphic"]) for r in rows) == 46
            and {x["template_id"] for x in rows if x["observed_delta"] == 64} == {335}
            and {x["template_id"] for x in rows if x["observed_delta"] == -1} == {1184, 1185, 1186, 1187},
            "conflict cohort totals")
    return rows


REVERSE_REMAINING_ROLE_RECEIPT = ("evidence/asset-comparison/R124-reverse-remaining-role-cohort-r1.json", "3ffbba61be5f3f30a998c2f93b25c25413705436")


def reverse_remaining_role_cohort(reverse_rows, prior_roles, prior_conflicts):
    path, expected = REVERSE_REMAINING_ROLE_RECEIPT
    raw = read_local(path)
    require(git_blob(raw) == expected, "remaining reverse role fingerprint")
    obj = json.loads(raw)
    rows = obj["rows"]
    require(obj["schema"] == "stoneage.pet.r124_reverse_remaining_role_cohort.r1"
            and not obj["original_assets_published"] and not obj["original_runtime_executed"]
            and obj["summary"]["official_identity_closures"] == 0
            and obj["summary"]["official_acquisition_closures"] == 0
            and obj["summary"]["reverse_gap_remaining"] == 42, "remaining role boundary")
    by_id = {r["template_id"]: r for r in reverse_rows}
    prior = {r["target"]["template_id"] for r in prior_roles} | {r["template_id"] for r in prior_conflicts}
    ids = {r["template_id"] for r in rows}
    require(len(rows) == len(ids) == 21 and len(prior) == 21 and not ids & prior
            and ids | prior == {r["template_id"] for r in reverse_rows if r["reverse_gap"]}, "exhaustive disjoint role partition")
    require(Counter(r["prior_gap_class"] for r in rows) == {"OTHER_NAME_GRAPHIC_ONLY": 15, "NO_CLIENT_NAME_OR_GRAPHIC": 6}
            and Counter(r["role"] for r in rows) == obj["summary"]["role_counts"], "remaining role counts")
    for r in rows:
        b = by_id[r["template_id"]]
        require(r["reverse_gap"] and b["reverse_gap"] and not r["official_identity_verified"]
                and not r["official_acquisition_verified"] and not r["permanent_pet_status_verified"]
                and not r["field_transfer_allowed"]
                and all(r[k] == b[k] for k in ("name", "graphic", "row_sha256", "selected_table_grade", "prior_gap_class")),
                "source-local template boundary")
        vis = r["tw85_other_name_same_graphic"]
        require(len(vis) == (4 if r["prior_gap_class"] == "OTHER_NAME_GRAPHIC_ONLY" else 0)
                and all(x["name"] != r["name"] and r["graphic"] in x["graphics"] for x in vis), "other-name graphic only")
        e = r["encounter"]
        require(len(e["routes"]) == b["positive_route_count"]
                and all(x[5] > 0 and x[6] > 0 and any(i["id"] == x[4] and i["template_id"] == r["template_id"] for i in e["instances"])
                        and any(a["id"] == x[0] for a in e["areas"]) for x in e["routes"]), "positive saved encounter join")
        reward = r["reward"]
        require((reward is None and b["saved_reward_instance_id"] is None)
                or (reward is not None and reward["award_instance_id"] == b["saved_reward_instance_id"]
                    and reward["template_row_fields_sha256"] == r["row_sha256"] and reward["script_refs"]
                    and reward["instance_level"] is None and reward["instance_pet_flag"] is None
                    and not reward["actual_awards_verified"]), "saved reward reference not runtime")
        if r["role"] in ("TEMPORARY_TASK_CANDIDATE", "EGG_INTERMEDIATE_CANDIDATE"):
            require(r["documentary_reference"] and r["documentary_reference"]["reopen_on"]
                    and not e["routes"] and reward is None, "temporary or egg scope only")
    guardians = [r for r in rows if r["role"] == "SAVED_GUARDIAN_ENCOUNTER"]
    require({r["template_id"] for r in guardians} == {693, 694, 695, 696}
            and all(len(r["encounter"]["routes"]) == 4
                    and {a["floor"] for a in r["encounter"]["areas"]} == {32004, 32006, 32008, 32012}
                    and all(i["level"] == [50, 50] for i in r["encounter"]["instances"]) for r in guardians),
            "guardian configured encounters only")
    require(sum(len(r["encounter"]["routes"]) for r in rows) == 23
            and sum(bool(r["encounter"]["routes"]) for r in rows) == 8
            and {r["reward"]["award_instance_id"] for r in rows if r["reward"]} == {1479, 1481, 1482, 1483}
            and sum(len(r["tw85_other_name_same_graphic"]) for r in rows) == 60
            and {r["template_id"] for r in rows if r["name"] == "古瓜"} == {913, 914},
            "remaining role totals and distinct same-name templates")
    return rows


def reverse_template_coverage(name=None, template=None, gaps_only=False):
    path, expected = REVERSE_TEMPLATE_COVERAGE_RECEIPT
    raw = read_local(path)
    require(git_blob(raw) == expected, "reverse coverage receipt fingerprint")
    obj = json.loads(raw)
    rows = obj["rows"]
    require(obj["schema"] == "stoneage.pet.r124_reverse_template_coverage.r1"
            and obj["original_assets_published"] is False
            and obj["summary"]["official_identity_closures"] == 0,
            "reverse coverage boundary")
    require(len(rows) == len({r["template_id"] for r in rows}) == 467
            and [r["position"] for r in rows] == list(range(467)),
            "reverse coverage unique positions")
    require(all(re.fullmatch(r"[0-9a-f]{64}", r["row_sha256"])
                and not r["official_identity_verified"] and not r["official_fields_verified"]
                and (r["tw85_grade"] == "EXACT_NAME_GRAPHIC_UNIQUE_ALIAS") ==
                    (bool(r["tw85_exact_positions"]) and len(r["tw85_aliases"]) == 1)
                and r["reverse_gap"] == (r["reference_grade"] == "UNLINKED_IN_R101_BASELINE")
                for r in rows), "reverse row boundary")
    require(Counter(r["tw85_grade"] for r in rows) == obj["summary"]["tw85_grade"]
            and Counter(r["reference_grade"] for r in rows) == obj["summary"]["reference_grade"]
            and Counter(r["prior_gap_class"] for r in rows if r["reverse_gap"]) ==
                obj["summary"]["reverse_gap_classes"]
            and Counter(r["selected_table_grade"] for r in rows) ==
                obj["summary"]["selected_table_grade"], "reverse coverage counts")
    bridge = obj["bridge_767"]
    row, = [r for r in rows if r["template_id"] == 767]
    require(bridge["template"] == row and not row["reverse_gap"]
            and row["tw85_grade"] == "NO_EXACT_NAME"
            and bridge["dated_catalogue"]["refs"][0]["cn50_row_sha256"] ==
                bridge["cn50"]["exe_row_sha256"]
            and bridge["cn85_resource_reference"]["face_map_number_candidates"][0]["rd_sha256"] ==
                bridge["cn50"]["portrait_lookup_rd_sha256"]
            and not bridge["cn85_resource_reference"]["native_selector_proven"],
            "cross-source bridge is reference only")
    selected = [r for r in rows if (name is None or r["name"] == name)
                and (template is None or r["template_id"] == template)
                and (not gaps_only or r["reverse_gap"])]
    roles, correction = reverse_role_cohort(rows)
    selected_ids = {r["template_id"] for r in selected}
    conflicts = reverse_name_graphic_cohort(rows)
    remaining_roles = reverse_remaining_role_cohort(rows, roles, conflicts)
    return {"scope": obj["scope"], "receipt": {"path": path, "git_blob": expected},
            "summary": obj["summary"], "results": selected,
            "role_evidence": [r for r in roles if r["target"]["template_id"] in selected_ids],
            "role_correction": correction if 163 in selected_ids else None,
            "name_graphic_evidence": [r for r in conflicts if r["template_id"] in selected_ids],
            "remaining_role_evidence": [r for r in remaining_roles if r["template_id"] in selected_ids],
            "bridge_767": bridge if any(r["template_id"] == 767 for r in selected) else None}


def verify_reverse_template_coverage():
    require(len(reverse_template_coverage()["results"]) == 467
            and len(reverse_template_coverage(gaps_only=True)["results"]) == 42
            and len(reverse_template_coverage(template=767)["results"]) == 1
            and not reverse_template_coverage(template=767, gaps_only=True)["results"]
            and not reverse_template_coverage(name="艾柏瑞", template=767)["results"],
            "reverse coverage filter")
    require(len(reverse_template_coverage(gaps_only=True)["role_evidence"]) == 6
            and reverse_template_coverage(template=163)["role_evidence"][0]["hp_overlap"] == [30, 30]
            and not reverse_template_coverage(template=191)["role_evidence"]
            and not reverse_template_coverage(template=163, name="格魯西斯")["role_evidence"], "role query filters")
    require(len(reverse_template_coverage(gaps_only=True)["name_graphic_evidence"]) == 15
            and reverse_template_coverage(template=335)["name_graphic_evidence"][0]["observed_delta"] == 64
            and reverse_template_coverage(template=1187)["name_graphic_evidence"][0]["observed_delta"] == -1
            and not reverse_template_coverage(template=1060)["name_graphic_evidence"]
            and not reverse_template_coverage(template=1182, name="懷沃夫")["name_graphic_evidence"], "name graphic query filters")
    require(len(reverse_template_coverage(gaps_only=True)["remaining_role_evidence"]) == 21
            and len(reverse_template_coverage(name="古瓜")["remaining_role_evidence"]) == 2
            and reverse_template_coverage(template=718)["remaining_role_evidence"][0]["reward"]["award_instance_id"] == 1479
            and not reverse_template_coverage(template=693, name="多洛布斯")["remaining_role_evidence"]
            and not reverse_template_coverage(template=193)["remaining_role_evidence"], "remaining role query filters")
    print("PET_REVERSE_COVERAGE_PASS 467 templates; 424 TW85 exact; 1 CN50 compatible; 42 reverse gaps; official closures=0")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--verify",action="store_true")
    mode=p.add_mutually_exclusive_group()
    mode.add_argument("--reverse-template-coverage",action="store_true",help="query the replayed 467 template reference coverage")
    mode.add_argument("--native-identity-conflicts",action="store_true",help="query exact source-local name/graphic conflicts")
    mode.add_argument("--saved-skill-options",action="store_true",help="query preserved mixed25 skill options by exact name, template or skill")
    mode.add_argument("--native-client-schema",action="store_true",help="query authenticated CN85/CN25 client class labels and auxiliary table contracts")
    mode.add_argument("--kr-noel",action="store_true",help="query separate Korean calculator references")
    mode.add_argument("--period-numeric",action="store_true",help="query separately qualified historic numeric evidence")
    p.add_argument("--kind",choices=("REPORTED_RANGE","REPORTED_TRAJECTORY","REPORTED_PANEL","REPORTED_BENCHMARK","REPORTED_REBIRTH","REPORTED_REBIRTH_ENDPOINT","REPORTED_PARTIAL_PANEL","REPORTED_RIDING","REPORTED_WILD_CAPTURE","REPORTED_GROWTH_CONTEXT","OPERATOR_PROMO_PANEL","OPERATOR_FAMILY_CONTEXT","OPERATOR_EVENT_CONTEXT","OPERATOR_PET_SKILL_CONTEXT","OPERATOR_VIP_SHOP_LISTING","REPORTED_REBIRTH_TRAJECTORY","REPORTED_REBIRTH_GROWTH_PAIR","REPORTED_LATE_PET_TRAJECTORY","PLAYER_CATALOGUE_FAMILY_CONTEXT","REPORTED_EVENT_CONTEXT","REPORTED_EVOLUTION_PANEL","REPORTED_ENHANCEMENT_ROUTE","REPORTED_ENHANCED_TRAJECTORY","REPORTED_HISTORIC_REWARD_ROLE","REPORTED_LEVEL1_ACQUISITION_SAMPLE","REPORTED_SKILL_ROUTE_ROLE","REPORTED_QUEST_REWARD","REPORTED_MARINE_REFERENCE","REPORTED_MARINE_PARTIAL_BIRTH","REPORTED_FIRST_PERSON_GROWTH","REPORTED_PERIOD_GROWTH_REFERENCE","REPORTED_PERIOD_GROWTH_AGGREGATE","REPORTED_PERIOD_UNCONTROLLED_CONTEXT","INDEXED_GROWTH_ENDPOINT_LEAD","INDEXED_ACQUISITION_GROWTH_LEAD","INDEXED_ZERO_REBIRTH_PANEL","MARE_PERIOD_EVIDENCE","KIRIN_PERIOD_EVIDENCE","BEETLE_PERIOD_EVIDENCE","ICE_DRAGON_PAIRED_ENDPOINT","GOLD_TYRANNO_PERIOD_GROWTH","DOUBLE_WOLF_CAPTURE_CONTEXT","BOVINE_CROCODILE_PERIOD_GROWTH","YAQIER_ZERO_REBIRTH_CONTEXT","HUMAN_DRAGON_EVOLUTION_TRAJECTORY","OPERATOR_CHICKEN_REWARD_CONTEXT"),help="period-numeric evidence kind")
    p.add_argument("--gaps-only",action="store_true",help="only archived reverse gaps in coverage query")
    p.add_argument("--catalogue",type=int)
    p.add_argument("--template",type=int)
    p.add_argument("--name")
    p.add_argument("--skill",type=int)
    args = p.parse_args()
    require(args.kind is None or args.period_numeric, "--kind requires --period-numeric")
    require(not args.gaps_only or args.reverse_template_coverage, "--gaps-only requires --reverse-template-coverage")
    if args.reverse_template_coverage:
        require(args.catalogue is None and args.skill is None and args.kind is None, "reverse coverage accepts name/template only")
        if args.verify:
            verify_reverse_template_coverage()
        else:
            print(json.dumps(reverse_template_coverage(name=args.name, template=args.template, gaps_only=args.gaps_only), ensure_ascii=False, indent=2))
        return
    if args.native_identity_conflicts:
        require(args.catalogue is None and args.skill is None and args.kind is None, "native identity query accepts name/template only")
        if args.verify:
            verify_native_identity_conflicts()
        else:
            print(json.dumps(native_identity_conflicts(name=args.name, template=args.template), ensure_ascii=False, indent=2))
        return
    if args.saved_skill_options:
        require(args.catalogue is None and args.kind is None, "saved skill query does not join catalogue keys")
        if args.verify:
            verify_saved_skill_options()
        else:
            print(json.dumps(saved_skill_options(name=args.name, template=args.template, skill=args.skill),
                             ensure_ascii=False, indent=2))
        return
    if args.native_client_schema:
        require(all(v is None for v in (args.catalogue, args.template, args.name, args.skill, args.kind)),
                "native client contracts do not accept per-pet filters")
        result = native_client_schema()
        if args.verify:
            print("PET_NATIVE_CLIENT_SCHEMA_PASS 7 labels; 2 layouts; 3 auxiliary tables; official closures=0")
        else:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        return
    if args.period_numeric:
        require(args.catalogue is None and args.skill is None, "period evidence does not join catalogue or skill keys")
        rows=period_numeric_rows()
        recent=recent_period_context()
        if args.verify:
            verify_period_numeric(rows)
            verify_recent_period_context(recent)
        else:
            hits=select_period_numeric(rows+recent,args.name,args.template,args.kind)
            print(json.dumps({"official_closures":0,"official_species_count":None,"results":hits},ensure_ascii=False,indent=2))
        return
    if args.kr_noel:
        require(args.catalogue is None and args.template is None and args.skill is None,
                "KR evidence does not join TW catalogue or template keys")
        rows = noel_rows()
        if args.verify:
            verify_noel(rows)
        else:
            hits = [r for r in rows if args.name is None or r["source_name"] == args.name]
            observations = [r for r in noel_observations() if args.name is None or r["source_name"] == args.name]
            print(json.dumps({"official_closures":0,"results":hits,"reported_observations":observations},ensure_ascii=False,indent=2))
        return
    rows = build()
    if args.verify:
        verify(rows)
        verify_noel(noel_rows())
        verify_period_numeric(period_numeric_rows())
        verify_recent_period_context(recent_period_context())
        verify_saved_skill_options()
        verify_native_identity_conflicts()
        verify_reverse_template_coverage()
        native_client_schema()
        print("PET_NATIVE_CLIENT_SCHEMA_PASS 7 labels; 2 layouts; 3 auxiliary tables; official closures=0")
    else:
        require(any(x is not None for x in (args.catalogue,args.template,args.name,args.skill)),
                "use a query filter or --verify")
        hits = select(rows,args.catalogue,args.template,args.name,args.skill)
        print(json.dumps({"summary":summary(rows),"results":hits},ensure_ascii=False,indent=2))

if __name__ == "__main__":
    main()
