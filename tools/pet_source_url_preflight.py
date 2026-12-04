"""Read-only URL preflight over tracked PET and optional historical Git evidence.

An exact URL hit is a prior reference, not proof that all fields were recovered.
No hit means only no matching URL in the declared Git paths, never a new species.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.parse import urlsplit, parse_qsl

ROOT = Path(__file__).resolve().parents[1]
ACTIVE = ("evidence", "research/pets", "docs/pets", "README.md")
HISTORIC = ("research/pets", "research/recovered", "docs/pets", "docs/continuity",
            "docs/specs", "README.md")
URL = re.compile(r"""https?://[^\s<>"'\\]+""", re.I)
SINA = re.compile(r"^/o/n/\d{4}-\d{2}-\d{2}/(\d+)\.shtml$", re.I)
LEGACY_17173 = re.compile(r"^/z/stoneage/content/\d{4}-\d{1,2}-\d{1,2}/n\d+_\d+\.html$")


def git(repo, *args, allow_empty=False):
    p = subprocess.run(["git", "-C", str(repo), *args], capture_output=True)
    if p.returncode == 1 and allow_empty:
        return b""
    if p.returncode:
        raise RuntimeError(p.stderr.decode("utf-8", "replace").strip()
                           or "git command failed: " + str(p.returncode))
    return p.stdout


def url_key(raw):
    p = urlsplit(raw.rstrip(".,;)]}，。；）】"))
    if p.scheme.lower() not in ("http", "https") or not p.hostname:
        raise ValueError("HTTP(S) URL required")
    # Ignore scheme and fragment only. Preserve path case and query semantics.
    host = p.netloc.lower()
    match = SINA.fullmatch(p.path) if host == "games.sina.com.cn" else None
    if match:
        # Sina's article ID and dated path identify this specific article.
        # Known article URL variants differ only by scheme/query/fragment.
        return ("sina-article", host, p.path)
    # Legacy 17173 StoneAge article path plus the known PC presentation flag.
    # Treat as a prior-reference lead, not proof that returned bytes are identical.
    # Other query strings, including unknown extra parameters, remain distinct.
    if host == "news.17173.com" and LEGACY_17173.fullmatch(p.path) and p.query in ("", "_platform=PC"):
        return ("17173-legacy-article", host, p.path)
    # Bahamut essence-area G2 pages: bsn and sn identify the article;
    # lorder and parent are navigation context, not a separate witness.
    # Unknown, repeated, empty, or nonnumeric parameters stay distinct.
    if host == "forum.gamer.com.tw" and p.path == "/G2.php":
        try:
            pairs = parse_qsl(p.query, keep_blank_values=True, strict_parsing=True)
        except ValueError:
            pairs = []
        params = dict(pairs)
        if (len(pairs) == len(params) and {"bsn", "sn"} <= params.keys()
                and params.keys() <= {"bsn", "sn", "lorder", "parent"}
                and all(re.fullmatch(r"[0-9]+", v) for v in params.values())):
            return ("bahamut-g2-article", host, p.path, params["bsn"], params["sn"])
    return ("url", host, p.path or "/", p.query)


def nested_strings(value, pointer=()):
    if isinstance(value, str):
        yield pointer, value
    elif isinstance(value, list):
        for i, row in enumerate(value):
            yield from nested_strings(row, (*pointer, i))
    elif isinstance(value, dict):
        for key, row in value.items():
            yield from nested_strings(row, (*pointer, key))


def matches(text, key):
    for m in URL.finditer(text):
        candidate = m.group().rstrip(".,;)]}，。；）】")
        try:
            if url_key(candidate) == key:
                yield candidate
        except ValueError:
            continue


def scan(repo, revision, roots, raw_url):
    repo = Path(repo).resolve()
    sha = git(repo, "rev-parse", "--verify", revision + "^{commit}").decode().strip()
    key = url_key(raw_url)
    # Search a stable literal (host for root URLs, otherwise the path).
    # This includes scheme variants and known query-string variants.
    needle = key[2] if len(key) > 2 and key[2] != "/" else key[1]
    found = git(repo, "grep", "-I", "-l", "-z", "-F", "-e", needle, sha, "--", *roots,
                allow_empty=True)
    paths = sorted({p.decode().split(":", 1)[1] for p in found.split(b"\0") if p})
    hits = []
    for path in paths:
        raw = git(repo, "show", sha + ":" + path)
        blob = git(repo, "rev-parse", sha + ":" + path).decode().strip()
        text = raw.decode("utf-8")
        if path.endswith(".json"):
            obj = json.loads(text)
            for pointer, value in nested_strings(obj):
                for url in sorted(set(matches(value, key))):
                    hits.append({"path": path, "blob": blob, "pointer": list(pointer),
                                 "url": url})
        else:
            for i, line in enumerate(text.splitlines(), 1):
                for url in sorted(set(matches(line, key))):
                    hits.append({"path": path, "blob": blob, "line": i, "url": url})
    return {"commit": sha, "scope": list(roots), "candidate_files": len(paths),
            "hits": hits, "status": "PRIOR_REFERENCE_FOUND" if hits else "NO_MATCH_IN_SCANNED_PATHS"}


def report(url, active, ref="HEAD", archive=None, archive_ref="HEAD"):
    result = {"requested_url": url, "normalized_key": list(url_key(url)),
              "active": scan(active, ref, ACTIVE, url),
              "historical": None, "automatic_new_source_authorization": False}
    if archive is not None:
        result["historical"] = scan(archive, archive_ref, HISTORIC, url)
    hit = bool(result["active"]["hits"] or (result["historical"] or {}).get("hits"))
    result["decision"] = ("REUSE_OR_INSPECT_EXISTING_POINTERS" if hit else
                          "UNRESOLVED_NO_MATCH_NOT_PROOF_OF_NOVELTY")
    return result



def term_scan(repo, revision, roots, terms):
    """Find committed files containing every literal term, with bounded pointer excerpts.

    Terms can occur in different fields. This is a candidate discovery aid, not
    a proof of shared event identity, independent source, or new field coverage.
    """
    repo = Path(repo).resolve()
    sha = git(repo, "rev-parse", "--verify", revision + "^{commit}").decode().strip()
    terms = list(dict.fromkeys(terms))
    if not terms or any(not t.strip() or "\n" in t or "\x00" in t for t in terms):
        raise ValueError("provide nonempty single-line literal terms")
    candidates = None
    for term in terms:
        raw = git(repo, "grep", "-I", "-l", "-z", "-F", "-e", term, sha, "--", *roots,
                  allow_empty=True)
        files = {p.decode().split(":", 1)[1] for p in raw.split(b"\0") if p}
        candidates = files if candidates is None else candidates & files
        if not candidates:
            break
    hits = []
    for path in sorted(candidates or ()):
        raw = git(repo, "show", sha + ":" + path).decode("utf-8")
        blob = git(repo, "rev-parse", sha + ":" + path).decode().strip()
        if path.endswith(".json"):
            # Numeric fields need string conversion, but retain exact JSON pointers.
            def values(value, pointer=()):
                if isinstance(value, dict):
                    for key, item in value.items():
                        yield from values(item, (*pointer, key))
                elif isinstance(value, list):
                    for i, item in enumerate(value):
                        yield from values(item, (*pointer, i))
                else:
                    yield {"pointer": list(pointer)}, str(value)
            locations = values(json.loads(raw))
        else:
            locations = (({"line": i}, line) for i, line in enumerate(raw.splitlines(), 1))
        matches_by_term = {t: {"count": 0, "locations": []} for t in terms}
        for locator, value in locations:
            for term, record in matches_by_term.items():
                if term in value:
                    record["count"] += 1
                    if len(record["locations"]) < 5:
                        pos = value.index(term)
                        record["locations"].append({**locator, "excerpt": value[max(0, pos-50):pos+len(term)+80]})
        # Raw Git hits may occur in JSON keys or formatting, so no automatic
        # event match is made even when every value match is present.
        hits.append({"path": path, "blob": blob, "terms": matches_by_term})
    return {"commit": sha, "scope": list(roots), "terms": terms, "candidate_files": len(hits), "hits": hits}


def term_report(terms, active, ref="HEAD", archive=None, archive_ref="HEAD"):
    result = {"active": term_scan(active, ref, ACTIVE, terms), "historical": None,
              "automatic_new_source_authorization": False}
    if archive is not None:
        result["historical"] = term_scan(archive, archive_ref, HISTORIC, terms)
    hit = bool(result["active"]["hits"] or (result["historical"] or {}).get("hits"))
    result["decision"] = ("INSPECT_EXISTING_EVENT_AND_FIELD_POINTERS" if hit else
                          "NO_LITERAL_CANDIDATE_NOT_PROOF_OF_NOVELTY")
    return result


def field_overlaps(repo=ROOT, ref="HEAD"):
    sha = git(repo, "rev-parse", "--verify", ref + "^{commit}").decode().strip()
    ledger_path = "evidence/source-screen/R124-kirin-beetle-field-overlap.json"
    ledger = json.loads(git(repo, "show", sha + ":" + ledger_path))
    assert ledger["original_assets_published"] is False
    docs = {}
    for label, pin in ledger["pins"].items():
        assert git(repo, "rev-parse", sha + ":" + pin["path"]).decode().strip() == pin["blob"]
        docs[label] = json.loads(git(repo, "show", sha + ":" + pin["path"]))
    def get(obj, pointer):
        for step in pointer:
            obj = obj[step]
        return obj
    seen, source_keys = set(), set()
    for overlap in ledger["overlaps"]:
        e, l = overlap["earlier"], overlap["later"]
        er, lr = get(docs[e["pin"]], e["pointer"]), get(docs[l["pin"]], l["pointer"])
        source = get(docs[e["pin"]], e["source_pointer"])
        assert lr["name"] in er.get("labels", [er.get("label")])
        assert url_key(source) == url_key(lr["url"])
        assert overlap["count_as_independent_source"] is False
        assert overlap["shared_fields"] and overlap["retained_delta"]
        key = (l["pin"], tuple(l["pointer"]))
        assert key not in seen
        seen.add(key)
        source_keys.add(url_key(source))
    assert len(seen) == ledger["summary"]["overlap_links"] == 5
    assert len(source_keys) == ledger["summary"]["normalized_shared_source_keys"] == 3
    assert ledger["summary"]["new_independent_sources"] == ledger["summary"]["official_closures"] == 0
    return ledger


def selftest():
    known = "https://games.sina.com.cn/o/n/2011-12-21/1614564323.shtml"
    other = "https://games.sina.com.cn/o/n/2011-12-21/1614564324.shtml"
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        git(repo, "init", "-q")
        git(repo, "config", "user.email", "fixture@example.invalid")
        git(repo, "config", "user.name", "Fixture")
        (repo / "evidence").mkdir()
        (repo / "research/pets").mkdir(parents=True)
        (repo / "evidence/receipt.json").write_text(json.dumps({"sources": [
            {"url": known.replace("https:", "http:") + "?from=wap#top"},
            {"url": other}], "event": {"name": "练宠达人", "level": 140}}, ensure_ascii=False), encoding="utf-8")
        (repo / "research/pets/old.md").write_text("[old](" + known + ")\n", encoding="utf-8")
        git(repo, "add", ".")
        git(repo, "commit", "-qm", "fixture")
        a = report(known, repo, archive=repo)
        assert a["decision"] == "REUSE_OR_INSPECT_EXISTING_POINTERS"
        assert len(a["active"]["hits"]) == 2
        assert a["active"]["hits"][0]["pointer"] == ["sources", 0, "url"]
        assert len(a["historical"]["hits"]) == 1
        assert len(report(other, repo)["active"]["hits"]) == 1
        assert report(known.replace("1614564323", "9999999999"), repo)["decision"] == "UNRESOLVED_NO_MATCH_NOT_PROOF_OF_NOVELTY"
        assert url_key("https://example.com/p?id=1") != url_key("https://example.com/p?id=2")
        # Untracked files and a changed worktree must not be mistaken for HEAD.
        (repo / "evidence/receipt.json").write_text("{}", encoding="utf-8")
        assert len(report(known, repo)["active"]["hits"]) == 2
        terms = term_report(["练宠达人", "140"], repo)
        match, = terms["active"]["hits"]
        assert match["path"] == "evidence/receipt.json"
        assert match["terms"]["140"]["locations"][0]["pointer"] == ["event", "level"]
        assert not terms["automatic_new_source_authorization"]
        assert not term_report(["练宠达人", "999999"], repo)["active"]["hits"]
    # Regression: both earlier omissions existed in the accepted base before PR265.
    old_base = "a46be95989698dff4f9eef3abedf9418f9871f72"
    training = term_report(["练宠达人", "140", "塔斯夫"], ROOT, ref=old_base)
    assert any(h["path"] == "evidence/source-screen/CN2011-2012-training-reward-context.json"
               for h in training["active"]["hits"])
    weekly = report("https://games.sina.com.cn/o/n/2012-01-04/1721569799.shtml", ROOT, ref=old_base)
    assert any(h["path"] == "evidence/source-screen/TW-catalogue-30-chicken-year.json"
               and h.get("pointer") == ["historical_context", 0, "url"] for h in weekly["active"]["hits"])
    legacy = "https://news.17173.com/z/stoneage/content/2004-1-26/n328_244682.html"
    assert url_key(legacy) == url_key(legacy + "?_platform=PC")
    assert url_key(legacy) != url_key(legacy + "?_platform=PC&id=2")
    assert url_key(legacy) != url_key(legacy.replace("244682","244683"))
    prior = report(legacy, ROOT)
    assert any(x["path"] == "evidence/source-screen/CN2002-2004-growth-range-comparison.json"
               and x.get("pointer") == ["sources", 2, "url"] for x in prior["active"]["hits"])
    actual = report(known, ROOT)
    assert any(x["path"] == "evidence/source-screen/CN2011-operator-promo-panels.json"
               and x.get("pointer") == ["sources", 0, "url"] for x in actual["active"]["hits"])
    assert any(x["path"] == "evidence/source-screen/CN85-2011-12-21-growth-adjustment-panels.json"
               for x in actual["active"]["hits"])
    kirin = "https://forum.gamer.com.tw/G2.php?bsn=1571&sn=2256"
    beetle = "https://forum.gamer.com.tw/G2.php?bsn=1571&sn=1338"
    later = "https://forum.gamer.com.tw/G2.php?bsn=1571&sn=4196"
    assert url_key(kirin) == url_key(kirin + "&lorder=15&parent=3410")
    assert url_key(kirin) == url_key("http://forum.gamer.com.tw/G2.php?sn=2256&parent=3410&bsn=1571#top")
    for variant in (kirin + "&other=1", kirin + "&sn=2256", kirin + "&parent=", kirin.replace("2256", "2257"), kirin.replace("1571", "1572")):
        assert url_key(variant) != url_key(kirin)
    assert url_key(kirin.replace("G2.php", "C.php")) != url_key(kirin)
    old = "evidence/source-screen/R124-TW2005-2016-skill-acquisition-context.json"
    targets = [
        (kirin, "evidence/source-screen/TW2004-CN2011-kirin-acquisition-context.json"),
        (beetle, "evidence/source-screen/TW2005-2016-beetle-period-fields.json"),
        (later, "evidence/source-screen/TW2005-2016-beetle-period-fields.json"),
    ]
    for source, later_receipt in targets:
        hit = report(source, ROOT)
        paths = {x["path"] for x in hit["active"]["hits"]}
        assert {old, later_receipt} <= paths, (source, paths)
        assert hit["decision"] == "REUSE_OR_INSPECT_EXISTING_POINTERS"
    field_overlaps(ROOT)
    ice_path = "evidence/source-screen/TW2016-aizhuoen-paired-growth-witness.json"
    ice = json.loads(git(ROOT, "show", "HEAD:" + ice_path))
    pre = ice["preflight"]
    for url in pre["required_no_matches_urls"]:
        prior = report(url, ROOT, ref=pre["exact_active_base_ref"])
        assert not prior["active"]["hits"], ("ice-dragon prior-reference collision; inspect existing fields", prior)
    current = report(ice["source"]["url"], ROOT)
    assert any(hit["path"] == ice_path and hit.get("pointer") == ["source", "url"]
               for hit in current["active"]["hits"])
    gold_path = "evidence/source-screen/CN2003-TW2011-gold-tyranno-growth-witness.json"
    gold = json.loads(git(ROOT, "show", "HEAD:" + gold_path))
    for url in gold["preflight"]["required_no_matches_urls"]:
        prior = report(url, ROOT, ref=gold["preflight"]["exact_active_base_ref"])
        assert not prior["active"]["hits"], ("gold tyranno prior reference collision", prior)
    for index, source in enumerate(gold["sources"]):
        assert any(hit["path"] == gold_path and hit.get("pointer") == ["sources", index, "url"]
                   for hit in report(source["url"], ROOT)["active"]["hits"])
    wolf_path = "evidence/source-screen/CN2011-TW2012-2024-double-wolf-capture-context.json"
    wolf = json.loads(git(ROOT, "show", "HEAD:" + wolf_path))
    for index, source in enumerate(wolf["sources"]):
        prior = report(source["url"], ROOT, ref=wolf["dedup"]["active_base_ref"])
        if source["previously_recorded"] is None:
            assert not prior["active"]["hits"], ("wolf source prior-reference collision", prior)
        assert any(hit["path"] == wolf_path and hit.get("pointer") == ["sources", index, "url"]
                   for hit in report(source["url"], ROOT)["active"]["hits"])
    bovine_path = "evidence/source-screen/TW2016-bovine-crocodile-paired-growth-context.json"
    bovine = json.loads(git(ROOT, "show", "HEAD:" + bovine_path))
    for url in bovine["preflight"]["required_no_matches_urls"]:
        prior = report(url, ROOT, ref=bovine["preflight"]["exact_active_base_ref"])
        assert not prior["active"]["hits"], ("bovine crocodile prior-reference collision", prior)
    for index, source in enumerate(bovine["sources"]):
        assert any(hit["path"] == bovine_path and hit.get("pointer") == ["sources", index, "url"]
                   for hit in report(source["url"], ROOT)["active"]["hits"])
    yaqier_path = "evidence/source-screen/TW2015-yaqier-zero-rebirth-field-delta.json"
    yaqier = json.loads(git(ROOT, "show", "HEAD:" + yaqier_path))
    prior = report(yaqier["source"]["url"], ROOT, ref=yaqier["pet_base"])
    assert any(hit["path"] == "evidence/source-screen/TW2015-goat-growth-witness.json"
               for hit in prior["active"]["hits"]), ("yaqier existing parent source", prior)
    assert yaqier["dedup"]["new_independent_sources"] == 0
    assert any(hit["path"] == yaqier_path and hit.get("pointer") == ["source", "url"]
               for hit in report(yaqier["source"]["url"], ROOT)["active"]["hits"])
    human_path = "evidence/source-screen/TW2015-human-dragon-evolution-trajectories.json"
    human = json.loads(git(ROOT, "show", "HEAD:" + human_path))
    human_prior = report(human["source"]["url"], ROOT, ref=human["pet_base"])
    assert not human_prior["active"]["hits"], ("human dragon prior URL collision; inspect earlier fields", human_prior)
    assert human["summary"]["new_independent_sources"] == 0
    assert any(hit["path"] == human_path and hit.get("pointer") == ["source", "url"]
               for hit in report(human["source"]["url"], ROOT)["active"]["hits"])
    role_path = "evidence/source-screen/TW2005-2012-human-dragon-role-boundary.json"
    role = json.loads(git(ROOT, "show", "HEAD:" + role_path))
    for i, source in enumerate(role["sources"]):
        prior = report(source["url"], ROOT, ref=role["pet_base"])
        assert not prior["active"]["hits"], ("human-dragon role prior source reference", prior)
        assert any(hit["path"] == role_path and hit.get("pointer") == ["sources", i, "url"]
                   for hit in report(source["url"], ROOT)["active"]["hits"])
    pin = role["pins"]["human_2015"]
    assert git(ROOT, "rev-parse", "HEAD:" + pin["path"]).decode().strip() == pin["blob"]
    human = json.loads(git(ROOT, "show", "HEAD:" + pin["path"]))
    assert role["existing_2015"]["trajectory_rows_reused"] == len(human["rows"]) == 9
    assert role["existing_2015"]["outcome_contexts_reused"] == len(human["evolution_outcomes"]) == 2
    assert [r["slot"] for r in role["roles"]] == ["鉤召","敬愛","調伏","息災","增益"]
    assert role["reported_constraints"]["material_count"] == 5
    assert role["comparison"]["egg_fusion_max_materials"] == 3
    assert role["comparison"]["egg_fusion_implementation_reused_as_human_dragon"] is False
    assert role["unresolved_claims"]["main_upper_bound_example"]["conflicts_with_claim_never_above_main_upper"] is True
    assert role["unresolved_claims"]["official_formula_verified"] is False
    assert role["unresolved_claims"]["algorithm_executable"] is False
    assert role["summary"]["new_numeric_positions"] == role["summary"]["new_independent_sources"] == role["summary"]["official_closures"] == 0
    delta_path = "evidence/source-screen/TW2015-2016-tapir-archaeopteryx-field-delta.json"
    delta = json.loads(git(ROOT, "show", "HEAD:" + delta_path))
    for pin in delta["pins"].values():
        assert git(ROOT, "rev-parse", "HEAD:" + pin["path"]).decode().strip() == pin["blob"]
    for i, source in enumerate(delta["sources"]):
        prior = report(source["url"], ROOT, ref=delta["pet_base"])
        if i == 0:
            assert {delta["pins"]["guide"]["path"], delta["pins"]["ice"]["path"]} <= {h["path"] for h in prior["active"]["hits"]}
        else:
            assert not prior["active"]["hits"], ("inspect previous forecast context", prior)
        assert any(h["path"] == delta_path and h.get("pointer") == ["sources", i, "url"] for h in report(source["url"], ROOT)["active"]["hits"])
    crosswalk = json.loads(git(ROOT, "show", "HEAD:" + delta["pins"]["crosswalk"]["path"]))
    assert [len(r["labels"]) for r in delta["skill_rows"]] == [4, 2]
    assert all(r["official_skill_id"] is None and r["innate_skill_verified"] is False and r["official_effect_verified"] is False for r in delta["skill_rows"])
    tapir, bird = delta["skill_rows"]
    assert tapir["stun_probability"] is None and tapir["stun_action_turns"] == 2
    assert bird["absolute_hit_probability"] is None and bird["conflicts_unresolved"] is True
    p = delta["predicted_panel"]
    diffs = [b-a for a,b in zip(p["initial_panel"], p["forecast_panel"])]
    assert diffs == p["delta"] and p["forecast_level"] - p["initial_level"] == p["intervals"] == 139
    assert p["forecast_combat_growth"] == {"numerator":sum(diffs[1:]),"denominator":139}
    assert round(sum(diffs[1:])/139,3) == p["recomputed_rounded"] != p["printed_growth"]
    assert p["actual_end_panel"] is None and p["printed_growth_reproduced"] is False and p["template_join"] is None
    assert crosswalk["positions"]["g6"]["cn"]["r124_preview_graphic"] == p["cn_client_context"]["candidate_graphic"]
    assert delta["summary"]["new_actual_level140_positions"] == delta["summary"]["new_independent_sources"] == delta["summary"]["official_closures"] == 0
    sea_path = "evidence/source-screen/TW2005-sea-fusion-test-and-snail-skill-context.json"
    sea = json.loads(git(ROOT, "show", "HEAD:" + sea_path))
    for i, source in enumerate(sea["sources"]):
        prior = report(source["url"], ROOT, ref=sea["pet_base"])
        if i == 0:
            assert not prior["active"]["hits"], ("sea fusion prior URL match", prior)
        elif i == 1:
            assert any(h["path"] == sea["pins"]["skill"]["path"] for h in prior["active"]["hits"])
        assert any(h["path"] == sea_path and h.get("pointer") == ["sources", i, "url"] for h in report(source["url"], ROOT)["active"]["hits"])
    for k in ("skill", "crosswalk"):
        pin = sea["pins"][k]
        assert git(ROOT, "rev-parse", "HEAD:" + pin["path"]).decode().strip() == pin["blob"]
    cross = json.loads(git(ROOT, "show", "HEAD:" + sea["pins"]["crosswalk"]["path"]))
    assert all(cross["positions"][r["group"]]["name"] == r["name"] for r in sea["screened_groups"])
    assert len(sea["fusion_contexts"]) == 4
    assert len({r["result_family"] for r in sea["fusion_contexts"]}) == 4
    assert all(r["source_id"] == "TW2005-2419" for r in sea["fusion_contexts"])
    assert sea["limits"]["actual_probability"] is None and sea["limits"]["production_recipe_verified"] is False
    assert sea["existing_cn_context"]["new_count"] == 0
    assert sea["skill_family_delta"]["exact_pet_names_in_qualified_source"] is False
    assert sea["skill_family_delta"]["official_skill_id"] is None
    assert sea["summary"]["new_named_pet_field_bindings"] == sea["summary"]["new_independent_sources"] == sea["summary"]["official_closures"] == 0
    lost_path = "evidence/source-screen/TW2011-2012-lost-sea-field-overlap.json"
    lost = json.loads(git(ROOT, "show", "HEAD:" + lost_path))
    docs = {}
    for key, pin in lost["pins"].items():
        assert git(ROOT, "rev-parse", "HEAD:" + pin["path"]).decode().strip() == pin["blob"]
        docs[key] = json.loads(git(ROOT, "show", "HEAD:" + pin["path"]))
    for i, source in enumerate(lost["sources"]):
        prior = report(source["url"], ROOT, ref=lost["pet_base"])
        if i < 2:
            assert any(h["path"] == lost["pins"]["compilation"]["path"] for h in prior["active"]["hits"])
        else:
            assert not prior["active"]["hits"], ("inspect prior event notice", prior)
        assert any(h["path"] == lost_path and h.get("pointer") == ["sources", i, "url"] for h in report(source["url"], ROOT)["active"]["hits"])
    for row in lost["growth"]:
        prior = docs[row["prior"]["pin"]]["rows"][row["prior"]["pointer"][1]]
        assert prior["name"] == row["name"] and prior["web_id"] == row["web_id"]
        assert prior["reported_element_points"] == row["elements"] == row["prior_element_points"]
        assert len(prior["samples"]) == row["catalogue_samples"] == 0
        assert prior["reported_growth_bounds"][1] == row["catalogue_attack_growth_min_max"]
        outer = [round(sum(v[i] for v in prior["reported_growth_bounds"][1:]),3) for i in range(2)]
        assert outer == row["catalogue_combat_marginal_sum_bounds"]
        assert outer[0] <= row["reported_total_growth_min_max"][0] <= row["reported_total_growth_min_max"][1] <= outer[1]
        assert row["same_upstream_possible"] and row["sample_count"] is None and not row["official_range_verified"]
    assert sum(r["reported_attack_growth_min_max"] == r["catalogue_attack_growth_min_max"] for r in lost["growth"]) == lost["summary"]["exact_attack_interval_agreements"] == 2
    assert not ({r["name"] for r in lost["growth"]} & {r["name"] for r in docs["compilation"]["rows"]})
    for row in lost["event"]:
        prior = docs[row["prior"]["pin"]]["rows"][row["prior"]["pointer"][1]]
        assert row["name"] == prior["name"] and row["web_id"] == prior["web_id"]
        assert row["prior_acquisition"] == prior["reported_acquisition_context"]
        assert row["prior_samples"] == len(prior["samples"])
        assert row["prior_birth_summary_available"] == (prior["reported_birth_bounds"] is not None)
        assert row["prior_growth_summary_available"] == (prior["reported_growth_bounds"] is not None)
        assert not row["actual_grant_verified"] and row["official_first_release"] is None
    assert len(lost["event"]) == lost["summary"]["dated_event_name_contexts"] == 8
    assert sum(r["prior_samples"] == 0 for r in lost["event"]) == 3
    assert lost["summary"]["new_actual_numeric_samples"] == lost["summary"]["new_independent_sources"] == lost["summary"]["official_closures"] == 0
    event_path = "evidence/source-screen/TW2012-event-skill-role-delta.json"
    event = json.loads(git(ROOT, "show", "HEAD:" + event_path))
    event_docs = {}
    for key, pin in event["pins"].items():
        assert git(ROOT, "rev-parse", "HEAD:" + pin["path"]).decode().strip() == pin["blob"]
        event_docs[key] = json.loads(git(ROOT, "show", "HEAD:" + pin["path"]))
    for i, source in enumerate(event["sources"]):
        prior = report(source["url"], ROOT, ref=event["pet_base"])
        if i == 0:
            assert any(h["path"] == event["pins"]["event"]["path"] for h in prior["active"]["hits"])
        assert any(h["path"] == event_path and h.get("pointer") == ["sources", i, "url"] for h in report(source["url"], ROOT)["active"]["hits"])
    assert len(event["skills"]) == len({r["web_id"] for r in event["skills"]}) == 4
    assert all(r["official_skill_id"] is None for r in event["skills"])
    rage, mod, bewitch, wound = event["skills"]
    assert [rage["attack_delta_percent"], mod["attack_delta_percent"]] == [60, 80]
    assert rage["explosion_trigger"] != mod["explosion_trigger"] and rage["acquisition"] != mod["acquisition"]
    assert bewitch["target_loyalty_exclusive_upper_bound"] == 40 and bewitch["reported_birth_skill"] is True
    assert event["quest_context"]["modified_skill_separate_event_route"] and not event["quest_context"]["official_recipe_verified"]
    for row in event["pet_contexts"]:
        prior = event_docs[row["pin"]]["rows"][row["pointer"][1]]
        assert row["name"] == prior["name"] and row["web_id"] == prior["web_id"]
        if "reported_birth_skill" in row:
            assert row["reported_birth_skill"] in prior["reported_initial_skills"]
    assert event["summary"]["new_actual_growth_samples"] == event["summary"]["new_independent_sources"] == event["summary"]["official_closures"] == 0
    brawl_path = "evidence/source-screen/TW2012-brawl-operator-rewards.json"
    brawl = json.loads(git(ROOT, "show", "HEAD:" + brawl_path))
    brawl_pins = {}
    for key, pin in brawl["pins"].items():
        assert git(ROOT, "rev-parse", "HEAD:" + pin["path"]).decode().strip() == pin["blob"]
        brawl_pins[key] = json.loads(git(ROOT, "show", "HEAD:" + pin["path"]))
    for i, source in enumerate(brawl["sources"]):
        assert any(h["path"] == brawl_path and h.get("pointer") == ["sources", i, "url"]
                   for h in report(source["url"], ROOT)["active"]["hits"])
    for row in brawl["rows"]:
        reference = row["catalogue_cross_reference"]
        if reference is not None:
            group, index = reference["pointer"]
            prior = brawl_pins[reference["pin"]][group][index]
            assert (prior["name"], prior["web_id"]) == (row["pet_name"], reference["web_id"])
    conflict = brawl["name_conflict"]
    group, index = conflict["player_catalogue_reference"]["pointer"]
    assert brawl_pins["sea"][group][index]["name"] == conflict["player_catalogue_name"] == "柏洛德"
    assert conflict["listed_item"] == "格洛德盒子" and conflict["same_pet_verified"] is False
    assert brawl["summary"]["official_closures"] == brawl["summary"]["new_actual_numeric_samples"] == 0
    dadi_path = "evidence/source-screen/TW2017-2020-dadi-lost-sea-positions.json"
    dadi = json.loads(git(ROOT, "show", "HEAD:" + dadi_path))
    dadi_pins = {}
    for key, pin in dadi["pins"].items():
        assert git(ROOT, "rev-parse", "HEAD:" + pin["path"]).decode().strip() == pin["blob"]
        dadi_pins[key] = json.loads(git(ROOT, "show", "HEAD:" + pin["path"]))
    for i, source in enumerate(dadi["sources"]):
        assert any(h["path"] == dadi_path and h.get("pointer") == ["sources", i, "url"]
                   for h in report(source["url"], ROOT)["active"]["hits"])
    for row in dadi["rows"]:
        assert row["forum_body_div_index"] == row["operator_body_div_index"] + 5
        reference = row["catalogue_reference"]
        if reference is not None:
            group, index = reference["pointer"]
            old = dadi_pins[reference["pin"]][group][index]
            assert (old["name"], old["web_id"]) == (row["name"], row["catalogue_web_id"])
    mirror, = [s for s in dadi["sources"] if s["id"] == dadi["brawl_mirror"]["source"]]
    original, = [s for s in dadi_pins["brawl"]["sources"] if s["id"] == "prizes"]
    assert mirror["readback"]["sha256"] == original["retrieval"]["sha256"]
    assert dadi["brawl_mirror"]["label"] == dadi_pins["brawl"]["name_conflict"]["listed_item"]
    assert dadi["brawl_mirror"]["mapped_pet"] is None
    recheck_path = "evidence/asset-comparison/MIXED25-special-skill-acquisition-recheck.json"
    recheck = json.loads(git(ROOT, "show", "HEAD:" + recheck_path))
    def pinned_recheck(ref):
        assert git(ROOT, "rev-parse", "HEAD:" + ref["path"]).decode().strip() == ref["blob"]
        return json.loads(git(ROOT, "show", "HEAD:" + ref["path"]))
    def at_pointer(obj, keys):
        for key in keys:
            obj = obj[key]
        return obj
    parent = pinned_recheck(recheck["parent"])
    expected = {r["template_id"] for r in parent["rows"]
                if r["prior_gap_state"] == "NO_QUALIFIED_ACQUISITION_REFERENCE_IN_THIS_BATCH"}
    seen = set()
    for row in recheck["rows"]:
        old = at_pointer(parent, row["parent_pointer"])
        assert old["template_id"] == row["template_id"] and old["template_sha256"] == row["template_sha256"]
        original = at_pointer(pinned_recheck(row["source"]), row["source"]["pointer"])
        candidate = at_pointer(original, row["candidate_pointer"])
        assert row["name"] == original["name"] == old["name"]
        assert candidate["template_id"] == row["template_id"] and candidate["row_sha256"] == row["template_sha256"]
        assert original[row["acquisition_field"]] == row["reported_acquisition"]
        assert candidate["role"] == row["source_qualification"] and row["official_acquisition_verified"] is False
        if "operator_reference" in row:
            op = row["operator_reference"]
            listed = at_pointer(pinned_recheck(op), op["pointer"])
            assert listed["pet_name"] == row["name"] and listed["listed_points"] == op["listed_points"] == 180
            assert listed["item_label"] == op["listed_item"] and listed["actual_grant_verified"] is op["actual_grant_verified"] is False
        assert row["template_id"] not in seen
        seen.add(row["template_id"])
    assert seen == {918, 169, 968, 170, 178}
    remaining = set()
    for row in recheck["remaining"]:
        old = at_pointer(parent, row["parent_pointer"])
        assert old["template_id"] == row["template_id"] and old["name"] == row["name"]
        assert row["state"] == "NOT_RESOLVED_BY_BOUNDED_RECHECK"
        remaining.add(row["template_id"])
    assert seen.isdisjoint(remaining) and seen | remaining == expected and len(remaining) == 7
    assert recheck["summary"] == {"input_old_gap_positions": 12, "existing_catalogue_reference_links": 5,
                                 "additional_operator_listing_link": 1, "not_resolved_by_bounded_recheck": 7,
                                 "new_independent_sources": 0, "new_original_bytes": 0, "official_closures": 0}
    assert recheck["original_assets_published"] is False
    final_path = "evidence/asset-comparison/MIXED25-special-skill-acquisition-reference-recheck-r2.json"
    final = json.loads(git(ROOT, "show", "HEAD:" + final_path))
    assert pinned_recheck(final["prior"]) == recheck
    assert pinned_recheck(final["parent"]) == parent
    final_seen = set()
    for row in final["rows"]:
        old = at_pointer(parent, row["parent_pointer"])
        original = at_pointer(pinned_recheck(row["source"]), row["source"]["pointer"])
        candidate = at_pointer(original, row["candidate_pointer"])
        assert row["name"] == old["name"] == original["name"]
        assert row["template_id"] == old["template_id"] == candidate["template_id"]
        assert row["template_sha256"] == old["template_sha256"] == candidate["row_sha256"]
        assert row["candidate_template_ids"] == [c["template_id"] for c in original["candidate_comparisons"]]
        assert original[row["acquisition_field"]] == row["reported_acquisition"]
        assert original["reported_capacity"] == row["reported_capacity"]
        assert original["reported_element_points"] == row["reported_element_points"] == row["saved_element_points"]
        assert original["reported_initial_skills"] == row["reported_initial_skills"]
        assert original["reported_habitat"] == row["reported_habitat"]
        assert row["official_acquisition_verified"] is False
        assert row["template_id"] not in final_seen
        final_seen.add(row["template_id"])
    assert final_seen == remaining
    assert {r["template_id"] for r in final["rows"] if len(r["candidate_template_ids"]) > 1} == {1064}
    assert {r["template_id"] for r in final["rows"] if r["saved_capacity"] != r["reported_capacity"]} == {1179}
    assert final["summary"] == {"remaining_input": 7, "existing_catalogue_links": 7,
                                "cumulative_old_gap_reference_links": 12, "capacity_discrepancies": 1,
                                "multi_candidate_positions": 1, "new_independent_sources": 0,
                                "new_original_bytes": 0, "official_closures": 0}
    assert final["original_assets_published"] is False
    print("PET_SOURCE_URL_PREFLIGHT_PASS", len(actual["active"]["hits"]), "known URL references; 3 Bahamut prior-reference checks; 5 field overlap links")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("urls", nargs="*")
    p.add_argument("--repo", type=Path, default=ROOT)
    p.add_argument("--ref", default="HEAD")
    p.add_argument("--archive", type=Path, help="optional local governance checkout")
    p.add_argument("--archive-ref", default="HEAD")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--overlaps", action="store_true", help="show verified field-level overlap ledger")
    p.add_argument("--terms", nargs="+", help="literal event/name/field terms; all must occur in a committed file")
    a = p.parse_args()
    if a.verify:
        selftest()
        return
    if a.overlaps:
        print(json.dumps(field_overlaps(a.repo, a.ref), ensure_ascii=False, indent=2))
        return
    if a.terms:
        if a.urls:
            p.error("choose URL preflight or --terms")
        print(json.dumps(term_report(a.terms, a.repo, a.ref, a.archive, a.archive_ref), ensure_ascii=False, indent=2))
        return
    if not a.urls:
        p.error("provide at least one URL, --terms, --overlaps or --verify")
    print(json.dumps([report(url, a.repo, a.ref, a.archive, a.archive_ref)
                      for url in a.urls], ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
