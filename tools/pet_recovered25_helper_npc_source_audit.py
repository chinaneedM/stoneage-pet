"""Check the same preserved NPC tree for helper acquisition witnesses.

Numeric hits alone are not grants. Record namespace, source hash, physical
line and bounded metadata; no raw script text or commercial dialogue.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re

from tools.pet_recovered25_rebirth_binary_screen import ARCHIVE_SHA
from tools.stoneage_encount_chain_probe import parse_enemy
from tools.stoneage_recovered25_enemybase_runtime import load_recovered25_enemybase_runtime

HELPERS = {2547: 401, 1479: 718}
TOKENS = frozenset((*HELPERS, *HELPERS.values()))
FIELD = re.compile(rb"^\s*([A-Za-z][A-Za-z0-9_]*)\s*[:=]\s*(.*)$")
NUMBER = re.compile(rb"(?<![0-9A-Za-z_])-?[0-9]+(?![0-9A-Za-z_])")
LIST = re.compile(rb"^\s*[0-9]+(?:\s*[,;|]\s*[0-9]+)*\s*$")
QUEST_PATH = "king/event69_7"
QUEST_SHA = "022aaa645db2074216bfb9f87b04d8a87626ea7f9fd2b5a25b175f7eb0111634"
GRANT_LINE_SHA = "8c51942e12e8d63f9275cc7f476fe5956781d8a941d5941f4b87adda5c9a6146"
ENEMY_SHA = "cc7418d3b6726f1c458fef9e44a24696d05f076b67c62a56ed2293e26ae63bb6"
BASE_SHA = "1be7d5226798f7abaabe1f1e74aa1533fcd10e3eaf43f6497d63afa91df3e8b7"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def file_sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def source_hits(path, raw):
    rows = []
    for line_no, line in enumerate(raw.splitlines(), 1):
        match = FIELD.fullmatch(line)
        if not match:
            continue
        key = match[1].decode("ascii").lower()
        value = match[2]
        tokens = [int(x) for x in NUMBER.findall(value)]
        hits = [n for n in tokens if n in TOKENS]
        if not hits:
            continue
        role = "UNCLASSIFIED_FIELD_NUMBER"
        if key == "getpet" and LIST.fullmatch(value):
            role = "GETPET_INSTANCE_LITERAL_CANDIDATE"
        elif "item" in key:
            role = "ITEM_NAMESPACE_NOT_PET_GRANT"
        elif key in ("delpet", "petlvcheck", "pet", "petid"):
            role = "PET_GATE_OR_REMOVAL_NOT_GRANT"
        elif key in ("event", "endsetflg", "nowsetflg", "eventno"):
            role = "EVENT_OR_MIXED_PREDICATE_NOT_GRANT"
        rows.append(dict(path=path, line=line_no, line_sha256=sha(line),
            field=key, matched_numbers=hits, role=role))
    return rows


def derive(archive, data_dir, setup):
    if file_sha(archive) != ARCHIVE_SHA:
        raise ValueError("archive fingerprint mismatch")
    if file_sha(data_dir / "enemy.txt") != ENEMY_SHA or file_sha(data_dir / "enemybase.txt") != BASE_SHA:
        raise ValueError("active master fingerprint mismatch")
    _, raw_rows, malformed, _, _ = parse_enemy(data_dir / "enemy.txt")
    if malformed:
        raise ValueError("malformed enemy rows")
    instances = {}
    for row in raw_rows:
        instances.setdefault(row["id"], row["tempno"])
    assert all(instances.get(k) == v for k,v in HELPERS.items())
    base = load_recovered25_enemybase_runtime(data_dir=data_dir, setup=setup)
    assert all(v in base.templates for v in HELPERS.values())
    npc = data_dir / "npc"
    if not npc.is_dir():
        raise ValueError("missing NPC tree")
    files = sorted(p for p in npc.rglob("*") if p.is_file())
    if not 1000 <= len(files) <= 10000:
        raise ValueError("unexpected NPC tree size")
    all_hits = []
    for p in files:
        raw = p.read_bytes()
        rel = p.relative_to(npc).as_posix()
        all_hits.extend(source_hits(rel, raw))
    if len(all_hits) > 10000:
        raise ValueError("numeric-hit census exceeds bounded scope")
    quest = (npc / QUEST_PATH).read_bytes()
    assert sha(quest) == QUEST_SHA
    quest_lines = quest.splitlines()
    assert sha(quest_lines[119]) == GRANT_LINE_SHA
    # Verify only source literals in the previously identified bounded block.
    block = {FIELD.fullmatch(line)[1].decode("ascii").lower():
             FIELD.fullmatch(line)[2].strip()
             for line in quest_lines[108:123] if FIELD.fullmatch(line)}
    assert block["event"] == b"ENDEV=4&ENDEV=69&NOWEV=70"
    assert block["getpet"] == b"1479" and block["getitem"] == b"19624"
    assert block["endsetflg"] == b"70"
    direct = []
    for hit in all_hits:
        if hit["role"] != "GETPET_INSTANCE_LITERAL_CANDIDATE":
            continue
        for n in hit["matched_numbers"]:
            # Join through the actual loaded instance ID, never numeric template collision.
            if n in HELPERS:
                direct.append({**hit, "literal_instance":n, "resolved_template":HELPERS[n],
                    "file_sha256":file_sha(npc / hit["path"])})
    counts = Counter((h["field"], h["role"]) for h in all_hits)
    return dict(schema="stoneage.pet.recovered25.helper_npc_source_audit.r1",
        archive_sha256=ARCHIVE_SHA, active_enemy_sha256=ENEMY_SHA, active_base_sha256=BASE_SHA,
        scanned_file_count=len(files), numeric_hit_count=len(all_hits),
        numeric_hit_field_counts=[dict(field=k[0],role=k[1],count=n)
                                  for k,n in sorted(counts.items())],
        direct_helper_getpet_candidates=direct,
        other_candidate_numeric_fields=[h for h in all_hits
            if h["role"] == "UNCLASSIFIED_FIELD_NUMBER" and any(n in HELPERS for n in h["matched_numbers"])][:250],
        other_candidate_numeric_fields_total=sum(h["role"]=="UNCLASSIFIED_FIELD_NUMBER" and
            any(n in HELPERS for n in h["matched_numbers"]) for h in all_hits),
        quest718=dict(path=QUEST_PATH,file_sha256=QUEST_SHA,physical_line=120,
            line_sha256=GRANT_LINE_SHA,instance=1479,template=718,
            gate="ENDEV=4&ENDEV=69&NOWEV=70",reward_item=19624,end_flag=70),
        static_source_only=True, runtime_getpet_verified=False,
        full_quest_completion_verified=False, other_acquisition_channels_exhausted=False,
        historical_official_deployment_verified=False, original_assets_published=False,
        official_closures=0,npc_locked=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--data-dir",type=Path,required=True)
    p.add_argument("--setup",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.data_dir,a.setup),sort_keys=True))
