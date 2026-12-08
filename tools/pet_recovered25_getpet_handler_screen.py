"""Screen the exact preserved executable for NPC GetPet call boundaries.

Only derived symbols, hashes and call edges; no original program bytes.
Do not equate static references with runtime grant or quest completion.
"""
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import subprocess

from tools.pet_recovered25_rebirth_binary_screen import (
    EXE_SHA, ARCHIVE_SHA, parse_disassembly, normalized, CALL,
)
from tools.pet_recovered25_wild_birth_preflight import code_symbols

GRANT = "ENEMY_createPetFromEnemyIndex"
EXACT = ("NPC_EventAddPet", "NPC_EventAddEgg", "NPC_AcceptDel",
         "NPC_EventDelPet", "NPC_PetLvCheck", "NPC_EventAddItem",
         "NPC_NowEventSetFlg", "NPC_EndEventSetFlg", "ENEMY_getEnemyArrayFromId",
         GRANT, "CHAR_getCharPetElement", "CHAR_setCharPet")
FOCUS = re.compile(r"^NPC_.*(?:EventAddPet|EventAddEgg|AcceptDel|EventDelPet|PetLvCheck|ChangeEvent|EventSetFlg)", re.I)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def screen(raw, text):
    if hashlib.sha256(raw).hexdigest() != EXE_SHA:
        raise ValueError("preserved executable fingerprint mismatch")
    symbols = defaultdict(set)
    for name, va, *_ in code_symbols(raw):
        symbols[normalized(name)].add(va)
    funcs = parse_disassembly(text)
    by_name = defaultdict(list)
    for f in funcs:
        by_name[normalized(f["symbol"])].append(f)
    exact = {k: sorted(symbols[k]) for k in EXACT}
    grant_addresses = set(exact[GRANT])
    if len(grant_addresses) != 1:
        raise ValueError("ordinary pet grant symbol missing or ambiguous")
    edges = []
    for f in funcs:
        for va, ins in f["instructions"]:
            m = CALL.match(ins)
            if m:
                edges.append(dict(caller=normalized(f["symbol"]), caller_va=f["va"],
                    call_va=va, callee=normalized(m[2]), callee_va=int(m[1],16)))
    grant_callers = [e for e in edges if e["callee_va"] in grant_addresses]
    # Include every NPC caller of the known grant even if function names differ.
    selected = {name for name in by_name if FOCUS.search(name)}
    selected.update(e["caller"] for e in grant_callers if e["caller"].startswith("NPC_"))
    selected.update(name for name in EXACT[:8] if by_name[name])
    if len(selected) > 128:
        raise ValueError("candidate family exceeds review bound")
    summaries = []
    for name in sorted(selected):
        for f in by_name[name]:
            ins = f["instructions"]
            if not 0 < len(ins) <= 20000:
                raise ValueError("candidate body exceeds review bound")
            outgoing = [e for e in edges if e["caller_va"] == f["va"]]
            incoming = [e for e in edges if e["callee_va"] == f["va"]]
            summaries.append(dict(symbol=name, entry_va=f["va"], instruction_count=len(ins),
                instruction_sha256=hashlib.sha256(json.dumps(ins,separators=(",",":")).encode()).hexdigest(),
                outgoing_count=len(outgoing), outgoing=outgoing[:256],
                incoming_count=len(incoming), incoming=incoming[:256]))
    return dict(schema="stoneage.pet.recovered25.getpet_handler_screen.r1",
        exe_sha256=EXE_SHA, archive_sha256=ARCHIVE_SHA, exact_symbols=exact,
        ordinary_grant_callers=grant_callers, candidate_functions=summaries,
        static_call_edges_only=True, native_getpet_execution_verified=False,
        original_quest_execution_verified=False, full_original_process_started=False,
        historical_official_deployment_verified=False, original_assets_published=False,
        official_closures=0, npc_locked=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive", type=Path, required=True)
    p.add_argument("--exe", type=Path, required=True)
    a = p.parse_args()
    if digest(a.archive) != ARCHIVE_SHA or digest(a.exe) != EXE_SHA:
        raise ValueError("source fingerprint drift")
    text = subprocess.check_output(["objdump", "-d", "-Mintel", "--no-show-raw-insn", str(a.exe)],
                                    text=True, errors="replace")
    print(json.dumps(screen(a.exe.read_bytes(), text), sort_keys=True))
