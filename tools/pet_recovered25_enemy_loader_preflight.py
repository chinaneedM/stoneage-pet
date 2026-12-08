"""Identify preserved enemy loaders and an exact, configured row pair.

Read the authenticated archive and original PE without starting the game.
Output only numeric projections, symbol edges and fingerprints.
"""
import argparse
from collections import defaultdict
import json
from pathlib import Path

from tools import stoneage_capture_roster_source as capture
from tools import stoneage_enemy_instance_probe as instance
from tools import stoneage_enemybase_probe as template
from tools.pet_recovered25_wild_birth_preflight import code_symbols, sha

O21 = capture.ROOT / "research/recovered/STONEAGE-O21-ENCOUNTER-TWO-NAMED-PET-SOURCE-R1.json"
O21_SHA = "58afd3e00bd67364e52033d4c946cf5a5afb8fe780a201be01d002ace119c481"
FILES = {
    "setup.cf": "b4936c103efb7b3cad359e5c85c7965187306883a68c0be712ece6c374e3b12d",
    "data/enemy.txt": "cc7418d3b6726f1c458fef9e44a24696d05f076b67c62a56ed2293e26ae63bb6",
    "data/enemybase.txt": "1be7d5226798f7abaabe1f1e74aa1533fcd10e3eaf43f6497d63afa91df3e8b7",
}
LOADER_NAMES = ("_ENEMYTEMP_initEnemy", "_ENEMY_initEnemy")


def source_rows(exe):
    for name, digest in FILES.items():
        if sha((exe.parent / name).read_bytes()) != digest:
            raise ValueError(f"saved member differs: {name}")

    setup = exe.parent / "setup.cf"
    configured = {key: instance.setup_value(setup, key)
                  for key in ("enemyfile", "enemybasefile")}
    for key, filename in (("enemyfile", "enemy.txt"), ("enemybasefile", "enemybase.txt")):
        path = configured[key]
        if path is None or path.removeprefix("./") != f"data/{filename}":
            raise ValueError(f"unexpected saved selection for {key}: {path!r}")

    witness = O21.read_bytes()
    if sha(witness) != O21_SHA:
        raise ValueError("O21 row witness differs")
    expected, = (entry for entry in json.loads(witness)["source_named_pet_links"]
                 if (entry["enemy_id"], entry["template_no"]) == (119, 113))
    rows = []
    for name, id_position, key, width, expected_hash in (
        ("enemy.txt", 3, 119, 34, expected["original_enemy_row_sha256"]),
        ("enemybase.txt", 6, 113, 56, expected["original_enemybase_row_sha256"]),
    ):
        raw = (exe.parent / "data" / name).read_bytes()
        selected = []
        for ordinal, line in enumerate(raw.splitlines(), 1):
            payload = line.strip()
            if not payload or payload.startswith(b"#"):
                continue
            fields = payload.split(b",")
            if len(fields) == width and fields[id_position].strip() == str(key).encode("ascii"):
                selected.append((ordinal, line, payload, fields))
        if len(selected) != 1:
            raise ValueError(f"expected one saved {name} row for {key}")
        ordinal, line, payload, fields = selected[0]
        if expected_hash not in (sha(line), sha(payload)):
            raise ValueError(f"O21 raw row fingerprint differs: {name} {key}")
        rows.append((ordinal, expected_hash, fields))

    enemy_ordinal, enemy_sha, enemy = rows[0]
    base_ordinal, base_sha, base = rows[1]
    enemy_data, width, schema = instance.parse_enemy_row(b",".join(enemy))
    if ((width, schema) != (34, "warp_3char") or enemy_data["TEMPNO"] != 113
            or int(base[template.INDEX["IMGNUMBER"]]) != expected["enemybase_IMGNUMBER"]):
        raise ValueError("saved instance/template join differs")
    return {
        "member_sha256": FILES,
        "configured": configured,
        "instance": {
            "source_line": enemy_ordinal, "row_sha256": enemy_sha, "columns": 34,
            "values": {name: enemy_data[name] for name in (
                "ID", "TEMPNO", "LV_MIN", "LV_MAX", "TACTICS", "PETFLG", "EXP")},
        },
        "template": {
            "source_line": base_ordinal, "row_sha256": base_sha, "columns": 56,
            "values": {name: int(base[template.INDEX[name]]) for name in (
                "TEMPNO", "INITNUM", "BASEVITAL", "BASESTR", "BASETGH", "BASEDEX",
                "MODAI", "GET", "PETFLG", "IMGNUMBER")},
            "lvup_point_token": base[template.INDEX["LVUPPOINT"]].strip().decode("ascii"),
        },
    }


def loader_symbols(raw, take):
    from capstone import CS_ARCH_X86, CS_MODE_32, Cs
    from capstone.x86_const import X86_OP_IMM, X86_OP_MEM

    symbol_map = defaultdict(set)
    executable_starts = defaultdict(set)
    symbols = code_symbols(raw)
    for name, address, kind, storage, section in symbols:
        symbol_map[address].add(name)
        if name.startswith("_") and (kind & 0x20 or storage in (2, 3)):
            executable_starts[section].add(address)
    named = {name: [(address, section) for n, address, _, _, section in symbols
                    if n == name] for name in LOADER_NAMES}
    missing = [name for name, entries in named.items() if len(entries) != 1]
    if missing:
        nearby = sorted({name for names in symbol_map.values() for name in names
                         if "enemy" in name.lower() and
                         any(word in name.lower() for word in ("init", "read", "load"))})
        raise ValueError(f"enemy loader symbols unresolved: {missing}; candidates={nearby}")

    cs = Cs(CS_ARCH_X86, CS_MODE_32)
    cs.detail = True
    def describe(start, end):
        if not 0 < end-start <= 16384:
            raise ValueError("unexpected source function span")
        payload = take(start, end-start)
        direct_calls = []
        indirect_calls = []
        data_addresses = set()
        for insn in cs.disasm(payload, start):
            if insn.mnemonic == "call" and len(insn.operands) == 1:
                op = insn.operands[0]
                if op.type == X86_OP_IMM:
                    target = op.imm & 0xffffffff
                    direct_calls.append({"at": hex(insn.address), "target": hex(target),
                                         "symbols": sorted(symbol_map[target])})
                else:
                    indirect_calls.append(hex(insn.address))
            for op in insn.operands:
                if op.type == X86_OP_MEM and not op.mem.base and not op.mem.index:
                    data_addresses.add(op.mem.disp & 0xffffffff)
        return {
            "start": hex(start), "next_symbol": hex(end), "bytes": len(payload),
            "sha256": sha(payload), "direct_calls": direct_calls,
            "indirect_call_sites": indirect_calls,
            "absolute_data_addresses": [hex(x) for x in sorted(data_addresses)],
        }

    loaders = {}
    for name, ((start, section),) in named.items():
        end = min(address for address in executable_starts[section] if address > start)
        loaders[name] = describe(start, end)
    return loaders


def derive(archive, exe):
    raw = exe.read_bytes()
    _, take, _, _, _ = capture.original_image(raw, capture.SYMBOLS)
    prior = json.loads(capture.REPORT.read_bytes())
    capture.verify_archive(archive, prior["source_member"], raw)
    matched_rows = source_rows(exe)
    return {
        "schema": "stoneage.pet.recovered25.enemy_loader_preflight.r1",
        "exe_sha256": sha(raw), "archive_sha256": capture.ARCHIVE_SHA,
        "saved_source_inputs": matched_rows,
        "original_loader_windows": loader_symbols(raw, take),
        "actual_master_loader_executed": False,
        "full_original_process_started": False,
        "historical_official_deployment_verified": False,
        "original_assets_published": False,
        "official_closures": 0,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--exe", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(derive(args.archive, args.exe), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
