"""Bounded static archival screen for the Recovered25 follower lifetime."""

import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path

from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_native_follow_callers import decoded_edges
from tools.pet_recovered25_wild_birth_preflight import code_symbols, describe_operand

ROOT = Path(__file__).resolve().parents[1]
WATCH_REPORT = ROOT / "evidence/source-screen/recovered25-native-follow-watch-r2.json"
WATCH_REPORT_SHA = "3adddce5e0dfaa0cba50c27a48d465581cd8df75a0b5e442ff9e27c206c9a60f"


def describe(instruction):
    return {
        "site": instruction.address,
        "mnemonic": instruction.mnemonic,
        "operands": [describe_operand(operand, instruction) for operand in instruction.operands],
        "instruction_sha256": sha256(bytes(instruction.bytes)).hexdigest(),
    }


def contexts(instructions, sites, before, after):
    return {
        ins.address: [describe(other) for other in instructions[max(0, index - before):index + after + 1]]
        for index, ins in enumerate(instructions)
        if ins.address in sites
    }


def derive(archive, executable):
    from capstone import CS_ARCH_X86, CS_GRP_JUMP, CS_MODE_32, Cs
    from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_EBP

    prior_raw = WATCH_REPORT.read_bytes()
    if sha256(prior_raw).hexdigest() != WATCH_REPORT_SHA:
        raise ValueError("The archived watch report does not match its accepted digest")
    prior = json.loads(prior_raw)
    boundary, = prior["cases"]["invalid_owner_after_3600"]["boundaries"]
    if boundary["names"] != ["CHAR_CharSaveLostPet"]:
        raise ValueError("The archived invalid-owner case does not identify the expected boundary")
    raw = executable.read_bytes()
    capture.verify_archive(archive, json.loads(capture.REPORT.read_bytes())["source_member"], raw)
    if prior["archive_sha256"] != capture.ARCHIVE_SHA or prior["executable_sha256"] != capture.EXE_SHA:
        raise ValueError("The input lineage does not match the archived watch report")

    _, take, *_ = capture.original_image(raw, capture.SYMBOLS)
    names = defaultdict(set)
    starts = defaultdict(set)
    section_by_start = {}
    for name, address, kind, storage, section in code_symbols(raw):
        if name == ".text":
            continue
        names[address].add(name.lstrip("_"))
        if name.startswith("_") and (kind & 32 or storage in (2, 3)):
            starts[section].add(address)
            section_by_start[address] = section

    cs = Cs(CS_ARCH_X86, CS_MODE_32)
    cs.detail = True

    def read(start):
        end = min(address for address in starts[section_by_start[start]] if address > start)
        body = take(start, end - start)
        instructions, decoded_end, edges = decoded_edges(cs, body, start, set(names))
        if decoded_end != end:
            raise ValueError(f"Incomplete original window decode at {start:#x}")
        for edge in edges:
            edge["names"] = sorted(names[edge["target"]])
        return instructions, edges, {
            "start": start,
            "end": end,
            "names": sorted(names[start]),
            "sha256": sha256(body).hexdigest(),
            "instruction_count": len(instructions),
        }

    watch, watch_edges, watch_window = read(prior["watch_static"]["start"])
    lost_edge, = [edge for edge in watch_edges if edge["kind"] == "call"
                  and edge["target"] == boundary["address"] and edge["site"] + 5 == boundary["return_site"]]
    watch_window["lost_pet_call"] = lost_edge
    watch_window["lost_pet_context"] = contexts(watch, {lost_edge["site"]}, 18, 14)
    result = {"watch": watch_window}

    lost, lost_edges, lost_window = read(lost_edge["target"])
    lost_calls = {edge["site"] for edge in lost_edges}
    lost_abi = {ins.address for ins in lost for op in ins.operands
                if op.type == X86_OP_MEM and op.mem.base == X86_REG_EBP and not op.mem.index
                and op.mem.disp >= 8}
    lost_window.update({
        "direct_edges": lost_edges,
        "call_contexts": contexts(lost, lost_calls, 10, 5),
        "frame_argument_references": [describe(ins) for ins in lost if ins.address in lost_abi],
        "conditional_branches": [describe(ins) for ins in lost if ins.group(CS_GRP_JUMP)
                                 and ins.mnemonic != "jmp"],
        "unresolved_transfers": [describe(ins) for ins in lost if
                                 (ins.mnemonic == "call" or ins.group(CS_GRP_JUMP))
                                 and len(ins.operands) == 1 and ins.operands[0].type != X86_OP_IMM],
        "return_sites": [ins.address for ins in lost if ins.mnemonic.startswith("ret")],
    })
    result["lost_pet"] = lost_window

    for key in ("walk", "logout"):
        past = prior[f"{key}_static"]
        instructions, edges, window = read(past["start"])
        lifecycle = [edge for edge in edges if set(edge["names"])
                     & {"CHAR_pickupFollowPet", "CHAR_CharSaveLostPet", "CHAR_charSaveFromConnect",
                        "CHAR_charSave", "CHAR_walk"}]
        recorded_pickups = {edge["site"] for edge in past["direct_contexts"]
                            if "CHAR_pickupFollowPet" in edge["names"]}
        observed_pickups = {edge["site"] for edge in lifecycle if "CHAR_pickupFollowPet" in edge["names"]}
        if observed_pickups != recorded_pickups or not observed_pickups:
            raise ValueError(f"Incompatible archived pickup sites in the {key} window")
        compared = {row["site"] for row in past["candidate_constants"]}
        window["lifecycle_edges"] = lifecycle
        window["pickup_contexts"] = contexts(instructions, observed_pickups, 25, 12)
        window["comparison_contexts"] = contexts(instructions, compared, 6, 12)
        result[key] = window

    for key in ("watch", "walk", "logout"):
        previous = prior[f"{key}_static"]
        if (result[key]["sha256"], result[key]["end"]) != (previous["sha256"], previous["end"]):
            raise ValueError(f"Original window identity changed: {key}")

    return {
        "schema": "stoneage.pet.recovered25.follow_lifecycle_static.r1",
        "archive_sha256": capture.ARCHIVE_SHA,
        "executable_sha256": capture.EXE_SHA,
        "watch_report_sha256": WATCH_REPORT_SHA,
        "windows": result,
        "scope": "Original COFF-bounded instruction observations. File effects, live movement and logout were not executed by this screen.",
        "official_closures": 0,
        "npc_locked": True,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--exe", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(derive(args.archive, args.exe), sort_keys=True))
