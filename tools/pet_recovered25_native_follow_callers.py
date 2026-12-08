"""Source-qualified direct-call candidates for the inverse follow transition.

The raw rel32 prefilter is NOT disassembly. Only decoded instruction boundaries
are accepted. This is a bounded static screen, not runtime or a complete CFG.
"""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_wild_birth_preflight import code_symbols

TARGETS = {"MAP_removeObj": 5198160, "endObjectOne": 4287664,
           "CHAR_getChar": 4381744, "CHAR_setCharPet": 0x432230,
           "PET_dropPetFollow": 4625712}
MAX_WINDOW = 0x10000


def raw_rel32_sites(body, start, targets):
    """Find potential near call/jump bytes, including possible embedded data."""
    return {start+i for i in range(len(body)-4)
            if body[i] in (0xe8, 0xe9)
            and start+i+5+struct.unpack_from("<i", body, i+1)[0] in targets}


def decoded_edges(cs, body, start, targets):
    from capstone.x86_const import X86_OP_IMM
    insns = list(cs.disasm(body, start))
    end = insns[-1].address+insns[-1].size if insns else start
    edges = [{"site": i.address, "kind": i.mnemonic, "target": i.operands[0].imm,
              "instruction_sha256": sha256(bytes(i.bytes)).hexdigest()}
             for i in insns if i.mnemonic in ("call", "jmp")
             and len(i.operands) == 1 and i.operands[0].type == X86_OP_IMM
             and i.operands[0].imm in targets]
    return insns, end, edges


def selftest(cs):
    # Real E8 at 0x1000, embedded E8 inside a mov immediate at 0x1005,
    # E9 back to the target, and a truncated final E8.
    start, target = 0x1000, 0x2000
    body = b"\xe8"+struct.pack("<i", target-start-5)
    body += b"\xb8\xe8"+struct.pack("<i", target-(start+6)-5)[:3]
    # Embedded prefilter candidate constructed in a separate fixture whose
    # high displacement byte is the following nop-free zero byte.
    embedded = b"\xb8\xe8"+struct.pack("<i", target-(start+1)-5)+b"\xc3"
    jump = b"\xe9"+struct.pack("<i", target-start-5)+b"\xe8"
    assert raw_rel32_sites(body, start, {target}) == {start}
    assert raw_rel32_sites(embedded, start, {target}) == {start+1}
    assert not decoded_edges(cs, embedded, start, {target})[2]
    assert [e["kind"] for e in decoded_edges(cs, jump, start, {target})[2]] == ["jmp"]
    assert decoded_edges(cs, jump, start, {target})[1] == start+5
    assert decoded_edges(cs, body, start, {target})[2][0]["site"] == start
    return 6


def derive(archive, executable):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from capstone.x86_const import X86_OP_MEM, X86_REG_EBP
    raw = executable.read_bytes()
    capture.verify_archive(archive, json.loads(capture.REPORT.read_bytes())["source_member"], raw)
    _, take, *_ = capture.original_image(raw, capture.SYMBOLS)
    cs = Cs(CS_ARCH_X86, CS_MODE_32)
    cs.detail = True
    tested = selftest(cs)
    names, starts = defaultdict(set), defaultdict(set)
    for name, address, kind, storage, section in code_symbols(raw):
        if name == ".text":
            continue
        names[address].add(name.lstrip("_"))
        if name.startswith("_") and (kind & 32 or storage in (2, 3)):
            starts[section].add(address)
    for name, address in TARGETS.items():
        assert name in names[address], (name, address, sorted(names[address]))
    work_setters = {address for address, aliases in names.items() if "CHAR_setWorkInt" in aliases}
    assert work_setters
    removals = {TARGETS["MAP_removeObj"], TARGETS["endObjectOne"]}
    writes = work_setters | {TARGETS["CHAR_setCharPet"]}
    windows, unavailable = {}, []
    for section, addresses in sorted(starts.items()):
        ordered = sorted(addresses)
        if ordered:
            unavailable.append({"section": section, "start": ordered[-1], "reason": "last symbol has no next boundary"})
        for lo, hi in zip(ordered, ordered[1:]):
            if not 0 < hi-lo <= MAX_WINDOW:
                unavailable.append({"section": section, "start": lo, "end": hi, "reason": "span exceeds limit"})
                continue
            try:
                body = take(lo, hi-lo)
            except ValueError:
                unavailable.append({"section": section, "start": lo, "end": hi, "reason": "outside raw section"})
                continue
            windows[lo] = (hi, body)

    def scan(targets):
        matches, unresolved = [], []
        for lo, (hi, body) in sorted(windows.items()):
            potential = raw_rel32_sites(body, lo, targets)
            if not potential:
                continue
            insns, decoded_end, edges = decoded_edges(cs, body, lo, targets | writes)
            actual = [e for e in edges if e["target"] in targets]
            accepted_sites = {e["site"] for e in actual}
            missing = sorted(potential-accepted_sites)
            if missing or decoded_end != hi:
                unresolved.append({"start": lo, "end": hi, "decoded_end": decoded_end,
                                   "unconfirmed_raw_sites": missing})
            if actual:
                matches.append({"start": lo, "end": hi, "aliases": sorted(names[lo]),
                                "window_sha256": sha256(body).hexdigest(),
                                "decoded_end": decoded_end, "removal_or_caller_edges": actual,
                                "roster_or_work_setter_edges": [e for e in edges if e["target"] in writes]})
        return matches, unresolved

    first, first_unresolved = scan(removals)
    assert any(row["start"] == TARGETS["endObjectOne"] and
               any(e["target"] == TARGETS["MAP_removeObj"] for e in row["removal_or_caller_edges"])
               for row in first)
    # Second hop is restricted to the confirmed first-hop entries. Do not
    # identify a candidate as the inverse simply because two calls coexist.
    second_targets = {row["start"] for row in first}-removals
    second, second_unresolved = scan(second_targets)
    get_start = TARGETS["CHAR_getChar"]
    get_end, get_body = windows[get_start]
    insns, decoded_end, calls = decoded_edges(cs, get_body, get_start, set(names))
    frame_refs = [{"site": i.address, "displacement": op.mem.disp, "width": op.size}
                  for i in insns for op in i.operands
                  if op.type == X86_OP_MEM and op.mem.base == X86_REG_EBP
                  and not op.mem.index and op.mem.disp >= 8]
    prior = json.loads((Path(__file__).resolve().parents[1]/"evidence/source-screen/recovered25-native-follow-post-notice.json").read_bytes())
    observed = prior["cases"]["empty_notice0"]["next_dependencies"][0]
    assert observed["address"] == get_start
    assert prior["archive_sha256"] == capture.ARCHIVE_SHA and prior["executable_sha256"] == capture.EXE_SHA
    caller_lo = TARGETS["PET_dropPetFollow"]
    caller_hi, caller_body = windows[caller_lo]
    _, _, caller_edges = decoded_edges(cs, caller_body, caller_lo, {get_start})
    assert any(e["kind"] == "call" and e["site"]+5 == observed["return_site"] for e in caller_edges)
    return {"schema": "stoneage.pet.recovered25.native_follow_callers.r1",
            "archive_sha256": capture.ARCHIVE_SHA, "executable_sha256": capture.EXE_SHA,
            "synthetic_checks": tested, "bounded_symbol_windows": len(windows),
            "unavailable_windows": unavailable, "first_hop": first,
            "first_hop_unconfirmed": first_unresolved, "second_hop": second,
            "second_hop_unconfirmed": second_unresolved,
            "char_getchar": {"start": get_start, "end": get_end, "decoded_end": decoded_end,
                             "window_sha256": sha256(get_body).hexdigest(),
                             "ebp_positive_references": frame_refs, "direct_edges": calls,
                             "return_sites": [i.address for i in insns if i.mnemonic.startswith("ret")],
                             "observed_caller_dependency": observed, "caller_window_sha256": sha256(caller_body).hexdigest(),
                             "caller_edges": caller_edges},
            "scope": "COFF-bounded linear decode of near direct calls/jumps only; embedded bytes, indirect branches, unknown boundaries and other calling paths are not proven absent",
            "inverse_executed": False, "char_getchar_executed": False,
            "live_world_map_link_created": False, "official_closures": 0, "npc_locked": True}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--exe", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(derive(args.archive, args.exe), sort_keys=True))
