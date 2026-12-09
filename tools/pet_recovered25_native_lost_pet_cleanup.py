"""Bounded original lost-pet cleanup on the suspended watch fixture."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

from tools import pet_recovered25_native_lost_pet_save as save
from tools import pet_recovered25_native_follow_placement as placement
from tools import pet_recovered25_native_map_link_fixture as map_fixture
from tools import pet_recovered25_native_pickup_fixture as pickup
from tools import stoneage_capture_roster_source as capture

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "evidence/source-screen/recovered25-native-lost-pet-save-r1.json"
BASELINE_SHA = "4adc8153b4c51c32c963223ee61ebe8015988501e2ed6920d1690266a7646b85"
CLEANUP = (4441616, 4441696, "0d2b40171c96085d3ad59f28ee178e012deb0c39c60946f0de6f4c4cc697d4ad")
CASES = ("serializer_empty", "rewrite_denied", "existing_then_rewrite", "write_and_close_error")
NATIVE = {
    "CHAR_CharaDelete", "CHAR_ObjectDelete", "endObjectOne", "MAP_removeObj",
    "CHAR_endCharOneArray", "CHAR_endCharData", "CHAR_getCharPointer",
    "CHAR_removeHaveItem", "CHAR_removeHavePoolItem",
    "CHAR_CHECKINDEX", "CHAR_getInt", "CHAR_getIntStrict", "CHAR_getWorkInt",
    "OBJECT_getType", "OBJECT_getIndex", "OBJECT_getFloor", "OBJECT_getX", "OBJECT_getY",
    "CHECKOBJECT", "CHECKOBJECTUSE",
}


def observe(archive, executable, *, post_cleanup_pickup=False):
    from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE
    from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EIP, UC_X86_REG_ESP

    baseline = BASELINE.read_bytes()
    if sha256(baseline).hexdigest() != BASELINE_SHA:
        raise ValueError("Original cleanup boundary report has changed")
    previous = json.loads(baseline)
    _, take, names, starts, cs = pickup.setup(archive, executable)
    edges = {}
    operations = set()
    pinned = {lo: (hi, digest) for lo, hi, digest in (CLEANUP, pickup.DELETE, pickup.ENDOBJECT, pickup.REMOVE)}
    fingerprints = {}
    for addresses in starts.values():
        ordered = sorted(addresses)
        for lo, hi in zip(ordered, ordered[1:]):
            if not names[lo] & NATIVE:
                continue
            body = take(lo, hi - lo)
            digest = sha256(body).hexdigest()
            if lo in pinned and pinned[lo] != (hi, digest):
                raise ValueError(f"Original cleanup window mismatch at {lo:#x}")
            instructions, end, calls = pickup.decoded_edges(cs, body, lo, set(names))
            if end != hi:
                raise ValueError(f"Incomplete original cleanup helper window at {lo:#x}")
            operations.update(i.address for i in instructions)
            for call in calls:
                if call["kind"] == "call":
                    edges[call["target"], call["site"] + 5] = sorted(names[call["target"]])
            fingerprints[lo] = {"names": sorted(names[lo]), "end": hi, "sha256": digest}
    if not set(pinned) <= fingerprints.keys():
        raise ValueError("Missing an accepted original cleanup window")
    if "CHAR_ObjectDelete" not in edges.get((pickup.DELETE[0], 4441668), ()):
        raise ValueError("Expected original character-to-object call is absent")

    stride = capture.CHAR_STRIDE
    work = capture.WORK_OFFSET
    pet = placement.POOL + placement.PET * stride
    owner = placement.POOL + placement.OWNER * stride
    obj = placement.OBJECTS + 2 * placement.OBJECT_STRIDE
    tile = map_fixture.TILES + 4 * (122 * map_fixture.WIDTH + 121)
    stack = placement.STACK
    stack_end = stack + 0x10000

    def cleanup(cpu, boundary):
        initial_sp = cpu.reg_read(UC_X86_REG_ESP)
        resume_at = boundary["return_site"]

        def words(at, n=1):
            return struct.unpack(f"<{n}I", cpu.mem_read(at, 4*n))

        def read(at, size):
            return bytes(cpu.mem_read(at, size))

        if (boundary["address"], resume_at) != (CLEANUP[0], 4657993):
            raise ValueError("Unexpected original watcher cleanup caller")
        if words(initial_sp, 2) != (resume_at, placement.PET):
            raise ValueError("Original watcher passed an unexpected actor")

        def snapshot():
            return {
                "pet_active": words(pet)[0],
                "pet_object": words(pet+work+0x46*4)[0],
                "owner_follow": words(owner+work+0x74*4)[0],
                "owner_roster": list(words(owner+placement.ROSTER, 5)),
                "object_in_use": words(obj)[0],
                "tile_link": words(tile)[0],
                "tile_node": list(words(map_fixture.NEW, 2)),
                "pet_sha256": sha256(read(pet, stride)).hexdigest(),
                "owner_sha256": sha256(read(owner, stride)).hexdigest(),
                "unrelated_actor_sha256": sha256(read(placement.POOL+3*stride, stride)).hexdigest(),
            }

        before = snapshot()
        if (before["pet_active"], before["pet_object"], before["object_in_use"], before["tile_link"],
            before["tile_node"]) != (1, 2, 1, map_fixture.NEW, [2, 0]):
            raise ValueError("Historical placement object is not the expected isolated single-node fixture")
        calls, writes, controlled, stops = [], [], [], []
        freed = []

        def dispatch(machine, addr, size, _):
            if addr == resume_at:
                machine.emu_stop()
                return
            if addr in operations:
                if addr in fingerprints:
                    sp = machine.reg_read(UC_X86_REG_ESP)
                    calls.append({"address": addr, "names": fingerprints[addr]["names"],
                                  "args": list(words(sp+4, 4 if addr == pickup.REMOVE[0] else 1))})
                return
            sp = machine.reg_read(UC_X86_REG_ESP)
            ret, first = words(sp, 2)
            aliases = edges.get((addr, ret), ())
            if "freeMemory" in aliases and first == map_fixture.NEW and not freed:
                freed.append(first)
                result = 0
            elif "CHAR_sendCDArroundChar_Main" in aliases and words(sp+4, 4) == (20, 121, 122, 2):
                result = 0
            elif "ITEM_endExistItemsOne" in aliases and first in (0, 0xFFFFFFFF):
                # Item table access remains controlled. The fixture's untouched
                # inventory words are zero, not attributed to an original pet.
                result = 0
            elif "getreent" in aliases:
                result = stack+0x200
            elif "fprintf" in aliases:
                result = 0
            else:
                stops.append({"kind": "unadmitted_dependency", "address": addr, "return_site": ret,
                              "names": sorted(aliases or names.get(addr, ())), "first_argument": first})
                machine.emu_stop()
                return
            controlled.append({"names": list(aliases), "return_site": ret, "first_argument": first})
            machine.reg_write(UC_X86_REG_EAX, result)
            machine.reg_write(UC_X86_REG_ESP, sp+4)
            machine.reg_write(UC_X86_REG_EIP, ret)

        def write(_machine, _access, addr, size, value, _):
            if stack <= addr <= stack_end-size:
                return
            if pet <= addr <= pet+stride-size:
                area, offset = "pet", addr-pet
            elif owner <= addr <= owner+stride-size:
                area, offset = "owner", addr-owner
            elif size == 4 and addr in (obj, tile, map_fixture.NEW+4):
                area, offset = {obj: ("object_use", 0), tile: ("tile_head", 0),
                                map_fixture.NEW+4: ("tile_node_next", 4)}[addr]
            else:
                stops.append({"kind": "unadmitted_write", "address": addr, "size": size})
                raise ValueError("Original cleanup attempted a write outside the explicit fixture")
            writes.append({"area": area, "offset": offset, "size": size,
                           "before": int.from_bytes(read(addr, size), "little"),
                           "after": value & ((1 << (8*size))-1)})

        hooks = (cpu.hook_add(UC_HOOK_CODE, dispatch), cpu.hook_add(UC_HOOK_MEM_WRITE, write))
        error = None
        try:
            cpu.emu_start(CLEANUP[0], resume_at, count=50000)
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
        finally:
            for hook in hooks:
                cpu.hook_del(hook)
        returned = (not stops and error is None and cpu.reg_read(UC_X86_REG_EIP) == resume_at
                    and cpu.reg_read(UC_X86_REG_ESP) == initial_sp+4)
        return {"returned": returned, "return": cpu.reg_read(UC_X86_REG_EAX) if returned else None,
                "calls": calls, "writes": writes, "controlled": controlled, "stops": stops, "error": error,
                "freed_node_requests": freed, "before": before, "after": snapshot()}

    result = save.observe(archive, executable, cleanup_observer=cleanup, selected_cases=CASES, post_cleanup_pickup=post_cleanup_pickup)
    for label, case in result["cases"].items():
        old = previous["cases"][label]
        if (case["lost_pet_probe"], case["before_lost_pet_save"], case["after_lost_pet_save"],
            case["cleanup_boundary"]) != (old["lost_pet_probe"], old["before_lost_pet_save"],
                                          old["after_lost_pet_save"], old["boundaries"][0]):
            raise ValueError(f"Original save or caller boundary diverged for {label}")
    result.update(schema="stoneage.pet.recovered25.native_lost_pet_cleanup.r1", baseline_sha256=BASELINE_SHA,
                  cleanup_windows=fingerprints, scope="Original watch, save and admitted cleanup bodies run on one isolated fixture per case. File functions, notices, logs and release notifications are controlled; no live world or actual persistence.")
    if post_cleanup_pickup:
        result.update(schema="stoneage.pet.recovered25.native_post_cleanup_pickup.r1", scope="Original watcher and cleanup followed by an explicitly invoked original implicit pickup on the same actor/map fixture. The automatic owner-action trigger, actual file persistence and live deployment remain unverified.")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--post-cleanup-pickup", action="store_true")
    args = parser.parse_args()
    print(json.dumps(observe(args.archive, args.exe, post_cleanup_pickup=args.post_cleanup_pickup), sort_keys=True))
