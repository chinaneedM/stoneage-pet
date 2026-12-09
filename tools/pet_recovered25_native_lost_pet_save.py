"""Observe the original lost-pet routine at the existing watch boundary.

The x86 body and return execute in the isolated character fixture. Record
serialization, formatting, and file operations use controlled synthetic data.
This probe creates no pet file and does not implement a game save format.
"""

import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import struct

from tools import pet_recovered25_native_follow_placement as placement
from tools import pet_recovered25_native_follow_watch as watch
from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_wild_birth_preflight import code_symbols

ROOT = Path(__file__).resolve().parents[1]
STATIC_REPORT = ROOT / "evidence/source-screen/recovered25-follow-lifecycle-static-r1.json"
STATIC_SHA256 = "31afbe235f1ac2eac395acc6cf4bd79d20f0cb5a02599f57e22d7cfb86029a77"
EMPTY_SENTINEL = 5852657
CASES = {
    "serializer_empty": {"serialized": False},
    "missing_then_rewrite": {"readable": False},
    "existing_then_rewrite": {"readable": True},
    "rewrite_denied": {"readable": True, "writable": False},
    "write_error": {"readable": True, "write_error": True},
    "close_error": {"readable": True, "close_error": True},
    "write_and_close_error": {"readable": True, "write_error": True, "close_error": True},
}


def observe(archive, executable, *, cleanup_observer=None, selected_cases=CASES, post_cleanup_pickup=False):
    from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE
    from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EIP, UC_X86_REG_ESP

    baseline = STATIC_REPORT.read_bytes()
    if sha256(baseline).hexdigest() != STATIC_SHA256:
        raise ValueError("Unexpected accepted lost-pet source-screen hash")
    original = json.loads(baseline)
    lost = original["windows"]["lost_pet"]
    call = original["windows"]["watch"]["lost_pet_call"]
    entry, end = lost["start"], lost["end"]
    archive_runner = watch.derive(archive, executable, return_trial=True)
    raw = executable.read_bytes()
    _, take, *_ = capture.original_image(raw, capture.SYMBOLS)
    if sha256(take(entry, end - entry)).hexdigest() != lost["sha256"]:
        raise ValueError("Original lost-pet function window mismatch")

    starts = defaultdict(set)
    native_starts = {}
    for name, address, kind, storage, section in code_symbols(raw):
        if name.startswith("_") and (kind & 32 or storage in (2, 3)):
            starts[section].add(address)
            if name.lstrip("_") in {"chkstk", "CHAR_CHECKINDEX"}:
                native_starts[address] = section
    if set(native_starts) != {5614944, 4381024}:
        raise ValueError("Unexpected native validation or stack-probe addresses")
    native_windows = [(entry, end), *[(a, min(x for x in starts[s] if x > a))
                                     for a, s in native_starts.items()]]
    edges = {(e["target"], e["site"] + 5): e["names"] for e in lost["direct_edges"]}
    stack = placement.STACK
    stack_end = stack + 0x10000
    read_handle, write_handle, diag_handle = 11, 12, 13
    previous_line = b"existing fixture record\n"
    new_record = b"new fixture record"
    buffer = stack + 0x200

    def probe(cpu, boundary, *, serialized=True, readable=False, writable=True,
              write_error=False, close_error=False):
        resume_at = boundary["return_site"]
        original_sp = cpu.reg_read(UC_X86_REG_ESP)
        if (boundary["address"], resume_at) != (entry, call["site"] + 5):
            raise ValueError("Unexpected caller at the suspended lost-pet boundary")

        def words(address, count):
            return struct.unpack(f"<{count}I", cpu.mem_read(address, count * 4))

        args = words(original_sp, 3)
        if args != (resume_at, watch.PET, 1):
            raise ValueError("Original watch did not pass the expected pet and loss type")
        if bytes(cpu.mem_read(EMPTY_SENTINEL, 1)) != b"\0":
            raise ValueError("The original serializer sentinel is no longer empty")

        def put(address, data):
            if not stack <= address <= address + len(data) <= stack_end:
                raise ValueError("Controlled response would write outside the emulated stack")
            cpu.mem_write(address, data)

        def stack_string(address, limit=2048):
            if not stack <= address < stack_end:
                raise ValueError("Unexpected synthetic string address")
            data = bytes(cpu.mem_read(address, min(stack_end - address, limit)))
            result, separator, _ = data.partition(b"\0")
            if not separator:
                raise ValueError("Unterminated synthetic string")
            return result

        put(buffer, b"fixture-serialized\0")
        put(buffer + 64, b"fixture-owner\0")
        put(buffer + 128, b"fixture-id\0")
        put(buffer + 192, b"fixture-pet\0")
        put(buffer + 256 + 12, struct.pack("<I", diag_handle))
        attempts, boundaries = [], []
        read_calls = 0
        actor_bytes = 4 * capture.CHAR_STRIDE
        actors_before = bytes(cpu.mem_read(placement.POOL, actor_bytes))
        objects_before = bytes(cpu.mem_read(placement.OBJECTS, 4096))

        def dispatch(machine, address, size, _):
            nonlocal read_calls
            if address == resume_at:
                machine.emu_stop()
                return
            if any(lo <= address and address + size <= hi for lo, hi in native_windows):
                return
            sp = machine.reg_read(UC_X86_REG_ESP)
            ret, a, b, c = words(sp, 4)
            aliases = edges.get((address, ret), [])
            label = next(iter(aliases), "unknown")
            detail = {}
            if label == "CHAR_makePetStringFromPetIndex" and a == watch.PET:
                result = buffer if serialized else EMPTY_SENTINEL
            elif label == "CHAR_getChar" and ret in (4483177, 4483222, 4483295):
                result = buffer + {4483177: 64, 4483222: 128, 4483295: 192}[ret]
            elif label == "CHAR_getInt" and (a, b) == (watch.PET, 8):
                result = 60
            elif label == "time" and a == 0:
                result = 123460389
            elif label == "sprintf" and ret in (4483431, 4483495):
                content = new_record if ret == 4483431 else b"fixture-destination"
                if ret == 4483431:
                    type_argument, = words(sp + 40, 1)
                    detail["type_argument"] = type_argument
                    detail["controlled_level"] = 60
                put(a, content + b"\0")
                result = len(content)
            elif label == "memcpy" and (b, c) == (5676904, 20480):
                put(a, bytes(machine.mem_read(b, c)))
                result = a
            elif label == "fopen" and ret in (4483518, 4483650):
                if stack_string(a) != b"fixture-destination":
                    raise ValueError("Unexpected emulated file destination")
                if ret == 4483518:
                    detail["operation"] = "open_existing"
                    result = read_handle if readable else 0
                else:
                    detail["operation"] = "open_rewrite"
                    result = write_handle if writable else 0
            elif label == "fgets" and (b, c) == (2048, read_handle):
                read_calls += 1
                if read_calls == 1:
                    put(a, previous_line + b"\0")
                    result = a
                else:
                    result = 0
                detail["line_available"] = bool(result)
            elif label == "strcpy":
                put(a, stack_string(b) + b"\0")
                result = a
            elif label == "getreent":
                result = buffer + 256
            elif label == "fputs" and b == write_handle:
                detail["prior_row_matches_fixture"] = stack_string(a) == previous_line
                result = -1 if write_error else 0
            elif label == "fprintf" and a in (diag_handle, write_handle):
                detail["operation"] = "write_new_row" if a == write_handle else "diagnostic"
                if a == write_handle:
                    detail["new_row_matches_fixture"] = stack_string(c) == new_record
                result = -1 if write_error and a == write_handle else 0
            elif label == "fclose" and a in (read_handle, write_handle):
                detail["operation"] = "close_existing" if a == read_handle else "close_rewrite"
                result = -1 if close_error and a == write_handle else 0
            else:
                boundaries.append({"kind": "unadmitted_call", "address": address, "return_site": ret,
                                   "names": aliases})
                machine.emu_stop()
                return
            attempts.append({"name": label, "return_site": ret, "return": result, **detail})
            machine.reg_write(UC_X86_REG_EAX, result & 0xFFFFFFFF)
            machine.reg_write(UC_X86_REG_EIP, ret)
            machine.reg_write(UC_X86_REG_ESP, sp + 4)

        def guard(machine, access, address, size, value, _):
            if stack <= address <= address + size <= stack_end:
                return
            boundaries.append({"kind": "native_write_outside_stack", "address": address, "size": size})
            raise RuntimeError("Original lost-pet routine attempted a write outside the fixture stack")

        hooks = (cpu.hook_add(UC_HOOK_CODE, dispatch), cpu.hook_add(UC_HOOK_MEM_WRITE, guard))
        error = None
        try:
            cpu.emu_start(entry, resume_at, count=50000)
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
        finally:
            for hook in hooks:
                cpu.hook_del(hook)
        returned = (not boundaries and error is None and cpu.reg_read(UC_X86_REG_EIP) == resume_at
                    and cpu.reg_read(UC_X86_REG_ESP) == original_sp + 4)
        return {
            "returned": returned,
            "result": cpu.reg_read(UC_X86_REG_EAX) if returned else None,
            "caller_args": list(args[1:]),
            "controlled_calls": attempts,
            "boundaries": boundaries,
            "error": error,
            "actor_pool_unchanged": actors_before == bytes(cpu.mem_read(placement.POOL, actor_bytes)),
            "objects_unchanged": objects_before == bytes(cpu.mem_read(placement.OBJECTS, 4096)),
        }

    cases = {}
    for label in selected_cases:
        settings = CASES[label]
        cases[label] = archive_runner(
            3600, owner_work83=0,
            lost_observer=lambda cpu, boundary: probe(cpu, boundary, **settings),
            cleanup_observer=cleanup_observer, post_cleanup_pickup=post_cleanup_pickup,
        )
    return {
        "schema": "stoneage.pet.recovered25.native_lost_pet_save.r1",
        "archive_sha256": original["archive_sha256"],
        "executable_sha256": original["executable_sha256"],
        "static_report_sha256": STATIC_SHA256,
        "cases": cases,
        "scope": "Original watcher and lost-pet function on a single historical fixture. Serializer, record text and file I/O were controlled. No file writes, live game, or official closure.",
        "official_closures": 0,
        "npc_locked": True,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--exe", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(observe(args.archive, args.exe), sort_keys=True))
