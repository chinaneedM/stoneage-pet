"""Run only the two authenticated master loaders against the saved file bytes.

The guest sees read-only stream shims and a bounded allocation arena. Its own
record parsing and index lookup execute in the CPU emulator.
"""
import argparse
from collections import Counter, defaultdict
import io
import json
from pathlib import Path
import re
import struct

from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_enemy_loader_preflight import derive as preflight
from tools.pet_recovered25_wild_birth_preflight import code_symbols, sha
from tools.pet_recovered25_wild_birth_replay import (
    CREATOR, END, RAW_ROLLS, map_image, replay, symbols,
)

STACK = 0x24000000
HEAP = 0x21000000
HEAP_SIZE = 0x1000000
STOP = STACK + 0x80
BOOTSTRAP = STACK + 0x400
PATH = STACK + 0x800
HANDLE = STACK + 0xc00
BUILTINS = {
    "_fopen": ("open_file", 2), "_fgets": ("read_line", 3), "_fseek": ("seek_file", 3),
    "_fclose": ("close_file", 1), "_allocateMemory": ("allocate", 1),
    "___getreent": ("get_reent", 0), "_fprintf": ("log", 0), "_atoi": ("atoi", 1),
    "_strcpy": ("strcpy", 2), "_strlen": ("strlen", 1),
}
PARSER_HELPERS = {
    "_dchop", "_replaceString", "_getStringFromIndexWithDelim_body",
    "_strcpysafe", "_strncpysafe", "_ScanOneByte",
}
NATIVE_WINDOWS = {
    "_ENEMYTEMP_initEnemy": (0x46a470, 0x46a970, "c26bf51b29ef90bd3ef96ae6495e3d588799b24631afdf93c5e9eaafd4cd598c"),
    "_ENEMY_initEnemy": (0x46aa60, 0x46b180, "f9d5b6499a59296fcb1f69ddcf0370bb985b73a9e624edb9bd1ce887782ca27f"),
}
TABLES = (
    ("_ENEMYTEMP_initEnemy", "enemybasefile", "ENEMYTEMP", 113),
    ("_ENEMY_initEnemy", "enemyfile", "ENEMY", 119),
)


def code_boundaries(raw, *, windows=NATIVE_WINDOWS, helpers=PARSER_HELPERS, builtins=BUILTINS):
    starts = defaultdict(set)
    functions = defaultdict(set)
    by_address = defaultdict(set)
    for name, address, kind, storage, section in code_symbols(raw):
        by_address[address].add(name)
        if name.startswith("_") and (kind & 0x20 or storage in (2, 3)):
            starts[section].add(address)
        if name in helpers or name in builtins:
            functions[name].add((address, section))

    adapters = {}
    allowed = [(begin, end) for begin, end, _ in windows.values()]
    for name, matches in functions.items():
        if len(matches) != 1:
            raise ValueError(f"ambiguous parser boundary {name}")
        address, section = next(iter(matches))
        if name in helpers:
            allowed.append((address, min(candidate for candidate in starts[section] if candidate > address)))
        else:
            adapters[address] = builtins[name]
    return tuple(allowed), adapters, by_address


class LoaderObservation:
    def __init__(self, cpu, allowed, adapters, names, *, heap_size=HEAP_SIZE):
        self.cpu = cpu
        self.allowed = allowed
        self.adapters = adapters
        self.names = names
        self.cursor = HEAP
        self.heap_end = HEAP + heap_size
        self.allocations = {}
        self.calls = Counter()
        self.active = None
        self.last_block = None
        self.block_limits = {}

    def ints(self, address, count=1):
        return struct.unpack(f"<{count}i", self.cpu.mem_read(address, 4 * count))

    def cstr(self, address, limit=2048):
        # Calls operate on committed spans in the authenticated image or arena.
        # Read small chunks so adjacent bytes outside the string need not be mapped.
        result = bytearray()
        while len(result) < limit:
            block_length = min(64, limit-len(result), 4096-(address & 4095))
            block = bytes(self.cpu.mem_read(address, block_length))
            end = block.find(b"\0")
            if end >= 0:
                return bytes(result) + block[:end]
            result.extend(block)
            address += block_length
        raise ValueError("unterminated original loader string")

    def open_file(self, path, mode):
        requested = self.cstr(path, 80)
        observed_mode = self.cstr(mode, 12)
        if requested != self.path or observed_mode not in (b"r", b"rt", b"rb") or self.active is not None:
            raise ValueError("unexpected guest file open")
        # Feed the exact bytes. The original dchop and delimiter helpers handle
        # line endings and parsing; the shim only supplies C stream reads.
        self.active = io.BytesIO(self.content)
        self.mode = observed_mode.decode("ascii")
        return HANDLE

    def stream(self, handle):
        if handle != HANDLE or self.active is None:
            raise ValueError("invalid guest stream handle")
        return self.active

    def read_line(self, destination, capacity, handle):
        if not 1 < capacity <= 4096:
            raise ValueError(f"unexpected fgets capacity {capacity}")
        line = self.stream(handle).readline(capacity-1)
        if not line:
            self.eof += 1
            return 0
        self.bytes_read += len(line)
        self.reads[capacity] += 1
        self.cpu.mem_write(destination, line+b"\0")
        return destination

    def seek_file(self, handle, offset, origin):
        self.stream(handle).seek(offset, origin)
        return 0

    def close_file(self, handle):
        self.stream(handle).close()
        self.active = None
        return 0

    def allocate(self, size):
        if size <= 0 or self.cursor+size > self.heap_end:
            raise ValueError(f"unexpected loader allocation size {size}")
        start = self.cursor
        self.allocations[start] = size
        self.cursor = (start+size+15)&~15
        return start

    def get_reent(self):
        return BOOTSTRAP

    def log(self):
        return 0

    def atoi(self, source):
        match = re.match(rb"\s*([+-]?[0-9]+)", self.cstr(source))
        value = int(match[1]) if match else 0
        if not -(1 << 31) <= value < (1 << 31):
            raise ValueError("atoi outside signed range")
        return value

    def strcpy(self, destination, source):
        self.cpu.mem_write(destination, self.cstr(source)+b"\0")
        return destination

    def strlen(self, source):
        return len(self.cstr(source))

    def hook(self, _machine, address, size, _data):
        if address in self.adapters:
            from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EIP, UC_X86_REG_ESP

            index = self.cpu.reg_read(UC_X86_REG_ESP)
            name, argc = self.adapters[address]
            return_address = self.ints(index)[0]
            if not any(lo < return_address <= hi for lo, hi in self.allowed):
                raise ValueError(f"unexpected adapter caller at {return_address:#x}")
            value = getattr(self, name)(*self.ints(index+4, argc))
            self.calls[name] += 1
            self.cpu.reg_write(UC_X86_REG_ESP, index+4)
            self.cpu.reg_write(UC_X86_REG_EAX, value & 0xffffffff)
            self.cpu.reg_write(UC_X86_REG_EIP, return_address)
            return
        end = self.block_limits.get(address)
        if end is None:
            end = max((hi for lo, hi in self.allowed if lo <= address < hi), default=0)
            self.block_limits[address] = end
        if address+size > end:
            raise ValueError(f"native loader left admitted code at {address:#x} "
                             f"{sorted(self.names[address])}, preceding block={self.last_block}")
        self.last_block = address

    def load(self, name, path, content):
        return self.run_loader(name, NATIVE_WINDOWS[name][0], path, content)

    def run_loader(self, name, entry, path, content, *, expected_allocations=1,
                   instruction_limit=250_000_000, minimum_stream_bytes=None):
        from unicorn import UcError
        from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EIP, UC_X86_REG_ESP

        self.path = path.encode("ascii")
        self.content = content
        self.reads = Counter()
        self.calls.clear()
        self.bytes_read, self.eof = 0, 0
        self.mode = None
        self.cpu.mem_write(PATH, self.path+b"\0")
        sp = STACK+0x1e000
        self.cpu.mem_write(sp, struct.pack("<II", STOP, PATH))
        self.cpu.reg_write(UC_X86_REG_ESP, sp)
        try:
            self.cpu.emu_start(entry, STOP, count=instruction_limit)
        except UcError as exc:
            pc = self.cpu.reg_read(UC_X86_REG_EIP)
            raise ValueError(f"{name} fault at {pc:#x}; adapters={dict(self.calls)}") from exc
        return_value = self.cpu.reg_read(UC_X86_REG_EAX)
        if minimum_stream_bytes is None:
            minimum_stream_bytes = len(content)*2
        if ((self.cpu.reg_read(UC_X86_REG_EIP), self.cpu.reg_read(UC_X86_REG_ESP)) != (STOP, sp+4)
                or self.active is not None or not return_value or self.calls["allocate"] != expected_allocations
                or self.calls["open_file"] != 1 or self.calls["seek_file"] != 1
                or self.calls["close_file"] != 1 or self.bytes_read < minimum_stream_bytes):
            raise AssertionError(f"{name} incomplete loader return: {return_value}, "
                                 f"adapters={dict(self.calls)}, bytes={self.bytes_read}")
        return {"native_return": return_value, "stream_bytes_read": self.bytes_read,
                "fgets_buffer_capacities": dict(self.reads), "fgets_eof_returns": self.eof,
                "open_mode": self.mode, "adapter_calls": dict(self.calls)}

    def read_record(self, pointer, count, key, prefix_length):
        size = self.allocations.get(pointer, 0)
        if not 0 < count <= 10000 or not size or size % count:
            raise ValueError(f"unexpected loaded table size {size}, count {count}")
        stride = size//count
        if not prefix_length*4 <= stride <= 8192:
            raise ValueError(f"unexpected loaded table stride {stride}")
        indices = [i for i in range(count) if self.ints(pointer+i*stride)[0] == key]
        if len(indices) != 1:
            raise ValueError(f"loaded record {key} did not resolve uniquely: {indices}")
        index = indices[0]
        return {"record_index": index, "record_stride_bytes": stride, "loaded_rows": count,
                "record_int_prefix": self.ints(pointer+index*stride, prefix_length)}


def derive(archive, exe, *, complete=False, capture_report=None):
    if capture_report is not None and not complete:
        raise ValueError("capture requires complete loaded-master creator return")
    from unicorn import Uc, UC_ARCH_X86, UC_HOOK_BLOCK, UC_MODE_32

    proof = preflight(archive, exe)
    source = proof["saved_source_inputs"]
    raw = exe.read_bytes()
    _, take, _, _, _ = capture.original_image(raw, capture.SYMBOLS)
    for name, (begin, end, expected_sha) in NATIVE_WINDOWS.items():
        window = proof["original_loader_windows"][name]
        if (window["start"], window["next_symbol"], sha(take(begin, end-begin))) != (
                hex(begin), hex(end), expected_sha):
            raise ValueError(f"native loader code differs: {name}")
    cpu = Uc(UC_ARCH_X86, UC_MODE_32)
    map_image(cpu, raw)
    cpu.mem_map(STACK, 0x20000)
    cpu.mem_map(HEAP, HEAP_SIZE)
    observer = LoaderObservation(cpu, *code_boundaries(raw))
    loader_hook = cpu.hook_add(UC_HOOK_BLOCK, observer.hook)
    globals_ = symbols(raw)
    records = {}
    for name, config_key, prefix, key in TABLES:
        path = source["configured"][config_key]
        observed = observer.load(name, path, (exe.parent / path).read_bytes())
        pointer = observer.ints(globals_[prefix+"_enemy"])[0]
        count = observer.ints(globals_[prefix+"_enemynum"])[0]
        records[prefix] = {**observed, **observer.read_record(pointer, count, key, 33 if prefix=="ENEMYTEMP" else 12)}
    enemy_record = records["ENEMY"]["record_int_prefix"]
    base_record = records["ENEMYTEMP"]["record_int_prefix"]
    enemy_expected = source["instance"]["values"]
    base_expected = source["template"]["values"]
    if [enemy_record[k] for k in (0, 1, 2, 3, 6, 7, 10)] != [
            enemy_expected[k] for k in ("ID", "TEMPNO", "LV_MIN", "LV_MAX", "TACTICS", "EXP", "PETFLG")]:
        raise AssertionError(f"native instance field projection differs: {enemy_record}")
    if [base_record[k] for k in (0, 1, 3, 4, 5, 6, 7, 8, 30, 31)] != [
            base_expected[k] for k in ("TEMPNO", "INITNUM", "BASEVITAL", "BASESTR",
                                       "BASETGH", "BASEDEX", "MODAI", "GET", "IMGNUMBER", "PETFLG")]:
        raise AssertionError(f"native template field projection differs: {base_record}")
    cpu.hook_del(loader_hook)
    if sha(take(CREATOR, END-CREATOR)) != "272ea96beb6b4209879d853a08d75d1331726c501dff585b2d858c1e7579dc0b":
        raise ValueError("original creator code differs")
    loaded_globals = {name: observer.ints(address)[0] for name, address in globals_.items()}
    tables_before = {pointer: sha(bytes(cpu.mem_read(pointer, size)))
                     for pointer, size in observer.allocations.items()}
    case = {
        "level_min": enemy_record[2], "level_max": enemy_record[3], "baselevel": 0,
        "init_num": base_record[1], "lvup_point": base_record[2],
        "base": list(base_record[3:7]), "modai": base_record[7],
        "raw_rand": list(RAW_ROLLS)*3,
    }
    continuation = None
    if complete:
        from tools.pet_recovered25_wild_creation_return import CompleteCreation
        stride = records["ENEMY"]["record_stride_bytes"]
        start = loaded_globals["ENEMY_enemy"] + records["ENEMY"]["record_index"] * stride
        continuation = CompleteCreation(take, (), {
            "tactics": enemy_record[6], "pet_flag": enemy_record[10],
            "capture_default": base_record[8],
        }, loaded_variant=(start, start + stride))
    birth = replay(raw, globals_, case, continuation=continuation,
                   loaded=(cpu, records["ENEMY"]["record_index"], base_record[0]))
    if (any(observer.ints(globals_[key])[0] != value for key, value in loaded_globals.items())
            or any(sha(bytes(cpu.mem_read(pointer, observer.allocations[pointer]))) != digest
                   for pointer, digest in tables_before.items())):
        raise AssertionError("original creator changed the loaded master tables")
    creation = birth.pop("creation", None)
    report = {
        "schema": "stoneage.pet.recovered25.enemy_loader_replay.r1",
        "exe_sha256": proof["exe_sha256"], "archive_sha256": proof["archive_sha256"],
        "saved_source_inputs": source, "loaded_records": records,
        "actual_master_loader_executed": True, "original_creator_executed_with_loaded_tables": True,
        "native_allocation_boundary_reached": True, "native_allocation_executed": False,
        "scripted_raw_rng": True, "name_copy_adapter": True, "default_record_adapter": True, "loaded_master_tables_unchanged": True,
        "birth_preallocation": birth,
        "full_original_process_started": False, "historical_official_deployment_verified": False,
        "original_assets_published": False, "official_closures": 0,
    }
    if complete:
        import hashlib
        prior_path = Path(__file__).resolve().parents[1] / "evidence/source-screen/recovered25-loaded-master-creator-bridge.json"
        prior = prior_path.read_bytes()
        blob = hashlib.sha1(b"blob "+str(len(prior)).encode()+b"\0"+prior).hexdigest()
        if blob != "95a5163ed2690dd911ee56c33d752c21969236f3":
            raise AssertionError("accepted loaded bridge identity differs")
        if json.loads(json.dumps(report)) != json.loads(prior):
            raise AssertionError("loaded inputs or original preallocation changed")
        if creation is None or not creation["full_return"]["actual_return"]:
            raise AssertionError("complete native return missing")
        report.update(schema="stoneage.pet.recovered25.loaded_master_creation_return.r1",
                      native_allocation_executed=True, native_default_executed=True,
                      default_record_adapter=False, complete_ordinary_creator_return_verified=True,
                      native_compliance_and_hp_setter_executed=True,
                      accepted_bridge_git_blob=blob, creation=creation,
                      equipment_or_drop_cases_verified=False,
                      natural_rng_distribution_verified=False)
    if capture_report is not None:
        from tools.pet_recovered25_wild_to_owned_capture import derive_loaded_capture
        source_record = bytes(continuation.cpu.mem_read(
            continuation.record(continuation.index), capture.CHAR_STRIDE))
        result = derive_loaded_capture(raw, source_record, report)
        capture_report.write_text(json.dumps(result, indent=2, sort_keys=True)+"\n", encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--complete", action="store_true",
                        help="extend exact loaded master replay to ordinary creator return")
    parser.add_argument("--capture-report", type=Path,
                        help="also replay capture from the complete real generated record")
    args = parser.parse_args()
    print(json.dumps(derive(args.archive, args.exe, complete=args.complete,
                            capture_report=args.capture_report), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
