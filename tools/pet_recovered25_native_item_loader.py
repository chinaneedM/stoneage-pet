"""Replay the exact itemset scan and a bounded native reward-item load."""

import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_enemy_loader_replay import (
    BUILTINS, HEAP, PARSER_HELPERS, STACK, LoaderObservation, code_boundaries,
)
from tools.pet_recovered25_native_item_factory import (
    ITEM_ID, LOADER_WINDOW, TABLE_INDEX, LoadedItemTables, derive as observe_factory,
)
from tools.pet_recovered25_wild_birth_replay import map_image


ROOT = Path(__file__).resolve().parents[1]
ITEM_HEAP_SIZE = 32 * 1024 * 1024
TABLE_STRIDE = 2184
LOADER_SHA256 = "ac30601ed06f17f49c3f1b43399d167346a3cf8414c5ea00cc65ae03256d205c"
ITEM_HELPERS = PARSER_HELPERS | {
    "_ITEM_getRandomValue", "_ITEM_isstring1or0", "_ITEM_checkString", "_isstring1or0",
}
ITEM_BUILTINS = {**BUILTINS, "_memset": ("memset", 3), "_memcpy": ("memcpy", 3),
                 "_strstr": ("strstr", 2), "_strcasecmp": ("strcasecmp", 2), "_fwrite": ("log", 0)}
FIELDS = ("id", "imagenumber", "cost", "type", "fieldtype", "target", "level")
DELIMITED_FIELD = 0x407090
ITEM_FIELD_RETURN = 0x4F9780
SEPARATOR_ADDRESS = 0x5A4BA8
REWARD_WINDOW = range(19620, 19633)


class ItemLoaderObservation(LoaderObservation):
    def __init__(self, cpu, allowed, adapters, names, second_pass):
        super().__init__(cpu, allowed, adapters, names, heap_size=ITEM_HEAP_SIZE)
        self.second_pass = second_pass
        self.rewound = False
        self.line_number = 0
        self.fields = ()
        self.fields_address = None
        self.pending_field = None
        self.native_lines = set()
        self.native_field_count = 0

    def seek_file(self, handle, offset, origin):
        self.line_number = 0
        result = super().seek_file(handle, offset, origin)
        if offset or origin or self.rewound:
            raise ValueError("unexpected rewind before the bounded item replay")
        self.active.close()
        self.active = io.BytesIO(self.second_pass[1])
        self.rewound = True
        return result

    def read_line(self, destination, capacity, handle):
        result = super().read_line(destination, capacity, handle)
        if result:
            self.line_number += 1
        self.fields_address = None
        return result

    def hook(self, machine, address, size, data):
        if address == ITEM_FIELD_RETURN and self.pending_field is not None:
            from unicorn.x86_const import UC_X86_REG_EAX

            destination, expected = self.pending_field
            self.pending_field = None
            if machine.reg_read(UC_X86_REG_EAX) != 1 or self.cstr(destination) != expected:
                raise AssertionError(f"native field disagrees at itemset line {self.line_number}")
        if address == DELIMITED_FIELD:
            from unicorn.x86_const import UC_X86_REG_ESP

            sp = machine.reg_read(UC_X86_REG_ESP)
            ret, source, delimiter, column, destination, capacity = self.ints(sp, 6)
            if ret == ITEM_FIELD_RETURN:
                if delimiter != SEPARATOR_ADDRESS or capacity != 256 or not STACK <= destination <= STACK+0x20000-capacity:
                    raise ValueError("unexpected original outer item field call")
                if self.fields_address != source:
                    line = self.cstr(source)
                    line.decode("cp950", errors="strict")
                    self.fields = line.split(b",")
                    if len(self.fields) != 94:
                        raise ValueError(f"unexpected field width at itemset line {self.line_number}")
                    self.fields_address = source
                if not 1 <= column <= len(self.fields) or len(self.fields[column-1]) >= capacity:
                    raise ValueError("item field outside observed delimiter contract")
                self.pending_field = destination, self.fields[column-1]
                self.native_lines.add(self.second_pass[0][self.line_number-1])
                self.native_field_count += 1
        super().hook(machine, address, size, data)

    def memset(self, destination, fill, size):
        if fill != 0 or size != 1920 or not STACK <= destination <= STACK+0x20000-size:
            raise ValueError("unexpected native row initialization")
        self.cpu.mem_write(destination, bytes(size))
        return destination

    def memcpy(self, destination, source, size):
        table_size = self.allocations.get(HEAP, 0)
        if (size != 1920 or not HEAP <= destination <= HEAP+table_size-size
                or not STACK <= source <= STACK+0x20000-size):
            raise ValueError("unexpected native row copy")
        self.cpu.mem_write(destination, bytes(self.cpu.mem_read(source, size)))
        return destination

    def strstr(self, source, needle):
        index = self.cstr(source).find(self.cstr(needle))
        return source+index if index >= 0 else 0

    def strcasecmp(self, first, second):
        a, b = self.cstr(first).lower(), self.cstr(second).lower()
        return (a > b) - (a < b)


def read_source(executable, binding):
    setup = (executable.parent / "setup.cf").read_bytes()
    if sha256(setup).hexdigest() != binding["setup_cf_sha256"]:
        raise ValueError("setup.cf is not the accepted archive member")
    options = {}
    keys = (b"itemset6file", b"topdir")
    for line_no, line in enumerate(setup.splitlines(), 1):
        key, separator, value = line.split(b"#", 1)[0].partition(b"=")
        key = key.strip()
        if separator and key in keys:
            name = key.decode("ascii")
            if name in options or {"line": line_no, "value": value.strip().decode("ascii")} != binding["setup_"+name]:
                raise ValueError(f"unexpected setup entry {name}")
            options[name] = value.strip().decode("ascii")
    if options != {"topdir": ".", "itemset6file": "data/itemset.txt"}:
        raise ValueError("native item source selection differs")
    data = (executable.parent / options["itemset6file"]).read_bytes()
    if sha256(data).hexdigest() != binding["source_itemset_member_sha256"]:
        raise ValueError("itemset.txt is not the accepted archive member")
    return options["topdir"]+"/"+options["itemset6file"], data


def derive(archive, executable, *, dispatch_probe=False):
    from unicorn import Uc, UC_ARCH_X86, UC_HOOK_BLOCK, UC_MODE_32

    raw = executable.read_bytes()
    capture.verify_archive(archive, json.loads(capture.REPORT.read_bytes())["source_member"], raw)
    _, take, *_ = capture.original_image(raw, capture.SYMBOLS)
    receipt = json.loads((ROOT / "evidence/source-screen/recovered25-native-item-factory-acceptance.json").read_bytes())
    binding = receipt["next_source_binding"]
    if sha256(raw).hexdigest() != binding["source_executable_sha256"]:
        raise ValueError("item loader executable fingerprint changed")
    path, data = read_source(executable, binding)
    source_rows = data.splitlines(keepends=True)
    records = {}
    for line, text in enumerate(source_rows, 1):
        text = text.rstrip(b"\r\n")
        if text and not text.startswith(b"#"):
            fields = text.split(b",")
            if len(fields) != 94:
                raise ValueError(f"unexpected source record at line {line}")
            item = int(fields[16])
            if item in records:
                raise ValueError(f"duplicate source item {item} at line {line}")
            records[item] = line, fields
    selection = {item: records[item] for item in REWARD_WINDOW}
    selected_lines = tuple(sorted(line for line, _ in selection.values()))
    second_pass = selected_lines, b"".join(source_rows[line-1] for line in selected_lines)
    second_pass_bytes = len(second_pass[1])
    start, end = LOADER_WINDOW
    if sha256(take(start, end-start)).hexdigest() != LOADER_SHA256:
        raise ValueError("original item loader window changed")
    allowed, adapters, names = code_boundaries(raw, windows={"loader": (start, end, LOADER_SHA256)},
                                              helpers=ITEM_HELPERS, builtins=ITEM_BUILTINS)
    if "_ITEM_readItemConfFile" not in names[start]:
        raise ValueError("original item loader symbol missing")
    cpu = Uc(UC_ARCH_X86, UC_MODE_32)
    map_image(cpu, raw)
    cpu.mem_map(STACK, 0x20000)
    cpu.mem_map(HEAP, ITEM_HEAP_SIZE)
    observer = ItemLoaderObservation(cpu, allowed, adapters, names, second_pass)
    hook = cpu.hook_add(UC_HOOK_BLOCK, observer.hook)
    try:
        observation = observer.run_loader("ITEM_readItemConfFile", start, path, data,
                                          expected_allocations=2,
                                          minimum_stream_bytes=len(data)+second_pass_bytes)
    finally:
        cpu.hook_del(hook)

    index, table, id_limit = observer.ints(TABLE_INDEX, 3)
    if observer.allocations.get(index) != id_limit*8 or table != HEAP:
        raise ValueError("unexpected native index and table extents")
    index_bytes = bytes(cpu.mem_read(index, id_limit*8))
    table_size = observer.allocations[table]
    if table_size % TABLE_STRIDE:
        raise ValueError("unexpected native table stride")
    table_bytes = bytes(cpu.mem_read(table, table_size))
    positions = {}
    for item, (flag, row) in enumerate(struct.iter_unpack("<II", index_bytes)):
        if flag not in (0, 1) or (flag and not 0 <= row < table_size//TABLE_STRIDE):
            raise ValueError("invalid native index entry")
        if flag:
            assert struct.unpack_from("<I", table_bytes, row*TABLE_STRIDE)[0] == item
            positions[item] = row
    if positions.keys() != selection.keys() or len(set(positions.values())) != len(selection):
        raise AssertionError("native registered IDs differ from the source catalogue")
    row = positions[ITEM_ID]
    field_values = observer.ints(table+row*TABLE_STRIDE, len(FIELDS))
    source_line, source = records[ITEM_ID]
    if observer.pending_field is not None or source_line not in observer.native_lines:
        raise AssertionError("target record lacks a completed native delimiter comparison")
    if tuple(map(int, source[16:16+len(FIELDS)])) != field_values:
        raise AssertionError("compiled native fields differ from original item row")
    if observation["stream_bytes_read"] != len(data)+second_pass_bytes or observation["fgets_eof_returns"] != 2:
        raise AssertionError("native loader failed to read both source passes")
    report = {"schema": "stoneage.pet.recovered25.native_item_loader.r1", "archive_sha256": capture.ARCHIVE_SHA,
              "executable_sha256": capture.EXE_SHA, "path": path, "itemset_sha256": sha256(data).hexdigest(),
              "itemset_bytes": len(data), "loader": observation, "full_catalogue_registered": False,
              "first_pass_exact_itemset": True, "second_pass_bytes": second_pass_bytes,
              "second_pass_source_ids": list(selection),
              "outer_item_fields": {"native_fields_compared": observer.native_field_count,
                                    "adapted_fields": 0,
                                    "compared_source_lines": sorted(observer.native_lines)},
              "source_line": source_line,
              "source_line_sha256": sha256(source_rows[source_line-1].rstrip(b"\r\n")).hexdigest(),
              "loaded_ids": len(positions), "source_active_rows": len(records), "registered_ids_match_second_pass": True,
              "index_limit": id_limit, "table_slots": table_size//TABLE_STRIDE,
              "table_stride": TABLE_STRIDE, "record_index": row, "record_values": dict(zip(FIELDS, field_values)),
              "original_item_source_rows_loaded": True, "historical_official_deployment_verified": False,
              "official_closures": 0, "npc_locked": True}
    missing = next(item for item in range(id_limit) if item not in records)
    factory = observe_factory(archive, executable, loaded_tables=LoadedItemTables(index_bytes, table_bytes, missing), dispatch_probe=dispatch_probe)
    instance = factory["cases"]["allocated"]
    if (tuple(instance["instance_numeric_prefix"]) != field_values
            or instance["instance_use_callback_symbol"] != source[10].decode("ascii")
            or instance["instance_use_argument"] != int(source[3])):
        raise AssertionError("native item instance differs from the loaded source row")
    report["loaded_item_factory"] = factory
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--exe", required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(derive(args.archive, args.exe), sort_keys=True))
