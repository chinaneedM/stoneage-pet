"""Observe the initial pet K-status field at the compiled formatter boundary."""
import argparse
from bisect import bisect_right
from collections import deque
import json
from pathlib import Path
import re
import struct
import subprocess

from tools import stoneage_capture_roster_source as capture
from tools.stoneage_recovered25_enemy_exp_binary_preflight import sections

ROOT = Path(__file__).resolve().parents[1]
INPUT_REPLAY = ROOT / "evidence/source-screen/recovered25-loyalty-input-replay.json"
OWNER, PET, SLOT = 1, 5, 2
STATUS_SENDER = 0x4387D0
COMPLIANCE = 0x438840
FIXTURE_FD = 7


def text_symbols(path):
    for line in subprocess.check_output(["nm", "-n", str(path)], text=True).splitlines():
        fields = line.split(maxsplit=2)
        if len(fields) != 3:
            continue
        address, kind, name = fields
        if kind in ("T", "t") and re.fullmatch(r"[0-9a-fA-F]+", address):
            yield name, int(address, 16)


def replay(raw, symbols, start, stop, cached_ai, modai, *, category_letter=b"K",
           through_sender=False):
    from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_32
    from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EIP, UC_X86_REG_ESP

    cpu = Uc(UC_ARCH_X86, UC_MODE_32)
    base, rows = sections(raw)
    pe, = struct.unpack_from("<I", raw, 0x3C)
    size, = struct.unpack_from("<I", raw, pe + 24 + 56)
    cpu.mem_map(base, (size + 4095) & ~4095)
    for _, rva, length, offset, _ in rows:
        if length:
            cpu.mem_write(base + rva, raw[offset:offset + length])
    char_table = 0x21000000
    cpu.mem_map(char_table, 0x1E000)

    def integers(address, *values):
        cpu.mem_write(address, struct.pack(f"<{len(values)}i", *values))

    table_page = 0x6C6000
    if table_page >= base + ((size + 4095) & ~4095):
        cpu.mem_map(table_page, 0x1000)
    integers(0x6C63F0, char_table)
    integers(0x5AB500, PET + 1)
    owner_record = char_table + OWNER * capture.CHAR_STRIDE
    pet_record = char_table + PET * capture.CHAR_STRIDE
    integers(owner_record, 1)
    integers(pet_record, 1)
    integers(owner_record + 4 + 54 * 4, 1)
    integers(pet_record + 4 + 54 * 4, 3)
    integers(owner_record + capture.ROSTER_OFFSET, -1, -1, PET, -1, -1)
    integers(pet_record + capture.WORK_OFFSET + 83 * 4, OWNER)
    integers(pet_record + capture.WORK_OFFSET + 36 * 4, cached_ai)
    if through_sender:
        for fd_key in (82, 84):
            integers(owner_record + capture.WORK_OFFSET + fd_key * 4, FIXTURE_FD)
    scratch = 0x20000000
    cpu.mem_map(scratch, 0x10000)
    category, name, sp = scratch + 0x100, scratch + 0x200, scratch + 0x8000
    cpu.mem_write(category, category_letter + b"2\0")
    cpu.mem_write(name, b"Fixture\0")
    sentinel = scratch + 0xF000
    stack = (sentinel, OWNER, category)
    if through_sender:
        stack += (name, 1)
    cpu.mem_write(sp, struct.pack(f"<{len(stack)}I", *stack))
    cpu.reg_write(UC_X86_REG_ESP, sp)

    def u32(address):
        return struct.unpack("<I", cpu.mem_read(address, 4))[0]

    def cstring(address):
        result = bytearray()
        for offset in range(192):
            ch = cpu.mem_read(address + offset, 1)[0]
            if not ch:
                return bytes(result)
            result.append(ch)
        raise AssertionError("unexpected unterminated native format or fixture string")

    selected = {}
    work_reads = []
    raw_reads = []
    recent = deque(maxlen=12)
    entry_trace = []
    sender_trace = {"builder_inputs": [], "builder_return": None, "network_payload_size": None}
    builder_return = None

    def work_value(who, field):
        if through_sender and who == OWNER and field in (82, 84):
            return FIXTURE_FD
        if who != PET:
            raise AssertionError("K status requested work data from a different actor")
        work_reads.append(field)
        if field == 36:
            return cached_ai
        return 10

    def raw_value(who, field):
        if who not in (OWNER, PET):
            raise AssertionError("K status requested int data from an unexpected actor")
        raw_reads.append(field)
        if field == 54:
            return 1 if who == OWNER else 3
        values = {8: 2, 10: 8, 11: 4, 17: modai, 18: 0, 23: 7}
        return values.get(field, 1)

    def roster_pet(who, slot):
        if (who, slot) != (OWNER, SLOT):
            raise AssertionError("K status requested a different owner or roster slot")
        return PET

    def hook(machine, address, size, _context):
        nonlocal builder_return
        recent.append(f"{address:#x}")
        if len(entry_trace) < 18:
            entry_trace.append(f"{address:#x}")
        esp = machine.reg_read(UC_X86_REG_ESP)

        def arg(index):
            return u32(esp + 4 + 4 * index)

        if through_sender:
            if address == start:
                if arg(0) != OWNER or sender_trace["builder_inputs"]:
                    raise AssertionError("K sender selected an unexpected builder call")
                sender_trace["builder_inputs"].append(cstring(arg(1)).decode("ascii"))
                builder_return = u32(esp)
            elif address == builder_return:
                pointer = machine.reg_read(UC_X86_REG_EAX)
                sender_trace["builder_return"] = (
                    "null" if not pointer else "empty" if not cstring(pointer) else "nonempty"
                )
            if STATUS_SENDER <= address and address + size <= COMPLIANCE:
                return
        if start <= address and address + size <= stop:
            return

        key = symbols.get(address, "").strip("_").lower()
        if address in (0x55AE20, 0x55B000) or key in {"snprintf", "sprintf"}:
            fmt_arg = 1 if address == 0x55B000 or key == "sprintf" else 2
            pattern = cstring(arg(fmt_arg))
            if not pattern.startswith(b"K%d|1|"):
                raise AssertionError("native formatter did not receive an occupied K status")
            conversions = re.findall(rb"%(?:[-+ #0]*\d*)[a-zA-Z%]", pattern)
            if any(token not in (b"%d", b"%u", b"%X", b"%x") for token in conversions):
                raise AssertionError("unexpected occupied K formatter arguments")
            selected.update(formatter_va=address, slot=arg(fmt_arg + 1),
                            values=[arg(fmt_arg + 1 + i) for i in range(len(conversions))])
            machine.emu_stop()
            return
        if address == 0x42EA10 or key == "char_getcharpet":
            result = roster_pet(arg(0), arg(1))
        elif address == 0x42DDC0 or key == "char_getworkint":
            result = work_value(arg(2), arg(3))
        elif address == 0x42DB90 or key == "char_getint":
            result = raw_value(arg(0), arg(1))
        elif address == 0x42DC30 or key == "char_getchar":
            result = name
        elif address == 0x42D960 or key == "char_checkindex":
            result = 1
        elif through_sender and key in {"char_getfd", "connect_getfd", "connect_checkfd",
                                        "char_getconnectfd", "char_getfdfromcharaindex",
                                        "getfdfromcharaindex"}:
            result = FIXTURE_FD
        elif through_sender and key in {"lssproto_s_send", "gmsvserver_s_send"}:
            if arg(0) != FIXTURE_FD:
                raise AssertionError("K sender selected an unexpected connection")
            sender_trace["network_payload_size"] = len(cstring(arg(1)))
            machine.emu_stop()
            return
        elif key in {"char_getlevelexp", "char_getmaxexpfromlevel"}:
            result = 100
        elif key in {"tolower", "tolower_l"}:
            result = ord(chr(arg(0)).lower())
        elif key == "strlen":
            result = len(cstring(arg(0)))
        elif address == 0x55AFC0 or key in {"strcmp", "stricmp"}:
            left, right = cstring(arg(0)), cstring(arg(1))
            result = (left > right) - (left < right)
        else:
            raise AssertionError(f"unexpected native K status edge at {address:#x}: {key}")
        machine.reg_write(UC_X86_REG_EAX, result & 0xFFFFFFFF)
        machine.reg_write(UC_X86_REG_EIP, u32(esp))
        machine.reg_write(UC_X86_REG_ESP, esp + 4)

    cpu.hook_add(UC_HOOK_CODE, hook)
    cpu.emu_start(STATUS_SENDER if through_sender else start, sentinel, count=18000)
    if through_sender:
        returned = cpu.reg_read(UC_X86_REG_EIP) == sentinel
        if selected and (selected["slot"] != SLOT or 36 not in work_reads):
            raise AssertionError("K sender reached a formatter with unexpected fields")
        if not (returned or selected or sender_trace["network_payload_size"] is not None):
            raise AssertionError(f"K sender stopped before a recognized boundary: {list(recent)}")
        return {
            **sender_trace,
            "formatter_values": selected.get("values"),
            "work_loyalty_read": 36 in work_reads,
            "sender_returned": returned,
        }
    if not selected or selected["slot"] != SLOT or 36 not in work_reads:
        raise AssertionError(
            f"K formatter boundary drift: end={cpu.reg_read(UC_X86_REG_EIP):#x}, "
            f"formatter={selected}, work keys={work_reads}, int keys={raw_reads}, "
            f"entry trace={entry_trace}, last instructions={list(recent)}"
        )
    return selected


def static_callers(exe, symbols):
    symbol_names = {va: name for name, va in reversed(symbols) if name.startswith("_")}
    addresses = sorted(symbol_names)
    refresh_calls = {}
    sender_calls = []
    lines = subprocess.check_output(
        ["objdump", "-d", "--no-show-raw-insn", str(exe)], text=True,
    ).splitlines()
    pattern = re.compile(r"^\s*([0-9a-f]+):\s+call[l]?\s+(?:0x)?([0-9a-f]+)(?:\s|$)", re.I)
    for line in lines:
        match = pattern.match(line)
        if not match:
            continue
        address, target = (int(value, 16) for value in match.groups())
        if STATUS_SENDER <= address < COMPLIANCE:
            sender_calls.append({"call_va": address, "target_va": target,
                                 "target_symbol": symbol_names.get(target)})
        if target == COMPLIANCE:
            previous = bisect_right(addresses, address)
            if not previous:
                continue
            function = symbol_names[addresses[previous - 1]]
            if re.search(r"battle|pet|transmig|levelup", function, re.I):
                refresh_calls.setdefault(function, []).append(address)
    return sender_calls, refresh_calls


def derive_sender(archive, exe):
    raw = exe.read_bytes()
    capture.original_image(raw, capture.SYMBOLS | {"__CHAR_sendStatusString": STATUS_SENDER})
    capture.verify_archive(archive, json.loads(capture.REPORT.read_bytes())["source_member"], raw)
    symbols = list(text_symbols(exe))
    start, = [va for name, va in symbols if name == "_CHAR_makeStatusString"]
    stop = min(va for _, va in symbols if va > start)
    names = {va: name for name, va in reversed(symbols)}
    sender_calls, refresh = static_callers(exe, symbols)
    if not any(row["target_va"] == start for row in sender_calls):
        raise AssertionError("native sender lacks a direct builder call")
    snapshot = json.loads(INPUT_REPLAY.read_bytes())["cases"]["first_401"]["capture"]["after_attachment"]
    cases = {}
    for letter in (b"K", b"k"):
        for value in (snapshot["fixed_ai"], 74):
            cases[f"{letter.decode('ascii')}{SLOT}:cache={value}"] = replay(
                raw, names, start, stop, value, snapshot["modai"],
                category_letter=letter, through_sender=True,
            )
    for name, row in cases.items():
        if len(row["builder_inputs"]) != 1:
            raise AssertionError(
                f"native {name} sender did not reach the known status builder: {cases}; "
                f"direct sender calls: {sender_calls}"
            )
        if row["formatter_values"] is not None:
            values = row.pop("formatter_values")
            row["formatter_loyalty"] = values[12]
            if row["formatter_loyalty"] != int(name.split("=")[1]):
                raise AssertionError("native formatter got unexpected cached loyalty")
        else:
            row.pop("formatter_values")
            row["formatter_loyalty"] = None
    if not any(row["formatter_loyalty"] == 74 for row in cases.values()):
        raise AssertionError("no native sender fixture reached the positive formatter control")
    return {
        "schema": "stoneage.pet.recovered25.loyalty_status_sender.r1",
        "archive_sha256": capture.ARCHIVE_SHA,
        "source_exe_sha256": capture.EXE_SHA,
        "status_sender_va": STATUS_SENDER,
        "status_builder_va": start,
        "sender_direct_calls": sender_calls,
        "refresh_static_candidates": refresh,
        "controlled_sender_cases": cases,
        "first_post_capture_refresh_verified": False,
        "full_original_process_started": False,
        "network_delivery_verified": False,
        "official_closures": 0,
        "original_assets_published": False,
    }


def derive(archive, exe):
    raw = exe.read_bytes()
    capture.original_image(raw, capture.SYMBOLS | {"__CHAR_sendStatusString": 0x4387D0})
    capture.verify_archive(archive, json.loads(capture.REPORT.read_bytes())["source_member"], raw)
    symbols = list(text_symbols(exe))
    start, = [va for name, va in symbols if name == "_CHAR_makeStatusString"]
    stop = min(va for _, va in symbols if va > start)
    names = {va: name for name, va in reversed(symbols)}
    existing = json.loads(INPUT_REPLAY.read_bytes())["cases"]["first_401"]
    captured = existing["capture"]["after_attachment"]
    reborn = existing["rebirth_compliance"]["after"]
    source_cases = ((captured["fixed_ai"], captured["modai"]),
                    (reborn["fixed_ai"], captured["modai"]),
                    (captured["fixed_ai"], 150))
    accepted_category = b"K"
    try:
        before = replay(raw, names, start, stop, *source_cases[0])
    except AssertionError as upper_error:
        accepted_category = b"k"
        try:
            before = replay(raw, names, start, stop, *source_cases[0], category_letter=accepted_category)
        except AssertionError as lower_error:
            raise AssertionError(f"uppercase: {upper_error}\nlowercase: {lower_error}") from lower_error
    updated, raw_changed = [
        replay(raw, names, start, stop, *args, category_letter=accepted_category)
        for args in source_cases[1:]
    ]
    old, new = before["values"], updated["values"]
    if raw_changed != before or len(old) != len(new):
        raise AssertionError("raw template modifier affected K status")
    changed = [i for i, (a, b) in enumerate(zip(old, new)) if a != b]
    if len(changed) != 1 or (old[changed[0]], new[changed[0]]) != (0, reborn["fixed_ai"]):
        raise AssertionError("K status did not pass cached loyalty unchanged to the formatter")
    return {
        "schema": "stoneage.pet.recovered25.initial_loyalty_notice.r1",
        "source_exe_sha256": capture.EXE_SHA,
        "archive_sha256": capture.ARCHIVE_SHA,
        "k_status_builder_va": start,
        "input_status_category": accepted_category.decode("ascii") + str(SLOT),
        "formatter_va": before["formatter_va"],
        "zero_based_formatter_value_index": changed[0],
        "cached_work_key": 36,
        "capture_input_work_loyalty": old[changed[0]],
        "formatter_after_controlled_cache_change": new[changed[0]],
        "raw_modai_change_alone_did_not_change_notice": True,
        "formatter_execution_or_network_delivery_verified": False,
        "official_closures": 0,
        "original_assets_published": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--sender", action="store_true")
    args = parser.parse_args()
    operation = derive_sender if args.sender else derive
    print(json.dumps(operation(args.archive, args.exe), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
