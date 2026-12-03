"""Locate and hash the original executable readers without executing them."""
import hashlib
import json

import probe_cn85_pet_members as replay
import trace_cn85_pet_reader as trace

KEY_SHA256 = "3aa7ffe4612e81d8867164e9cdf62d1431745c31a79921a7cbaff5af83ab469b"
DECODED_SHA256 = "c5ed973f33d1dcacb264b8584336dfc5bd00da7b20083fe15d16057a1dab341d"
PROGRAMS = {
    "sa_85_free.exe": (1060864, "88b7b453b63c310b41f6373a9adacdd2f39fb2125283a203e126e4d79dee539c"),
    "sa_25_payment.exe": (950272, "14743ece3931bcae6ae5b442ee949d85c7526c36d485a1bee92e6e99ca29f14a"),
}


def member_end(row):
    return row["offset"] + row["compressed_bytes"]


def extract(row, packed):
    assert len(packed) == row["compressed_bytes"]
    raw, frames = replay.decode_member(packed, row)
    assert len(raw) == row["bytes"]
    assert hashlib.md5(raw).hexdigest() == row["member_md5"]
    name = row["name"]
    if name in PROGRAMS:
        assert replay.digest(raw) == PROGRAMS[name][1]
    elif name == "petlifetype.bin":
        assert replay.digest(raw) == replay.TABLE_SHA
    return raw, frames


def physical_program(descriptors, name):
    rows = [row for row in descriptors if row["name"] == name]
    assert len(rows) == 2
    physical, alias = sorted(rows, key=lambda row: -row["link_flags"])
    assert physical["link_flags"] == 2 and alias["link_flags"] == 1
    assert physical["link_next"] == alias["descriptor"]
    assert alias["link_previous"] == physical["descriptor"]
    for key in ("volume", "offset", "bytes", "compressed_bytes", "flags", "member_md5"):
        assert physical[key] == alias[key]
    assert physical["flags"] == 4
    return physical


def recover(report):
    opened = replay.open_capture(report)
    if opened is None:
        return {}
    members, _, header = opened
    descriptor = replay.cabinet_rows(
        header, {name: source[0] for name, source in PROGRAMS.items()}, 2 * 1024 * 1024
    )
    report["executable_descriptors"] = descriptor["targets"]
    tables = replay.cabinet_rows(header)["targets"]
    programs = [physical_program(descriptor["targets"], name) for name in PROGRAMS]
    return recover_described_members(members, programs, tables, report)


def recover_described_members(members, programs, tables, report):
    volume2 = members["data2.cab"]
    assert all(row["volume"] == 2 for row in programs + tables)
    prefix_size = max(member_end(row) for row in programs)
    assert prefix_size <= replay.ZIP_PREFIX_LIMIT - 2 * 1024 * 1024
    prefix = replay.cab_prefix(volume2, prefix_size, report)
    if prefix is None:
        return {}
    tail = replay.recover_cab_tail(volume2, members["ISSetup.dll"]["local_header_offset"],
                                   tables, report, prefix=prefix)
    if set(tail) != set(replay.TARGETS):
        return {}
    packed = {row["name"]: prefix[row["offset"]:member_end(row)] for row in programs}
    packed.update(tail)
    decoded = {}
    report["members"] = {}
    for row in tables + programs:
        name = row["name"]
        raw, frames = extract(row, packed[name])
        decoded[name] = raw
        report["members"][name] = {"bytes": len(raw), "frames": frames, "sha256": replay.digest(raw)}
    return decoded


def key_from_client(name, exe):
    # The reader copies five contiguous words and a final byte from its image.
    start = {"sa_85_free.exe": 0x4BF3DC, "sa_25_payment.exe": 0x4A832C}[name]
    key = trace.pe_bytes(exe, start, 21)
    assert b"\0" not in key and replay.digest(key) == KEY_SHA256
    return key


def decode_lines(raw, key):
    # The advance branch permits index == strlen(key); this slot is a NUL mask.
    masks = key + b"\0"
    output = bytearray()
    index = 0
    for value in raw:
        assert value != 0
        mask = masks[index]
        output.append(value if value in (10, mask, 10 ^ mask) else value ^ mask)
        index = 0 if value == 10 else (index + 1) % len(masks)
    return bytes(output)


def verify_reader_trace(info):
    char = {offset: (op, args) for offset, op, args in info["character_operations"]}
    assert char["0x7a"] == ("cmp", "al,0xa")
    assert char["0x7e"] == ("mov", "cl,BYTE PTR [esp+ebx*1+0x10]")
    assert char["0x82"] == ("cmp", "al,cl") and char["0x86"] == ("xor", "al,cl")
    assert char["0x88"] == ("cmp", "al,0xa")
    advance = {offset: (op, args) for offset, op, args in info["key_advance"]}
    assert advance["0xa7"] == ("sub", "eax,esi")
    assert advance["0xa9"] == ("inc", "ebx") and advance["0xaa"] == ("cmp", "ebx,eax")
    assert ["0xac", "jle", "0xb0"] in info["branches"] and advance["0xae"] == ("xor", "ebx,ebx")


def run():
    report = {"requests": [], "range_attempt_limit": 2}
    decoded = recover(report)
    assert set(decoded) == set(replay.TARGETS) | set(PROGRAMS), report
    tables = {}
    readers = {}
    raw = decoded["petlifetype.bin"]
    for name in PROGRAMS:
        exe = decoded[name]
        reader = trace.inspect(name, exe)
        verify_reader_trace(reader)
        readers[name] = reader["file_readers"]
        key = key_from_client(name, exe)
        payload = decode_lines(raw, key)
        assert replay.digest(payload) == DECODED_SHA256
        rows = replay.classify_table(payload)
        assert rows is not None and len(rows) == 7
        assert decode_lines(payload, key) == raw
        tables[name] = {"rows": rows, "decoded_sha256": replay.digest(payload), "exact_round_trip": True}
    assert tables["sa_85_free.exe"] == tables["sa_25_payment.exe"]
    report["reproduced_type_table"] = tables
    report["reader_file_references"] = readers
    return report


if __name__ == "__main__":
    print("CN85_PET_READER_RESULT=" + json.dumps(run(), ensure_ascii=True, separators=(",", ":")),
          flush=True)
