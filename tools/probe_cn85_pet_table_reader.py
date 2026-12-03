"""Locate and hash the original executable readers without executing them."""
import hashlib
import json

import probe_cn85_pet_members as replay
import trace_cn85_pet_reader as trace

PROGRAMS = {
    "sa_85_free.exe": (1060864, "88b7b453b63c310b41f6373a9adacdd2f39fb2125283a203e126e4d79dee539c"),
    "sa_25_payment.exe": (950272, "14743ece3931bcae6ae5b442ee949d85c7526c36d485a1bee92e6e99ca29f14a"),
}


def member_end(row):
    return row["offset"] + row["compressed_bytes"]


def extract(row, cabinet, packed):
    if packed is None:
        packed = cabinet[row["offset"]:member_end(row)]
    assert len(packed) == row["compressed_bytes"]
    if row["flags"] == 0 and row["link_flags"] in (0, 2):
        raw = bytes(packed)
        frames = 0
    else:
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
    assert physical["flags"] in (0, 4)
    return physical


def recover(report):
    opened = replay.open_capture(report)
    if opened is None:
        return {}
    members, cabinet, header = opened
    descriptor = replay.cabinet_rows(
        header, {name: source[0] for name, source in PROGRAMS.items()}, 2 * 1024 * 1024
    )
    report["executable_descriptors"] = descriptor["targets"]
    volume2 = members["data2.cab"]
    tables = replay.cabinet_rows(header)["targets"]
    programs = {}
    for name in PROGRAMS:
        candidates = [physical_program(descriptor["targets"], name)]
        available = [row for row in candidates if (
            row["volume"] == 1 and member_end(row) <= len(cabinet) or
            row["volume"] == 2 and (member_end(row) <= replay.ZIP_PREFIX_LIMIT - 2 * 1024 * 1024 or
                volume2["uncompressed_bytes"] - row["offset"] < replay.ZIP_SUFFIX_BYTES - 2 * 1024 * 1024)
        )]
        if available:
            programs[name] = available[0]
    targets = [*tables, *programs.values()]
    tail_rows = [row for row in targets if row["volume"] == 2
                 and volume2["uncompressed_bytes"] - row["offset"] < replay.ZIP_SUFFIX_BYTES - 2 * 1024 * 1024]
    prefix_rows = [row for row in targets if row["volume"] == 2 and row not in tail_rows
                   and member_end(row) <= replay.ZIP_PREFIX_LIMIT - 2 * 1024 * 1024]
    tail = replay.recover_cab_tail(volume2, members["ISSetup.dll"]["local_header_offset"], tail_rows, report)
    prefix = replay.cab_prefix(volume2, max(member_end(row) for row in prefix_rows), report) if prefix_rows else None
    decoded = {}
    report["members"] = {}
    for row in targets:
        name = row["name"]
        if row["volume"] == 1:
            raw, frames = extract(row, cabinet, None)
        elif name in tail:
            raw, frames = extract(row, b"", tail[name])
        elif prefix is not None and row in prefix_rows:
            raw, frames = extract(row, prefix, None)
        else:
            continue
        decoded[name] = raw
        report["members"][name] = {"bytes": len(raw), "frames": frames, "sha256": replay.digest(raw)}
    return decoded


def key_from_nearby_client_data(name, exe):
    # Each independently identified reader loads a byte from the end of this span.
    addresses = {"sa_85_free.exe": 0x4BF3F0, "sa_25_payment.exe": 0x4A8340}
    seed = trace.pe_bytes(exe, addresses[name] - 20, 21)
    key = seed.split(b"\0", 1)[0]
    return key if len(key) >= 2 else None


def guarded_cycle(raw, key, shift, per_line, crlf):
    output = bytearray()
    index = shift
    if crlf:
        raw = raw.replace(b"\r\n", b"\n")
    for value in raw:
        mask = key[index % len(key)]
        output.append(value if value in (0, 10, mask, 10 ^ mask) else value ^ mask)
        index = shift if value == 10 and per_line else index + 1
    return bytes(output)


def probe_cycle(raw, key):
    matches = []
    for shift in range(len(key)):
        for per_line, crlf in ((True, False), (False, False), (True, True), (False, True)):
            for terminal_zero in (False, True):
                effective = key + b"\0" if terminal_zero else key
                converted = guarded_cycle(raw, effective, shift, per_line, crlf)
                rows = replay.classify_table(converted)
                if rows:
                    matches.append({"shift": shift, "line_reset": per_line, "text_crlf": crlf,
                                    "terminal_zero": terminal_zero,
                                    "decoded_sha256": replay.digest(converted), "rows": rows})
    return matches


def run():
    report = {"requests": [], "range_attempt_limit": 2}
    decoded = recover(report)
    assert set(decoded) == set(replay.TARGETS) | set(PROGRAMS), "Authenticated inputs unavailable"
    report["static_trace"] = {name: trace.inspect(name, decoded[name]) for name in PROGRAMS}
    keys = {name: key_from_nearby_client_data(name, decoded[name]) for name in PROGRAMS}
    report["key_material"] = {name: {"length": len(key), "sha256": replay.digest(key)}
                              for name, key in keys.items() if key is not None}
    report["cycle_probes"] = {name: probe_cycle(decoded["petlifetype.bin"], key)
                              for name, key in keys.items() if key is not None}
    return report


if __name__ == "__main__":
    print("CN85_PET_READER_RESULT=" + json.dumps(run(), ensure_ascii=True, separators=(",", ":")),
          flush=True)
