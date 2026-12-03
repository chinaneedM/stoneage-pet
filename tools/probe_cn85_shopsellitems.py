"""Inspect a bounded, checksum-verified original CN85 shop reader and its input."""
import json
import re
from collections import Counter

import probe_cn85_pet_members as archive
import probe_cn85_pet_table_reader as source
import trace_cn85_pet_reader as trace


SHOP_TABLE = "shopsellitems.bin"
SHOP_SHA256 = "3f5cd0476188d0a7d9098b31673de218ebf562d8a289690ca6ec792b928368fb"
ENTRY_POINTS = {
    "sa_85_free.exe": {"loader": 0x4242A0, "index": 0x425FC0, "dispatch": 0x40D986},
    "sa_25_payment.exe": {"loader": 0x41B350, "index": 0x41D070, "dispatch": 0x40AF06},
}
PRINTABLE_ASCII_FORMAT = re.compile(rb"[%0-9sdixc.,;:| \\rnt+-]+")
INTEGER = re.compile(rb"[+-]?[0-9]{1,12}")


def shape(data):
    lines = data.split(b"\n")
    active = [line.rstrip(b"\r") for line in lines if line.strip() and not line.startswith(b"#")]
    variants = {}
    for sep in (b"\t", b"|", b",", b" ", b";"):
        fields = [line.split(sep) for line in active]
        variants[sep.hex()] = {
            "widths": dict(Counter(len(r) for r in fields)),
            "first_field_integer_rows": sum(bool(INTEGER.fullmatch(r[0].strip())) for r in fields),
        }
    try:
        data.decode("gb18030")
        valid_gb18030 = True
    except UnicodeDecodeError:
        valid_gb18030 = False
    return {
        "sha256": archive.digest(data),
        "bytes": len(data),
        "nul": data.count(b"\0"),
        "lf": data.count(b"\n"),
        "crlf": data.count(b"\r\n"),
        "hash_prefix_lines": sum(line.startswith(b"#") for line in lines),
        "nonblank_nonhash": len(active),
        "strict_gb18030": valid_gb18030,
        "delimiters": variants,
    }


def safe_literals(data, instructions):
    sections = trace.pe_sections(data)
    references = {}
    for _, op, args in instructions:
        if op not in {"push", "lea", "mov"}:
            continue
        for operand in trace.ABSOLUTE.findall(args):
            address = int(operand, 16)
            for va, start, size in sections:
                if not va <= address < va + size:
                    continue
                offset = start + address - va
                value = data[offset:min(offset + 64, start + size)].split(b"\0", 1)[0]
                if value and PRINTABLE_ASCII_FORMAT.fullmatch(value):
                    references[hex(address)] = value.decode("ascii")
    return references


def raw_trace(name, data):
    code = trace.disassemble(name, data)
    windows = {}
    for label, origin in ENTRY_POINTS[name].items():
        size = 0x50 if label == "dispatch" else 0x320
        rows = [(va, op, args) for va, op, args in code if origin <= va < origin + size]
        assert rows and rows[0][0] == origin
        windows[label] = {
            "entry": hex(origin),
            "instructions": [(hex(va), op, args) for va, op, args in rows[:160]],
            "format_literals": safe_literals(data, rows),
        }
    return windows


def run():
    report = {"requests": [], "range_attempt_limit": 2}
    recovered = source.recover(report)
    assert set(recovered) == set(source.PROGRAMS) | set(archive.TARGETS), report
    assert archive.digest(recovered[SHOP_TABLE]) == SHOP_SHA256
    report["table_shapes"] = {}
    key = source.key_from_client("sa_85_free.exe", recovered["sa_85_free.exe"])
    for name in (SHOP_TABLE, "activities.bin", "quest.bin"):
        raw = recovered[name]
        report["table_shapes"][name] = {"raw": shape(raw)}
        if b"\0" not in raw:
            report["table_shapes"][name]["pet_type_codec_probe"] = shape(source.decode_lines(raw, key))
    for label, data in [("SHAPE", report), *[(name, raw_trace(name, recovered[name])) for name in source.PROGRAMS]]:
        print("CN85_SHOP_" + label + "=" + json.dumps(data, ensure_ascii=True, separators=(",", ":")),
              flush=True)


if __name__ == "__main__":
    run()
