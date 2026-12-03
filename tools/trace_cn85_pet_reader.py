"""Bounded, static inspection of the already authenticated client readers."""
import re
import struct
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory


TRANSFORMS = {"sa_85_free.exe": (0x40D770, 0x40D850),
              "sa_25_payment.exe": (0x40ACF0, 0x40ADD0)}
TABLE_FILES = ("petlifetype.bin", "activities.bin", "quest.bin", "shopsellitems.bin")
INSTRUCTION = re.compile(r"^[ \t]*([0-9a-f]+):[ \t]+([a-z][a-z0-9]*)[ \t]*(.*)$", re.M)
ABSOLUTE = re.compile(r"0x([0-9a-f]+)\b")
CHAR_REGISTERS = re.compile(r"\b(?:[abcd][lh]|sil|dil)\b")


def pe_sections(data):
    assert data[:2] == b"MZ"
    start = struct.unpack_from("<I", data, 0x3C)[0]
    assert data[start:start + 4] == b"PE\0\0"
    machine, count = struct.unpack_from("<HH", data, start + 4)
    optional_size = struct.unpack_from("<H", data, start + 20)[0]
    optional = start + 24
    assert machine == 0x14C and struct.unpack_from("<H", data, optional)[0] == 0x10B
    base = struct.unpack_from("<I", data, optional + 28)[0]
    sections = []
    for i in range(count):
        section = optional + optional_size + i * 40
        _, rva, size, off = struct.unpack_from("<4I", data, section + 8)
        assert off + size <= len(data)
        sections.append((base + rva, off, size))
    return sections


def pe_bytes(data, address, length):
    for va, start, size in pe_sections(data):
        if va <= address and address + length <= va + size:
            offset = start + address - va
            return data[offset:offset + length]
    raise ValueError(f"Virtual span {address:#x}+{length:#x} is not file-backed")


def pe_literals(data):
    hits = {name: [] for name in TABLE_FILES}
    for va, off, size in pe_sections(data):
        for name in TABLE_FILES:
            needle = name.encode("ascii") + b"\0"
            pos = data.find(needle, off, off + size)
            while pos != -1:
                hits[name].append(va + pos - off)
                pos = data.find(needle, pos + 1, off + size)
    return hits


def disassemble(name, data):
    with TemporaryDirectory() as folder:
        path = Path(folder) / name
        path.write_bytes(data)
        output = subprocess.run(["objdump", "-d", "-Mintel", "--no-show-raw-insn", str(path)],
                                check=True, capture_output=True, text=True, timeout=25).stdout
    instructions = [(int(addr, 16), opcode, args.split(" #", 1)[0].strip())
                    for addr, opcode, args in INSTRUCTION.findall(output)]
    assert len(instructions) > 1000
    return instructions


def inspect(name, data):
    start, stop = TRANSFORMS[name]
    instructions = disassemble(name, data)
    decoded = [(addr, op, args) for addr, op, args in instructions if start <= addr < stop]
    assert decoded and decoded[0][0] == start
    literal_refs = {key: {"literal_va": [hex(v) for v in values], "references": []}
                    for key, values in pe_literals(data).items()}
    names_by_va = {int(address, 16): key for key, entry in literal_refs.items()
                   for address in entry["literal_va"]}
    for index, (addr, op, args) in enumerate(instructions):
        if op == "lea" or op == "mov" or op == "push":
            for operand in ABSOLUTE.findall(args):
                key = names_by_va.get(int(operand, 16))
                if key is not None:
                    calls = [(hex(a), s) for a, o, s in instructions[index + 1:index + 13] if o == "call"]
                    literal_refs[key]["references"].append({"va": hex(addr), "following_calls": calls})
    return {
        "file_readers": literal_refs,
        "key_load_and_copy": [[hex(addr - start), op, args] for addr, op, args in decoded
                              if 0x25 <= addr - start <= 0x55 and op == "mov"],
        "key_advance": [[hex(addr - start), op, args] for addr, op, args in decoded
                        if 0xA6 <= addr - start <= 0xB9],
        "character_operations": [
            [hex(addr - start), op, args] for addr, op, args in decoded
            if op in {"cmp", "test", "and", "xor", "or", "add", "sub", "not", "neg", "mov", "movzx", "lea"}
            and ("BYTE PTR" in args or CHAR_REGISTERS.search(args) or op in {"lea", "movzx"}
                 or op == "mov" and re.match(r"[a-z]{2,3},0x", args))
        ],
        "branches": [[hex(addr - start), op, hex(int(args.split()[0], 16) - start)]
                     for addr, op, args in decoded
                     if op.startswith("j") and re.match(r"(?:0x)?[0-9a-f]+(?:\s|$)", args)],
        "calls": [[hex(addr - start), args] for addr, op, args in decoded if op == "call"],
    }
