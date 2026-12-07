"""Read-only PET rebirth symbol and call-edge screen of a pinned preserved PE.

The retained community descendant model is a comparison, not historical proof.
Do not publish executable bytes, raw proprietary strings, or full disassembly.
An absent exact symbol does not exclude an unnamed or differently named path.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

EXE_SHA = "d5b08dbcbf9e8736ba8598e38e5901f123d2bff544a9cae53a9ff88ce1971e00"
ARCHIVE_SHA = "d71e2e6766e8eac9f3fd1a8d3ab910b4b903daaf5f26f4077f07660d0102faa5"
DESCENDANT_RECEIPT_BLOB = "bc28f430238772778a3be3bdb6e8d528960d2273"
HEADER = re.compile(r"^\s*([0-9a-fA-F]+)\s+<([^>]+)>:\s*$")
INS = re.compile(r"^\s*([0-9a-fA-F]+):\s+(.+)$")
CALL = re.compile(r"^call\s+(?:0x)?([0-9a-fA-F]+)\s+<([^>]+)>")
FAMILY = re.compile(r"pet.*(?:trans|rebirth|reincarn)|(?:trans|rebirth|reincarn).*pet|^getnewpet$", re.I)
EXACT = ("NPC_PetTransManGetAns", "GetNewPet", "NPC_PetTransManInit",
         "NPC_PetTransManTalked", "NPC_PetTransManWindowTalked")


def normalized(symbol):
    return symbol.lstrip("_").split("@",1)[0]


def parse_disassembly(text):
    current = None
    rows = []
    for line in text.splitlines():
        header = HEADER.match(line)
        if header:
            # Offset labels are part of the preceding function, not new entries.
            if re.search(r"\+0x[0-9a-fA-F]+$", header[2]):
                continue
            current = {"symbol":header[2],"va":int(header[1],16),"instructions":[]}
            rows.append(current)
            continue
        ins = INS.match(line)
        if current is not None and ins:
            current["instructions"].append((int(ins[1],16),ins[2].strip()))
    return rows


def screen_disassembly(text):
    functions = parse_disassembly(text)
    selected = [f for f in functions if FAMILY.search(normalized(f["symbol"]))]
    if len(selected)>128:
        raise ValueError("rebirth candidate count exceeds review bound")
    by_name = {name:[f["va"] for f in selected if normalized(f["symbol"])==name]
               for name in EXACT}
    addresses = {f["va"] for f in selected}
    incoming = []
    summaries = []
    for f in functions:
        edges = []
        for va, ins in f["instructions"]:
            m = CALL.match(ins)
            if m:
                target=int(m[1],16)
                edge={"call_va":va,"target_va":target,"target_symbol":m[2]}
                edges.append(edge)
                if target in addresses:
                    incoming.append({"caller_symbol":f["symbol"],"caller_va":f["va"],**edge})
        if f["va"] not in addresses:
            continue
        instructions=f["instructions"]
        if len(instructions)>20000:
            raise ValueError("rebirth function exceeds bounded instruction scope")
        summaries.append({
            "symbol":f["symbol"],"entry_va":f["va"],
            "instruction_count":len(instructions),
            "decoded_instruction_sha256":hashlib.sha256(json.dumps(
                instructions,separators=(",",":")).encode()).hexdigest(),
            "direct_call_count":len(edges),"direct_calls":edges[:128],
            "floating_point_instruction_count":sum(
                ins.split()[0].startswith("f") for _,ins in instructions if ins.split()),
            "integer_division_instruction_count":sum(
                ins.split()[0] in {"idiv","div"} for _,ins in instructions if ins.split()),
        })
    return {
        "schema":"stoneage.pet.recovered25.rebirth_binary_screen.r1",
        "qualification":"PINNED_PRESERVED_PE_SYMBOL_AND_DIRECT_CALL_CANDIDATES",
        "exe_sha256":EXE_SHA,"archive_sha256":ARCHIVE_SHA,
        "comparison_receipt_blob":DESCENDANT_RECEIPT_BLOB,
        "exact_symbol_entries":by_name,"candidate_functions":summaries,
        "incoming_direct_call_count":len(incoming),"incoming_direct_calls":incoming[:256],
        "native_rebirth_formula_verified":False,
        "native_rebirth_execution_verified":False,
        "official_deployment_verified":False,"official_closures":0,
        "original_assets_published":False,
    }


def screen(data, text):
    if hashlib.sha256(data).hexdigest()!=EXE_SHA:
        raise ValueError("preserved executable fingerprint mismatch")
    return screen_disassembly(text)


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--exe",type=Path,required=True)
    args=ap.parse_args()
    data=args.exe.read_bytes()
    if hashlib.sha256(data).hexdigest()!=EXE_SHA:
        raise ValueError("preserved executable fingerprint mismatch")
    text=subprocess.check_output(["objdump","-d","-Mintel","--no-show-raw-insn",str(args.exe)],
                                 text=True,errors="replace")
    print(json.dumps(screen(data,text),indent=2,sort_keys=True))


if __name__=="__main__":
    main()
