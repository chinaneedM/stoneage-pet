"""Bounded x87 control-word provenance screen for the preserved PC binary.

Identify explicit control writes, startup-related symbols and direct callers.
A static call edge is not an executed startup path, and external DLL/thread
state is outside this image-only screen. Do not infer a historical CW from
the absence of a write or from the CPU's reset value.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess

from tools.pet_recovered25_rebirth_binary_screen import EXE_SHA, parse_disassembly, CALL, normalized

WRITES = {"fldcw","finit","fninit","frstor","fxrstor","xrstor"}
READS = {"fstcw","fnstcw"}
CONTROL_SYMBOL = re.compile(r"controlfp|control87|fpreset|fpinit|setfpucw|fpu.*init|init.*fpu",re.I)
START_SYMBOL = re.compile(r"^(?:mainCRTStartup|WinMainCRTStartup|main|WinMain|DllMain|.*crt.*startup|.*threadstart.*|.*beginthread.*|.*mingw.*init.*)$",re.I)


def entry_point(data):
    pe,=struct.unpack_from("<I",data,0x3c)
    if data[:2]!=b"MZ" or data[pe:pe+4]!=b"PE\0\0":
        raise ValueError("not PE")
    opt=pe+24
    if struct.unpack_from("<H",data,opt)[0]!=0x10b:
        raise ValueError("not PE32")
    return struct.unpack_from("<I",data,opt+28)[0]+struct.unpack_from("<I",data,opt+16)[0]


def scan_text(text,entry_va):
    funcs=parse_disassembly(text)
    by_va={f["va"]:f for f in funcs}
    writes,reads=[],[]
    control_targets=set()
    startup_targets={entry_va}
    calls=[]
    for f in funcs:
        name=normalized(f["symbol"])
        if CONTROL_SYMBOL.search(name):
            control_targets.add(f["va"])
        if START_SYMBOL.search(name):
            startup_targets.add(f["va"])
        for i,(va,ins) in enumerate(f["instructions"]):
            words=ins.split()
            if not words:
                continue
            mnemonic=words[0]
            if mnemonic in WRITES:
                writes.append((f,i,va,ins))
            elif mnemonic in READS:
                reads.append((f,i,va,ins))
            m=CALL.match(ins)
            if m:
                target=int(m[1],16)
                if CONTROL_SYMBOL.search(normalized(m[2])):
                    control_targets.add(target)
                calls.append((f,i,va,target,m[2]))
    write_funcs={f["va"] for f,_,_,_ in writes}
    relevant=control_targets|startup_targets|write_funcs
    def brief(f):
        return {"symbol":f["symbol"],"entry_va":f["va"]}
    def window(f,i,va,ins,radius=7):
        return {**brief(f),"instruction_va":va,"instruction":ins,
                "window":f["instructions"][max(0,i-radius):i+radius+1]}
    # Prioritize startup/control writers, then any remaining local changes.
    order=lambda row:(row[0]["va"] not in startup_targets|control_targets,row[2])
    special_edges=[(f,i,va,target,symbol) for f,i,va,target,symbol in calls
                   if target in control_targets or (f["va"] in startup_targets and target in relevant)]
    inbound=[(f,i,va,target,symbol) for f,i,va,target,symbol in calls if target in relevant]
    # Compute a bounded direct-call reachability census, not CFG feasibility.
    adjacency={}
    for f,_,_,target,_ in calls:
        adjacency.setdefault(f["va"],set()).add(target)
    reached={entry_va}
    frontier={entry_va}
    for _ in range(8):
        new={t for v in frontier for t in adjacency.get(v,())}-reached
        if not new:
            break
        reached|=new
        frontier=new
    return {"schema":"stoneage.pet.recovered25.x87_control_screen.r1",
            "exe_sha256":EXE_SHA,"pe_entry_va":entry_va,
            "entry_symbol":by_va.get(entry_va,{}).get("symbol"),
            "startup_candidates":[brief(f) for f in funcs if f["va"] in startup_targets][:64],
            "control_symbol_candidates":[brief(f) for f in funcs if f["va"] in control_targets][:64],
            "write_count":len(writes),"read_count":len(reads),
            "write_mnemonics":dict(Counter(ins.split()[0] for _,_,_,ins in writes)),
            "write_function_count":len(write_funcs),
            "startup_direct_graph_reaches_control_targets":sorted(reached&control_targets),
            "startup_direct_graph_reaches_write_functions":sorted(reached&write_funcs),
            "direct_graph_depth_limit":8,"direct_graph_not_execution":True,
            "write_windows":[window(*row) for row in sorted(writes,key=order)[:100]],
            "control_call_count":len(special_edges),
            "control_call_windows":[{**window(f,i,va,f["instructions"][i][1]),"target_va":target,"target_symbol":symbol}
                                    for f,i,va,target,symbol in special_edges[:80]],
            "inbound_candidate_count":len(inbound),
            "historical_process_control_word_verified":False,
            "official_closures":0,"original_assets_published":False}


def screen(data,text):
    if hashlib.sha256(data).hexdigest()!=EXE_SHA:
        raise ValueError("preserved executable fingerprint mismatch")
    return scan_text(text,entry_point(data))


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--exe",type=Path,required=True)
    args=ap.parse_args()
    data=args.exe.read_bytes()
    if hashlib.sha256(data).hexdigest()!=EXE_SHA:
        raise ValueError("preserved executable fingerprint mismatch")
    decoded=subprocess.check_output(["objdump","-d","-Mintel","--no-show-raw-insn",str(args.exe)],
                                    text=True,errors="replace")
    print(json.dumps(screen(data,decoded),indent=2,sort_keys=True))


if __name__=="__main__":
    main()
