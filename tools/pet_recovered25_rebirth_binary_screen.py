"""Read-only PET rebirth symbol and call-edge screen of a pinned preserved PE.

The retained community descendant model is a comparison, not historical proof.
Do not publish executable bytes, raw proprietary strings, or full executable disassembly. Bounded arithmetic traces only.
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


# Exact identities from accepted PR351 artifact 16062618442.
TRACE_PINS = {
    "NPC_PetTransManGetAns": (0x44b170, 89, "ae4a345d95db6abcfc36bc4ef67bed8acbb51bc92b3cfe9823e1d1550114ac8d"),
    "PETTRANS_getPetBase": (0x44b030, 102, "baba96c63df4f916856bf23473e8ea0d9c5a0a1f948ea1c55f4a806d467b8ded"),
    "NPC_PetTransManStatus": (0x4c1a60, 726, "618192417fbe30103cf8d7f306d656d56e0f4d3c46d9077b3194d4d5a920b50d"),
    "PETTRANS_PetTransManStatus": (0x44b280, 338, "15d107ceab163bcb129396dcfc65c624f33182f342dc957b681e6569d002957b"),
    "GetNewPet": (0x46e190, 383, "17a65599367e420d14e1a98eaa1f5661e92ee575ae9671bd8d2ce3542a8d2007"),
}
CALL_PINS = (
    ("NPC_PetTransManStatus", 0x4c1d48, "NPC_PetTransManGetAns"),
    ("NPC_PetTransManStatus", 0x4c1ef9, "GetNewPet"),
    ("PETTRANS_PetTransManStatus", 0x44b4bb, "GetNewPet"),
)


def trace_calculation(text):
    """Preserve small arithmetic traces and three bounded argument windows.

    A matching function fingerprint is not a formula proof. The report
    contains decoded instruction metadata, never original executable bytes
    or entire merchant/NPC functions.
    """
    functions = parse_disassembly(text)
    selected = {}
    for name, (address, count, digest) in TRACE_PINS.items():
        candidates = [f for f in functions if normalized(f["symbol"]) == name]
        if len(candidates) != 1:
            raise ValueError("missing or ambiguous pinned function: " + name)
        f = candidates[0]
        ins = f["instructions"]
        actual = hashlib.sha256(json.dumps(ins,separators=(",",":")).encode()).hexdigest()
        if (f["va"],len(ins),actual) != (address,count,digest):
            raise ValueError("pinned instruction identity drift: " + name)
        selected[name] = ins
    windows = []
    for caller, call_va, target in CALL_PINS:
        ins = selected[caller]
        hits = [i for i,(va,_) in enumerate(ins) if va == call_va]
        if len(hits) != 1:
            raise ValueError("missing or ambiguous call site")
        i = hits[0]
        m = CALL.match(ins[i][1])
        if not m or int(m[1],16)!=TRACE_PINS[target][0] or normalized(m[2])!=target:
            raise ValueError("call target identity drift")
        windows.append({"caller":caller,"call_va":call_va,"target":target,
                        "instructions":ins[max(0,i-40):i+12]})
    return {"calculation": selected["NPC_PetTransManGetAns"],
            "base_calculation": selected["PETTRANS_getPetBase"],
            "caller_windows": windows,
            "prior_artifact_id": 16062618442,
            "prior_report_sha256":"e6b39103185a46a9741b7cc483a834ed3e5370a95f0f14e4f6197d6806c1502e",
            "native_formula_verified": False,
            "native_execution_verified": False}


def trace_distribution(text):
    """Extract bounded regions for the two distinct allocation paths.

    Use exact previous function identity pins and observed direct call
    boundaries, not a guessed instruction address. Keep all intervening
    branches (including their possible rejection paths) for review.
    """
    funcs = parse_disassembly(text)
    selected = {}
    for name in ("NPC_PetTransManStatus", "PETTRANS_PetTransManStatus", "GetNewPet"):
        address,count,digest = TRACE_PINS[name]
        matches = [f for f in funcs if normalized(f["symbol"]) == name]
        if len(matches) != 1:
            raise ValueError("distribution function identity missing: " + name)
        f = matches[0]
        ins = f["instructions"]
        if (f["va"],len(ins),hashlib.sha256(json.dumps(ins,separators=(",",":")).encode()).hexdigest()) != (address,count,digest):
            raise ValueError("distribution function identity drift: " + name)
        selected[name]=ins
    def between(name,start,end,before=0,after=0):
        ins=selected[name]
        by_va={va:i for i,(va,_) in enumerate(ins)}
        if len(by_va)!=len(ins) or start not in by_va or end not in by_va:
            raise ValueError("allocation instruction boundary drift")
        a,b=by_va[start],by_va[end]
        if a>b:
            raise ValueError("reversed allocation interval")
        out=ins[max(0,a-before):min(len(ins),b+after+1)]
        if len(out)>320:
            raise ValueError("allocation trace exceeds review bound")
        return out
    def record(name,ins):
        return {"function":name,"first_va":ins[0][0],"last_va":ins[-1][0],
                "instruction_count":len(ins),
                "trace_sha256":hashlib.sha256(json.dumps(ins,separators=(",",":")).encode()).hexdigest(),
                "integer_division_vas":[va for va,t in ins if t.split()[0] in {"idiv","div"}],
                "instructions":ins}
    npc=between("NPC_PetTransManStatus",0x4c1d48,0x4c1ef9,before=40,after=12)
    alt=between("PETTRANS_PetTransManStatus",0x44b4bb,0x44b4bb,before=180,after=12)
    new=selected["GetNewPet"]
    # Keep bounded windows around each distinct direct call in the creation
    # function and record its non-call arithmetic candidates separately.
    calls=[]
    for i,(va,t) in enumerate(new):
        m=CALL.match(t)
        if m:
            calls.append({"call_va":va,"target_va":int(m[1],16),"target_symbol":m[2],
                          "window":new[max(0,i-6):i+5]})
    arithmetic=[(va,t) for va,t in new if t.split()[0] in {
        "imul","mul","idiv","div","shl","shr","sar","and","or","add","sub","cmp",
        "fild","fld","fmul","fistp","fadd","fsub","fdiv"}]
    if len(calls)>128 or len(arithmetic)>256:
        raise ValueError("creation trace exceeds review scope")
    return {"schema":"stoneage.pet.recovered25.rebirth_distribution_trace.r1",
            "npc_weighted_distribution":record("NPC_PetTransManStatus",npc),
            "alternate_distribution":record("PETTRANS_PetTransManStatus",alt),
            "creation_call_count":len(calls),"creation_calls":calls,
            "creation_arithmetic_candidates":arithmetic,
            "native_distribution_execution_verified":False,
            "native_creation_execution_verified":False,
            "official_closures":0}


def trace_creation(text):
    """Preserve the exact GetNewPet function's bounded decoded trace.

    The previous report omitted moves, branch joins and setter arguments.
    Retain those instructions to recover actual initialization semantics,
    including calls that may overwrite or preserve saved pet fields.
    The trace is not a state-transition proof.
    """
    name="GetNewPet"
    address,count,digest=TRACE_PINS[name]
    matches=[f for f in parse_disassembly(text) if normalized(f["symbol"])==name]
    if len(matches)!=1:
        raise ValueError("creation function missing or ambiguous")
    f=matches[0]
    ins=f["instructions"]
    actual=hashlib.sha256(json.dumps(ins,separators=(",",":")).encode()).hexdigest()
    if (f["va"],len(ins),actual)!=(address,count,digest):
        raise ValueError("creation function identity drift")
    if not ins or len(ins)>512 or ins[0][0]!=address:
        raise ValueError("creation instruction scope drift")
    by_va=dict(ins)
    if len(by_va)!=len(ins):
        raise ValueError("duplicate creation instruction address")
    branches=[]
    calls=[]
    for i,(va,t) in enumerate(ins):
        m=CALL.match(t)
        if m:
            calls.append({"call_va":va,"target_va":int(m[1],16),
                          "target_symbol":m[2]})
        jump=re.match(r"^(j[a-z]+)\s+(?:0x)?([0-9a-fA-F]+)(?:\s|$)",t)
        if jump:
            target=int(jump[2],16)
            branches.append({"va":va,"mnemonic":jump[1],"target_va":target,
                             "target_inside_function":target in by_va,
                             "fallthrough_va":ins[i+1][0] if i+1<len(ins) else None})
    return {"schema":"stoneage.pet.recovered25.rebirth_creation_trace.r1",
            "entry_va":address,"instruction_count":count,
            "decoded_instruction_sha256":actual,
            "instructions":ins,"direct_calls":calls,"branches":branches,
            "native_random_offsets_verified":False,
            "native_rank_selection_verified":False,
            "native_state_setters_verified":False,
            "full_native_rebirth_execution_verified":False,
            "official_closures":0}


def trace_caller_transition(text):
    """Pin both caller bodies, preserving branch joins and side-effect order.

    A direct-call list alone cannot establish execution order: the helper
    removal call may be on a backward branch before GetNewPet. Keep each
    caller independently and explicitly identify unresolved external calls.
    """
    functions=parse_disassembly(text)
    results={}
    expected_calls={
        "NPC_PetTransManStatus": {
            0x4c1d48:"NPC_PetTransManGetAns",0x4c1ef9:"GetNewPet",
            0x4c24b5:"NPC_TransmigrationDelPetDel",0x4c263f:"CHAR_DelItem",
            0x4c2680:"NPC_NowEventSetFlg"},
        "PETTRANS_PetTransManStatus": {0x44b4bb:"GetNewPet"},
    }
    for name,pins in expected_calls.items():
        address,count,digest=TRACE_PINS[name]
        matches=[f for f in functions if normalized(f["symbol"])==name]
        if len(matches)!=1:
            raise ValueError("transition caller missing or ambiguous: "+name)
        f=matches[0]
        ins=f["instructions"]
        actual=hashlib.sha256(json.dumps(ins,separators=(",",":")).encode()).hexdigest()
        if (f["va"],len(ins),actual)!=(address,count,digest) or count>800:
            raise ValueError("transition caller fingerprint drift: "+name)
        by_va=dict(ins)
        if len(by_va)!=len(ins):
            raise ValueError("duplicate transition instruction addresses")
        for va,target in pins.items():
            m=CALL.match(by_va.get(va,""))
            if not m or normalized(m[2])!=target:
                raise ValueError("transition call site drift: "+target)
        branches=[]
        calls=[]
        for i,(va,t) in enumerate(ins):
            m=CALL.match(t)
            if m:
                calls.append({"call_va":va,"target_va":int(m[1],16),"target_symbol":m[2]})
            jump=re.match(r"^(j[a-z]+)\s+(?:0x)?([0-9a-fA-F]+)(?:\s|$)",t)
            if jump:
                target=int(jump[2],16)
                branches.append({"va":va,"mnemonic":jump[1],"target_va":target,
                    "target_inside_function":target in by_va,
                    "backward":target<va,
                    "fallthrough_va":ins[i+1][0] if i+1<len(ins) and jump[1]!="jmp" else None})
        results[name]={"entry_va":address,"instruction_count":count,
                       "decoded_instruction_sha256":actual,"instructions":ins,
                       "branches":branches,"direct_calls":calls,
                       "pinned_side_effect_sites":{hex(k):v for k,v in pins.items()}}
    return {"schema":"stoneage.pet.recovered25.rebirth_caller_transition_trace.r1",
            "callers":results,"static_control_flow_not_execution":True,
            "native_caller_eligibility_verified":False,
            "native_helper_removal_verified":False,
            "native_item_consumption_verified":False,
            "native_full_rebirth_execution_verified":False,
            "official_closures":0}


def screen(data, text):
    if hashlib.sha256(data).hexdigest()!=EXE_SHA:
        raise ValueError("preserved executable fingerprint mismatch")
    report = screen_disassembly(text)
    report["calculation_trace"] = trace_calculation(text)
    report["distribution_trace"] = trace_distribution(text)
    report["creation_trace"] = trace_creation(text)
    report["caller_transition_trace"] = trace_caller_transition(text)
    return report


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
