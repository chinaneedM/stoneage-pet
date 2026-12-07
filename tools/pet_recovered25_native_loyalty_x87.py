"""Resolve native loyalty rounding using the existing original compliance replay.

Test exact binary rational candidates, not ad hoc minus-one corrections.
Preserve every mismatch; passing the probe is not formula acceptance.
"""
import argparse
from fractions import Fraction
import hashlib
import itertools
import json
from pathlib import Path
import re
import struct
import subprocess

from tools import stoneage_capture_roster_source as cap
from tools.pet_recovered25_native_loyalty_probe import CASES, Observer
from tools.pet_recovered25_rebirth_total_replay import round_binary

ROOT=Path(__file__).resolve().parents[1]
RECEIPT=ROOT/"evidence/source-screen/recovered25-native-loyalty-probe.json"
RECEIPT_SHA="6b87a6925e0cd4e254c45dd33219518746bd492dc9641726e509a48032ccec21"


def constant(value, bits):
    if bits==32:
        value=struct.unpack("<f",struct.pack("<f",value))[0]
    return Fraction.from_float(value)


def project(args, *, precision, base_bits, delta_bits):
    ol,ch,pl,mod,var,valid=args
    if not valid:
        return 0
    mod=mod if mod>0 else 100
    r=lambda x:round_binary(x,precision)
    # Explicit x87 intermediate rounding, then C truncation at assignments.
    base=min(100,int(r(r(r(Fraction(ol*ch)*constant(1.10,base_bits))
                         /Fraction(pl*mod))*100)))
    delta=r(Fraction(var)*constant(0.01,delta_bits))
    return max(0,min(100,int(r(Fraction(base)+delta))))


def extra_cases():
    # Cross signed integral and neighboring fractional hidden increments,
    # with low, intermediate and capped base scores.
    rows=[]
    for label,ol,ch,pl,mod in (
        ("low",3,10,20,50),("mid",20,30,40,50),
        ("cap",100,100,1,1),("exact",5,6,3,100),
    ):
        for delta in (-10000,-1001,-1000,-999,-501,-500,-499,-100,-99,-1,0,
                      1,99,100,499,500,501,999,1000,1001,10000):
            rows.append((f"{label}_{delta}",ol,ch,pl,mod,delta,True))
    return rows


def static_constants(exe,take):
    # Only report operands whose decoded value matches the two hypotheses;
    # no original instruction bytes or source table are exported.
    text=subprocess.check_output(["objdump","-d","-Mintel","--no-show-raw-insn",
        "--start-address=0x438840","--stop-address=0x4398e0",str(exe)],
        text=True,errors="replace")
    rows=[]
    for line in text.splitlines():
        m=re.search(r"^\s*([0-9a-f]+):\s+(f(?:ld|mul|div|add|sub)\w*)\s+(DWORD|QWORD) PTR (?:ds:)?(0x[0-9a-f]+)",line,re.I)
        if not m:
            continue
        va=int(m[4],16)
        bits=32 if m[3].upper()=="DWORD" else 64
        try:
            value=struct.unpack("<f" if bits==32 else "<d",take(va,bits//8))[0]
        except ValueError:
            continue
        if value in (float(constant(0.01,bits)),float(constant(1.10,bits))):
            rows.append({"instruction_va":int(m[1],16),"operand_va":va,
                         "bits":bits,"value_hex":value.hex()})
    return rows


def derive(archive,exe):
    raw=exe.read_bytes()
    _,take,_,_,_=cap.original_image(raw,cap.SYMBOLS)
    baseline=json.loads(cap.REPORT.read_bytes())
    cap.verify_archive(archive,baseline["source_member"],raw)
    prior_raw=RECEIPT.read_bytes()
    if hashlib.sha256(prior_raw).hexdigest()!=RECEIPT_SHA:
        raise ValueError("prior loyalty report drift")
    prior=json.loads(prior_raw)
    prior_by_name={r["case"]:r["candidate_ai"] for r in prior["cases"]}
    variants=[{"precision":p,"base_bits":b,"delta_bits":d}
              for p,b,d in itertools.product((24,53,64),(32,64),(32,64))]
    rows=[]
    for case in (*CASES,*extra_cases()):
        label,*args=case
        trace=cap.replay(take,[3,4,-1,6,-1],[3,4,6],tail=Observer(case),hp_mp=(1,1),level=1)
        if trace["result_flag"]!=1:
            raise AssertionError("controlled native capture failed")
        actual=trace["tail"]["candidate_ai"]
        if label in prior_by_name and actual!=prior_by_name[label]:
            raise AssertionError("previous native observation drift")
        rows.append({"case":label,"inputs":args,"native_ai":actual})
    comparisons=[]
    for v in variants:
        mismatches=[{"case":r["case"],"native":r["native_ai"],
                     "candidate":project(r["inputs"],**v)}
                    for r in rows if project(r["inputs"],**v)!=r["native_ai"]]
        comparisons.append({**v,"mismatch_count":len(mismatches),
                            "mismatches":mismatches})
    matching=[{k:r[k] for k in ("precision","base_bits","delta_bits")}
              for r in comparisons if r["mismatch_count"]==0]
    return {"schema":"stoneage.pet.recovered25.native_loyalty_x87.r1",
            "source_exe_sha256":cap.EXE_SHA,"archive_sha256":cap.ARCHIVE_SHA,
            "previous_receipt_sha256":RECEIPT_SHA,
            "replay_x87_control_word":"0x037f",
            "static_constant_candidates":static_constants(exe,take),
            "case_count":len(rows),"previous_cases_reproduced":len(CASES),
            "cases":rows,"candidate_comparisons":comparisons,
            "exact_matching_candidates":matching,
            "unique_candidate_match":len(matching)==1,
            "owner_transmigration_bonus_tested":False,
            "full_original_process_started":False,"historical_official_deployment_verified":False,
            "official_closures":0,"original_assets_published":False}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe),indent=2,sort_keys=True))


if __name__=="__main__":
    main()
