"""Close the source-scoped owner loyalty correction using actual native order.

Verify the immediate constant 140 is executed on the owner count branch and
compare raw-before-clamp versus already-clamped candidate arithmetic. Keep
the accepted public model unchanged until these measurements are reviewed.
"""
import argparse
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import re
import subprocess

from tools import stoneage_capture_roster_source as cap
from tools.pet_recovered25_native_loyalty_owner_boundary import OwnerObserver
from tools.pet_recovered25_loyalty_model import BASE, DELTA
from tools.pet_recovered25_rebirth_total_replay import round_binary

ROOT=Path(__file__).resolve().parents[1]
PRIOR=ROOT/"evidence/source-screen/recovered25-native-loyalty-owner-boundary.json"
KEYS=("owner_level","effective_charm","pet_level","modai","variable_ai","owner_valid")


def projection(args,count,*,clamp_first=False,round_floor=False,cap_level=140):
    ol,ch,pl,mod,var,valid=args
    if not valid:
        return 0
    mod=mod if mod>0 else 100
    r=lambda x:round_binary(x,64)
    base=min(100,int(r(r(r(Fraction(ol*ch)*BASE)/Fraction(pl*mod))*100)))
    current=int(r(Fraction(base)+r(Fraction(var)*DELTA)))
    if clamp_first:
        current=max(0,min(100,current))
    if count>0:
        current+=(cap_level-ol)//2 if round_floor else int(Fraction(cap_level-ol,2))
    return max(0,min(100,current))


class TraceObserver(OwnerObserver):
    def __init__(self,case,count,watch):
        super().__init__(case,count)
        self.watch=watch
        self.executed=set()

    def observe(self,address):
        super().observe(address)
        if address in self.watch:
            self.executed.add(address)


def static_immediate_sites(exe):
    text=subprocess.check_output(["objdump","-d","-Mintel","--no-show-raw-insn",
        "--start-address=0x439500","--stop-address=0x439700",str(exe)],
        text=True,errors="replace")
    rows=[]
    for line in text.splitlines():
        m=re.match(r"^\s*([0-9a-f]+):\s+(\S+)\s+(.+)$",line,re.I)
        if not m:
            continue
        # Do not confuse memory displacements with the actual immediate.
        operand=m[3].split(",")[-1].strip()
        if operand.lower() in ("0x8c","140"):
            rows.append({"va":int(m[1],16),"mnemonic":m[2],
                         "immediate":140})
    return rows


def derive(archive,exe):
    _,take,_,_,_=cap.original_image(exe.read_bytes(),cap.SYMBOLS)
    baseline=json.loads(cap.REPORT.read_bytes())
    cap.verify_archive(archive,baseline["source_member"],exe.read_bytes())
    raw=PRIOR.read_bytes()
    if hashlib.sha256(raw).hexdigest()!="fa0cb6f24b442e32d0db4d7460c6beb208bedda530bd5d1a8cbe7066f98c4bc3":
        raise ValueError("prior receipt drift")
    prior=json.loads(raw)
    sites=static_immediate_sites(exe)
    watch={r["va"] for r in sites}
    cases=[]
    for row in prior["cases"]:
        args=tuple(row["inputs"][k] for k in KEYS)
        cases.append(("prior_"+row["case"],args,row["owner_transmigration"],row["native_ai"]))
    # Test signed odd differences, and cases distinguishing pre-clamp from
    # post-clamp bonus addition at both ends of the loyalty range.
    for ol in (1,2,79,139,140,141,142,151,159,160,199):
        for count in (0,1):
            cases.append((f"level_{ol}",(ol,20,130,100,-500,True),count,None))
    for label,args in (
        ("negative_before_positive",(20,20,100,100,-5000,True)),
        ("positive_before_negative",(151,100,1,1,5000,True)),
        ("positive_overflow",(140,100,1,1,5000,True)),
        ("negative_underflow",(151,1,130,100,-10000,True)),
        ("fraction_before_bonus",(141,20,130,100,-199,True)),
    ):
        for count in (0,1,2):
            cases.append((label,args,count,None))
    rows=[]
    for label,args,count,prior_ai in cases:
        observer=TraceObserver((label,*args),count,watch)
        trace=cap.replay(take,[3,4,-1,6,-1],[3,4,6],tail=observer,hp_mp=(1,1),level=1)
        if trace["result_flag"]!=1:
            raise AssertionError("controlled native capture failed")
        actual=trace["tail"]["candidate_ai"]
        if prior_ai is not None and prior_ai!=actual:
            raise AssertionError("prior native observation drift")
        rows.append({"case":label,"inputs":dict(zip(KEYS,args)),
            "owner_transmigration":count,"native_ai":actual,
            "candidate":projection(args,count),
            "preclamp_candidate":projection(args,count,clamp_first=True),
            "floor_candidate":projection(args,count,round_floor=True),
            "cap160_candidate":projection(args,count,cap_level=160),
            "executed_immediate_sites":sorted(observer.executed)})
    counts={k:sum(r[k]!=r["native_ai"] for r in rows)
            for k in ("candidate","preclamp_candidate","floor_candidate","cap160_candidate")}
    executed_positive=sorted({v for r in rows if r["owner_transmigration"]>0 and r["inputs"]["owner_valid"]
                              for v in r["executed_immediate_sites"]})
    executed_zero=sorted({v for r in rows if r["owner_transmigration"]==0
                         for v in r["executed_immediate_sites"]})
    return {"schema":"stoneage.pet.recovered25.native_loyalty_owner_order.r1",
            "archive_sha256":cap.ARCHIVE_SHA,"source_exe_sha256":cap.EXE_SHA,
            "case_count":len(rows),"prior_cases_reproduced":len(prior["cases"]),
            "immediate_sites":sites,"executed_positive_owner_sites":executed_positive,
            "executed_zero_owner_sites":executed_zero,
            "mismatch_counts":counts,"cases":rows,
            "candidate_supported":counts["candidate"]==0 and bool(set(executed_positive)-set(executed_zero))
                                  and all(counts[k]>0 for k in counts if k!="candidate"),
            "owner_transmigration_model_changed":False,
            "historical_official_deployment_verified":False,
            "full_original_process_started":False,"official_closures":0,
            "original_assets_published":False}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe),indent=2,sort_keys=True))


if __name__=="__main__":
    main()
