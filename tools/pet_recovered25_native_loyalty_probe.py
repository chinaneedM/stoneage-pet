"""Probe recovered25 visible loyalty at the real native compliance entry.

Reuse WORLD36's original native execution and accepted field observation site.
Capture normally calculates compliance BEFORE owner assignment. Inject a
controlled already-owned state at that exact entry to distinguish the formula
from the acquisition order. This does not alter the local capture runtime.
The candidate work keys 34/36 and input keys 17/18 are version-specific
hypotheses; only differential native results can establish them.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as cap

# label, owner level, owner effective charm, pet level, MODAI, VARIABLEAI,
# valid owner. All untransmigrated; owner trans bonus is a separate boundary.
CASES = (
    ("baseline",20,30,40,50,0,True),
    ("owner_level",40,30,40,50,0,True),
    ("owner_charm",20,60,40,50,0,True),
    ("pet_level",20,30,20,50,0,True),
    ("modai",20,30,40,100,0,True),
    ("hidden_positive",20,30,40,50,500,True),
    ("hidden_negative",20,30,40,50,-500,True),
    ("hidden_fraction_positive",20,30,40,50,199,True),
    ("hidden_fraction_negative",20,30,40,50,-199,True),
    ("zero_modai",20,30,40,0,0,True),
    ("negative_modai",20,30,40,-1,0,True),
    ("clamp_upper",100,100,1,1,10000,True),
    ("cap_before_penalty",100,100,1,1,-1000,True),
    ("clamp_lower",1,1,100,100,-10000,True),
    ("no_owner",20,30,40,50,500,False),
    ("fraction_base",13,17,19,23,0,True),
)
KEYS={"level":8,"modai":17,"variable_ai":18,"transmigration":79,
      "work_owner":83,"candidate_work_fix_charm":34,"candidate_work_fix_ai":36}


def descendant_reference(owner_level,charm,pet_level,modai,variable_ai,owner_valid):
    if not owner_valid:
        return 0
    modai=modai if modai>0 else 100
    base=min(100,int(owner_level*charm*1.10/(pet_level*modai)*100))
    return max(0,min(100,int(base+variable_ai*0.01)))


class Observer:
    code=()
    data=()
    stubs={}
    endpoint=cap.SUCCESS_END
    from_entry=False

    def __init__(self,case):
        self.case=case
        self.rows=[]
        self.before=None

    def initialize(self,cpu):
        self.cpu=cpu

    def probe_requirement(self):
        pass

    def prepare_score_frame(self,bp):
        pass

    def put(self,addr,value):
        self.cpu.mem_write(addr,struct.pack("<i",value))

    def get(self,addr):
        return struct.unpack("<i",self.cpu.mem_read(addr,4))[0]

    def observe(self,address):
        from unicorn.x86_const import UC_X86_REG_ESP, UC_X86_REG_ESI
        if address==0x438840:
            if self.before is not None:
                raise AssertionError("multiple compliance entries")
            _,ol,ch,pl,mod,var,valid=self.case
            who=self.get(self.cpu.reg_read(UC_X86_REG_ESP)+4)
            rec=cap.CHAR_TABLE+who*cap.CHAR_STRIDE
            owner=cap.CHAR_TABLE+cap.ACTOR*cap.CHAR_STRIDE
            for k,v in ((8,ol),(79,0)):
                self.put(owner+4+k*4,v)
            self.put(owner+cap.WORK_OFFSET+34*4,ch)
            for k,v in ((8,pl),(17,mod),(18,var)):
                self.put(rec+4+k*4,v)
            self.put(rec+cap.WORK_OFFSET+83*4,cap.ACTOR if valid else -1)
            self.before={"created_index":who,"owner_index":cap.ACTOR if valid else -1}
        elif address==0x46925c:
            who=self.cpu.reg_read(UC_X86_REG_ESI)
            if self.before is None or who!=self.before["created_index"]:
                raise AssertionError("compliance identity changed")
            rec=cap.CHAR_TABLE+who*cap.CHAR_STRIDE
            # Inspect a narrow work-field range for independent key mapping.
            work={str(k):self.get(rec+cap.WORK_OFFSET+k*4) for k in range(30,41)}
            self.rows.append({"work_30_to_40":work,"candidate_ai":work["36"]})

    def result(self):
        if len(self.rows)!=1:
            raise AssertionError("expected a single completed native compliance")
        return self.before|self.rows[0]


def derive(archive,exe):
    raw=exe.read_bytes()
    _,take,_,_,symbols=cap.original_image(raw,cap.SYMBOLS)
    baseline=json.loads(cap.REPORT.read_bytes())
    cap.verify_archive(archive,baseline["source_member"],raw)
    rows=[]
    for case in CASES:
        label,*args=case
        trace=cap.replay(take,[3,4,-1,6,-1],[3,4,6],
                         tail=Observer(case),hp_mp=(1,1),level=1)
        if trace["result_flag"]!=1:
            raise AssertionError("controlled native capture failed")
        actual=trace["tail"]
        expected=descendant_reference(*args)
        rows.append({"case":label,"inputs":dict(zip(("owner_level","effective_charm",
            "pet_level","modai","variable_ai","owner_valid"),args)),
            **actual,"descendant_reference":expected,"matches_candidate":actual["candidate_ai"]==expected})
    # Do not hide differences. Require the source-shaped cases to demonstrate
    # actual field sensitivity, or label the formula/key as unresolved.
    matching_keys=[k for k in rows[0]["work_30_to_40"]
                   if all(r["work_30_to_40"][k]==r["descendant_reference"] for r in rows)]
    matches=sum(r["matches_candidate"] for r in rows)
    return {"schema":"stoneage.pet.recovered25.native_loyalty_probe.r1",
            "source_exe_sha256":cap.EXE_SHA,"archive_sha256":cap.ARCHIVE_SHA,
            "world36_replay_blob":"1c490aea7548f7506e44473623aecd9e17799b19",
            "descendant_char_c_blob":"fcc14db98511e5e0f62e05dec74ce55c6838acfb",
            "native_entry":symbols["__CHAR_complianceParameter"],
            "candidate_keys":KEYS,"cases":rows,"case_count":len(rows),
            "candidate_match_count":matches,"all_matching_work_keys":matching_keys,
            "candidate_formula_verified":matches==len(rows) and matching_keys==["36"],
            "owner_state_injected_at_compliance_entry":True,
            "owner_transmigration_bonus_tested":False,"capture_initial_ai_order_verified":False,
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
