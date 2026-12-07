"""Differential native owner-transmigration loyalty boundary.

Use actual WORLD36 compliance and controlled owner state. Do not assume that
the later source's CHAR_GetLevel or its cap is present or initialized. Record
native observations, config reads, and possible reference caps; do not select
a rule just because a finite sample matches.
"""
import argparse
import json
from pathlib import Path
import struct
from tools import stoneage_capture_roster_source as cap
from tools.pet_recovered25_native_loyalty_probe import Observer
from tools.pet_recovered25_loyalty_model import visible_loyalty


class OwnerObserver(Observer):
    def __init__(self,case,count):
        super().__init__(case)
        self.count=count
        self.reads=set()

    def initialize(self,cpu):
        super().initialize(cpu)
        from unicorn import UC_HOOK_MEM_READ
        from unicorn.x86_const import UC_X86_REG_EIP
        def read(machine,access,address,size,value,context):
            ip=machine.reg_read(UC_X86_REG_EIP)
            # Config/global reads in the loyalty region; exclude character
            # records, stack and constant bytes already recorded in #373.
            if 0x439500<=ip<0x439700 and 0x5ab000<=address<0x6d0000 and size in (1,2,4):
                val=int.from_bytes(machine.mem_read(address,size),"little")
                self.reads.add((ip,address,size,val))
        cpu.hook_add(UC_HOOK_MEM_READ,read)

    def observe(self,address):
        super().observe(address)
        if address==0x438840:
            owner=cap.CHAR_TABLE+cap.ACTOR*cap.CHAR_STRIDE
            self.put(owner+4+79*4,self.count)

    def result(self):
        return super().result()|{"owner_transmigration":self.count,
                                "global_reads":[list(x) for x in sorted(self.reads)]}


def derive(archive,exe):
    raw=exe.read_bytes()
    _,take,_,_,_=cap.original_image(raw,cap.SYMBOLS)
    baseline=json.loads(cap.REPORT.read_bytes())
    cap.verify_archive(archive,baseline["source_member"],raw)
    cases=[]
    for label,ol,ch,pl,mod,var,valid in (
        ("low",20,20,100,100,0,True),
        ("mid",80,30,100,100,0,True),
        ("high_even",130,20,130,100,-500,True),
        ("high_odd",131,20,130,100,-500,True),
        ("level150",150,20,130,100,-500,True),
        ("cap",100,100,1,1,-1000,True),
        ("no_owner",20,30,40,50,500,False),
    ):
        args=(ol,ch,pl,mod,var,valid)
        keys=("owner_level","effective_charm","pet_level","modai","variable_ai","owner_valid")
        reference=visible_loyalty(**dict(zip(keys,args)),owner_transmigration=0)
        for count in (0,1,2,6):
            result=cap.replay(take,[3,4,-1,6,-1],[3,4,6],
                tail=OwnerObserver((label,*args),count),hp_mp=(1,1),level=1)
            if result["result_flag"]!=1:
                raise AssertionError("controlled capture failed")
            obs=result["tail"]
            actual=obs["candidate_ai"]
            if count==0 and actual!=reference:
                raise AssertionError("accepted untransmigrated model drift")
            cases.append({"case":label,"inputs":dict(zip(keys,args)),
                "owner_transmigration":count,"native_ai":actual,
                "untransmigrated_reference":reference,"global_reads":obs["global_reads"]})
    return {"schema":"stoneage.pet.recovered25.native_loyalty_owner_boundary.r1",
            "source_exe_sha256":cap.EXE_SHA,"archive_sha256":cap.ARCHIVE_SHA,
            "case_count":len(cases),"cases":cases,
            "nonzero_owner_count_differs":sum(r["owner_transmigration"]>0 and
                r["native_ai"]!=r["untransmigrated_reference"] for r in cases),
            "owner_count_field_injected":79,"fixture_owner_config_not_authenticated":True,
            "owner_transmigration_formula_admitted":False,
            "capture_timing_verified":False,"full_original_process_started":False,
            "historical_official_deployment_verified":False,
            "official_closures":0,"original_assets_published":False}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe),indent=2,sort_keys=True))


if __name__=="__main__":
    main()
