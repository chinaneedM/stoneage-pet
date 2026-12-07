"""Compare real recovered25 compliance work stats to the existing base model.

Reuse the accepted WORLD36 native capture replay and its actual compliance
call. A narrow observer changes only four wild internal stats, then records
the actual new pet's persistent stats and work fields after native compliance.
No new battle/growth/compliance model. No claim of equipment or other modifiers.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as cap
from tools.stoneage_player_growth_model import base_derived_stats

CASES = (
    (400,520,740,780), (2000,2000,2000,2000),
    (1013,1014,1015,1016), (1717,2933,5319,4301),
    (99,101,199,201), (2500,500,1000,3500),
    (10000,3300,7800,9500), (12345,23456,34567,45678),
)
# The pinned descendant enum orders maxHP/maxMP then attack, defense, quick,
# then FIXVITAL/FIXSTR/FIXTOUGH/FIXDEX. Native WORLD36 already verifies
# maxHP at work 13 and maxMP at 14. Verify the candidate following offsets
# against actual native results; do not assume the rest of the enum aligns.
WORK_KEYS = {"max_hp":13,"attack_power":15,"defence_power":16,"quick":17,
             "fix_vital":18,"fix_str":19,"fix_tough":20,"fix_dex":21}


class Observer:
    code=()
    data=()
    stubs={}
    endpoint=cap.SUCCESS_END
    from_entry=False

    def __init__(self, internal):
        self.internal=internal
        self.rows=[]

    def initialize(self, cpu):
        self.cpu=cpu
        address=cap.CHAR_TABLE+cap.WILD*cap.CHAR_STRIDE+4+13*4
        cpu.mem_write(address,struct.pack("<4i",*self.internal))

    def probe_requirement(self):
        pass

    def prepare_score_frame(self, bp):
        pass

    def observe(self,address):
        if address != 0x46925c:
            return
        from unicorn.x86_const import UC_X86_REG_ESI
        who=self.cpu.reg_read(UC_X86_REG_ESI)
        record=cap.CHAR_TABLE+who*cap.CHAR_STRIDE
        internal=struct.unpack("<4i",self.cpu.mem_read(record+4+13*4,16))
        values={name:struct.unpack("<i",self.cpu.mem_read(
            record+cap.WORK_OFFSET+key*4,4))[0]
                for name,key in WORK_KEYS.items()}
        self.rows.append({"created_index":who,"internal":list(internal),"work":values})

    def result(self):
        if len(self.rows)!=1:
            raise AssertionError("expected one completed native compliance call")
        return self.rows[0]


def derive(archive,exe):
    raw=exe.read_bytes()
    _,take,_,_,symbols=cap.original_image(raw,cap.SYMBOLS)
    baseline=json.loads(cap.REPORT.read_bytes())
    cap.verify_archive(archive,baseline["source_member"],raw)
    rows=[]
    for internal in CASES:
        observer=Observer(internal)
        trace=cap.replay(take,[3,4,-1,6,-1],[3,4,6],tail=observer,
                         hp_mp=(1,1),level=1)
        actual=trace["tail"]
        expected=base_derived_stats(*internal)
        if trace["result_flag"]!=1 or actual["internal"]!=list(internal):
            raise AssertionError("native capture did not preserve internal stats")
        if actual["work"]!=expected:
            raise AssertionError(f"native work stats differ for {internal}: {actual['work']} vs {expected}")
        rows.append({"internal":list(internal),"native_work":actual["work"],
                     "shared_base_model":expected,"created_index":actual["created_index"]})
    return {"schema":"stoneage.pet.recovered25.native_base_projection.r1",
            "source_exe_sha256":cap.EXE_SHA,"archive_sha256":cap.ARCHIVE_SHA,
            "world36_receipt_blob":"57188e87663adc8c26791adc38840fe51f2f60f7",
            "world36_replay_blob":"1c490aea7548f7506e44473623aecd9e17799b19",
            "shared_base_model_blob":"7cc480687c5f096155eacc44fb2b73b9fda412bc",
            "descendant_work_enum_blob":"f23de0fa77b1853c4ea1a49c90237ee6e2737de0",
            "native_compliance_entry":symbols["__CHAR_complianceParameter"],
            "observation_va":0x46925c,"work_keys":WORK_KEYS,"cases":rows,
            "case_count":len(rows),"scope":"Controlled ordinary capture, no equipment, actual native compliance before later capture side effects. Shared base arithmetic comparison only.",
            "full_original_process_started":False,"equipment_variants_tested":False,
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
