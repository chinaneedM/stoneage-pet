"""Transfer the actual native wild creator record into native capture.

Two bounded CPU contexts, one authenticated original image. Copy the complete
creator record in memory, preserving all fields except explicit battle injury
HP. Native capture starts at function entry; roster/owner/battle state is a
controlled fixture. Never emit the raw character record or original assets.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as cap
from tools import stoneage_world37_capture_tail_source as full
from tools.pet_recovered25_wild_birth_replay import (
    CREATOR, END, FIELDS, replay, symbols,
)
from tools.pet_recovered25_wild_creation_return import CompleteCreation

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"evidence/source-screen/recovered25-wild-creation-return.json"
SOURCE_SHA="7ee419e495cd7f7dab73a41da7f01b5250f6eb9d59d6d14a5ab5af9f5384501d"
HOLES=[3,4,-1,6,-1]
FULL=[3,4,5,6,7]
PRESENT=[3,4,6]


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def fields(raw):
    result={name:struct.unpack_from("<i",raw,4+key*4)[0] for name,key in FIELDS.items()}
    result["allocpoint"] &= 0xffffffff
    return result


class Transfer(full.Tail):
    def __init__(self,raw,injured_hp):
        key=fields(raw)["template"]
        super().__init__(key,{},from_entry=True)
        self.wild_items=[]
        self.raw=raw
        self.injured_hp=injured_hp
        self.transfer_record=None
        self.entry_work=None

    def initialize(self,cpu):
        super().initialize(cpu)
        address=full.char(cap.WILD)
        if len(self.raw)!=cap.CHAR_STRIDE:
            raise ValueError("complete native source record required")
        cpu.mem_write(address,self.raw)
        transferred=bytes(cpu.mem_read(address,cap.CHAR_STRIDE))
        if transferred!=self.raw:
            raise AssertionError("full native record transfer differs")
        # Explicitly model battle damage, not a replacement birth record.
        max_hp=self.get(address+cap.WORK_OFFSET+13*4)[0]
        old_hp=self.get(address+4+10*4)[0]
        if not 0<self.injured_hp<=old_hp==max_hp:
            raise ValueError("invalid injury overlay")
        self.put(address+4+10*4,self.injured_hp)
        expected=bytearray(transferred)
        struct.pack_into("<i",expected,4+10*4,self.injured_hp)
        self.transfer_record=bytes(cpu.mem_read(address,cap.CHAR_STRIDE))
        if self.transfer_record!=expected or fields(self.transfer_record)!=fields(self.raw):
            raise AssertionError("overlay changed fields other than HP")
        self.entry_work={name:self.get(address+cap.WORK_OFFSET+4*k)[0]
                         for name,k in {"max_hp":13,"quick":17,"capture_default":78,
                                        "pet_flag":83,"tactics":84}.items()}
        self.before=self.snapshot()
        if self.writes:
            raise AssertionError("guest write trace contaminated during initialization")

    def result(self):
        return super().result()


def derive(archive,exe):
    raw=exe.read_bytes()
    _,take,_,_,_=cap.original_image(raw,cap.SYMBOLS|full.SYMBOLS|{"_ENEMY_createEnemy":CREATOR})
    cap.verify_archive(archive,json.loads(cap.REPORT.read_bytes())["source_member"],raw)
    if sha(take(CREATOR,END-CREATOR))!="272ea96beb6b4209879d853a08d75d1331726c501dff585b2d858c1e7579dc0b":
        raise ValueError("creator source differs")
    source=SOURCE.read_bytes()
    if sha(source)!=SOURCE_SHA:
        raise ValueError("accepted complete creator receipt differs")
    prior=json.loads(source)
    condition=json.loads(full.R2B.read_bytes())["original_condition_table"]
    if sha(take(full.TABLE,full.TABLE_SIZE))!=condition["raw_table_sha256"]:
        raise ValueError("capture requirement table differs")
    if 88 in {row["char_int_key_53_value"] for row in condition["rows"]}:
        raise ValueError("fixture key now has capture requirements")
    globals_=symbols(raw)
    results=[]
    configs=(("capturable_get17",1,HOLES,PRESENT,True),
             ("capturable_get55",4,HOLES,PRESENT,True),
             ("uncapturable_get100",2,HOLES,PRESENT,False),
             ("full_roster",4,FULL,FULL,False))
    for name,i,slots,pool,expected_success in configs:
        expected=prior["cases"][i]
        old=expected["creation"]["full_return"]
        creator=CompleteCreation(take,expected["creation"]["occupied_other_slots"],old["master_inputs"])
        birth=replay(raw,globals_,expected["inputs"],continuation=creator)
        if json.loads(json.dumps(birth))!={k:v for k,v in expected.items() if k!="prior_case"}:
            raise AssertionError("accepted creator observation changed")
        source_record=bytes(creator.cpu.mem_read(creator.record(creator.index),cap.CHAR_STRIDE))
        if fields(source_record)!=expected["native"]:
            raise AssertionError("actual source record does not match accepted birth fields")
        observer=Transfer(source_record,1)
        trace=cap.replay(take,slots,pool,level=expected["native"]["level"],
                         hp_mp=(expected["creation"]["hp"],0),tail=observer)
        if observer.requirement_return!=1:
            raise AssertionError("synthetic ordinary target unexpectedly has required items")
        if bool(trace["result_flag"])!=expected_success:
            raise AssertionError(f"capture outcome {name}: {trace['result_flag']} != {expected_success}; score={trace['score']}, roll={trace['roll']}")
        created=trace["created_character"]
        after_wild=bytes(observer.cpu.mem_read(full.char(cap.WILD),cap.CHAR_STRIDE))
        if expected_success:
            if not cap.PET_START<=created<cap.PET_END:
                raise AssertionError("no captured pet in owned partition")
            owned=bytes(observer.cpu.mem_read(full.char(created),cap.CHAR_STRIDE))
            if fields(owned)!=fields(source_record):
                raise AssertionError(f"native capture changed individual birth fields {name}: {fields(owned)} vs {fields(source_record)}")
            if trace["pet"]["owner_work_83"]!=cap.ACTOR or trace["pet"]["type"]!=3:
                raise AssertionError("owned record not bound to actor")
            if trace["roster_after"]!=[3,4,created,6,-1] or observer.get(full.char(cap.WILD))[0]!=0:
                raise AssertionError("capture roster/old wild record state differs")
            owned_result={"index":created,"birth_fields":fields(owned),
                          "owner_index":trace["pet"]["owner_work_83"],
                          "roster":trace["roster_after"],
                          "fixed_ai":observer.get(full.char(created)+cap.WORK_OFFSET+36*4)[0]}
        else:
            if created!=-1 or trace["roster_after"]!=slots or after_wild!=observer.transfer_record:
                raise AssertionError("failed capture changed source or owner roster")
            owned_result=None
        results.append({"case":name,"prior_case":expected["prior_case"],
                        "native_source_sha256":sha(source_record),
                        "transfer_sha256":sha(observer.transfer_record),
                        "record_bytes":len(source_record),
                        "battle_overlay":{"hp_before":expected["creation"]["hp"],"hp_after":1},
                        "source_fields":fields(source_record),"entry_work":observer.entry_work,
                        "result":bool(trace["result_flag"]),"owned":owned_result,
                        "wild_in_use_after":observer.get(full.char(cap.WILD))[0],
                        "capture_events":trace["events"],
                        "original_capture_entry_milestones":trace["tail"]["entry_milestones"]})
    return {"schema":"stoneage.pet.recovered25.wild_to_owned_capture.r1",
            "exe_sha256":cap.EXE_SHA,"archive_sha256":cap.ARCHIVE_SHA,
            "accepted_creation_return_sha256":SOURCE_SHA,"case_count":len(results),"cases":results,
            "complete_native_record_transfer":True,"separate_controlled_cpu_contexts":True,
            "battle_injury_overlay_only_on_wild_record":True,"full_native_capture_entry_executed":True,
            "actual_master_loader_executed":False,"full_original_process_started":False,
            "equipment_or_drop_cases_verified":False,"network_delivery_verified":False,
            "historical_official_deployment_verified":False,"original_assets_published":False,
            "official_closures":0}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive",type=Path,required=True)
    parser.add_argument("--exe",type=Path,required=True)
    args=parser.parse_args()
    print(json.dumps(derive(args.archive,args.exe),indent=2,sort_keys=True))


if __name__=="__main__":
    main()
