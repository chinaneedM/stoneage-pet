"""Execute the remaining ordinary recovered25 enemy creator tail to true return.

Reuses the accepted native birth and creation observers without changing their
default stopping point. Controlled master values distinguish the original
tactics, pet flag and capture modifier setter arguments and resulting fields.
No equipment, drops, special enemy IDs, actual master loader or world start.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as cap
from tools.pet_recovered25_wild_birth_replay import CREATOR, END, replay, symbols
from tools.pet_recovered25_wild_creation_replay import Creation, OTHER_START

REPORT=Path(__file__).resolve().parents[1]/"evidence/source-screen/recovered25-wild-creation.json"
REPORT_SHA="cb6b373fd630c10c281a8e35d2d3ca989d67dba127c89e2d4ff6d5613d0524f5"
SET_INT=0x42de30
SET_CHAR=0x42e0e0
WORK_INT_CALLS={0x46c5f6:"tactics",0x46c6a0:"pet_flag",0x46c6c4:"capture_default",
                0x46c775:"tail_int"}
WORK_CHAR_CALLS={0x46c634:"tactics_option",0x46c667:"act_condition"}
WORK_CHAR_WINDOW=(0x42e0e0,0x42e190)


class CompleteCreation(Creation):
    stop_at_hp=False

    def __init__(self,take,occupied,master_inputs,*,loaded_variant=None):
        super().__init__(take,occupied)
        self.master_inputs=dict(master_inputs)
        self.loaded_variant=loaded_variant
        self.supports_loaded_master=loaded_variant is not None
        self.int_writes={}
        self.char_writes={}

    def initialize(self,cpu,scratch,case,get,put):
        super().initialize(cpu,scratch,case,get,put)
        self.scratch=scratch
        self.get=get
        if self.loaded_variant is not None:
            # Real master tables are read-only inputs, not fixture storage.
            return
        # The original compiled record prefix is already witnessed in the
        # enemy EXP and birth lanes; only the controlled input operands change.
        put(scratch+0x1000+6*4,self.master_inputs["tactics"])
        put(scratch+0x1000+10*4,self.master_inputs["pet_flag"])
        put(scratch+0x3000+8*4,self.master_inputs["capture_default"])

    def allowed(self,address,size):
        return super().allowed(address,size) or (
            WORK_CHAR_WINDOW[0]<=address and address+size<=WORK_CHAR_WINDOW[1])

    def observe(self,machine,address,size,esp,get,put):
        if self.done is not None and address in (SET_INT,SET_CHAR):
            ret,_,_,who,key,value=get(esp,6)
            call=ret-5
            if who!=self.index:
                raise AssertionError("creator tail writes to a different actor")
            names=WORK_INT_CALLS if address==SET_INT else WORK_CHAR_CALLS
            if call not in names:
                raise AssertionError(f"unexpected tail setter call {call:#x}")
            name=names[call]
            rows=self.int_writes if address==SET_INT else self.char_writes
            if name in rows:
                raise AssertionError("duplicate tail setter")
            if address==SET_INT:
                expected=self.master_inputs.get(name)
                if expected is not None and value!=expected:
                    raise AssertionError(f"master input {name}: {value} != {expected}")
                rows[name]={"call_va":call,"key":key,"value":value}
            else:
                if self.loaded_variant is None:
                    # Preserve the earlier controlled fixture and output.
                    if not self.scratch+0x1000<=value<self.scratch+0x3000:
                        raise AssertionError("tail string does not originate from variant fixture")
                    if bytes(machine.mem_read(value,1))!=b"\0":
                        raise AssertionError("expected empty controlled variant string")
                    rows[name]={"call_va":call,"key":key,"source_empty":True}
                else:
                    start,end=self.loaded_variant
                    if not start<=value<end:
                        raise AssertionError("tail string is not within the loaded variant")
                    source=bytes(machine.mem_read(value,end-value))
                    if b"\0" not in source:
                        raise AssertionError("unterminated loaded variant string")
                    source=source.split(b"\0",1)[0]
                    rows[name]={"call_va":call,"key":key,"source_empty":not source,
                                "source_offset":value-start,"source_bytes":len(source),
                                "source_sha256":hashlib.sha256(source).hexdigest()}
        return super().observe(machine,address,size,esp,get,put)

    def result(self):
        from unicorn.x86_const import UC_X86_REG_EIP,UC_X86_REG_EAX,UC_X86_REG_ESP
        old=super().result()
        ip=self.cpu.reg_read(UC_X86_REG_EIP)
        returned=self.cpu.reg_read(UC_X86_REG_EAX)
        esp=self.cpu.reg_read(UC_X86_REG_ESP)
        if (ip,returned,esp)!=(self.scratch+0x100,self.index,self.scratch+0x3e004):
            raise AssertionError(f"actual creator return mismatch pc={ip:#x}, eax={returned}, esp={esp:#x}")
        if set(self.int_writes)!=set(WORK_INT_CALLS.values()) or set(self.char_writes)!=set(WORK_CHAR_CALLS.values()):
            raise AssertionError(f"tail setter call coverage differs {self.int_writes} {self.char_writes}")
        record=self.record(self.index)
        for name,row in self.int_writes.items():
            actual=self.get(record+cap.WORK_OFFSET+4*row["key"])[0]
            if actual!=row["value"]:
                raise AssertionError(f"native work field {name} not retained")
            row["stored"]=actual
        if self.values(record,self.get)!=self.initial or self.get(record+4+10*4)[0]!=old["hp"]:
            raise AssertionError("creator tail changed accepted birth fields or initialized HP")
        changed=[i for i,digest in enumerate(self.before)
                 if digest!=hashlib.sha256(bytes(self.cpu.mem_read(self.record(i),cap.CHAR_STRIDE))).hexdigest()]
        if changed!=[self.index]:
            raise AssertionError("creator tail changed unrelated character record")
        return {**old,"full_return":{"index":returned,"actual_return":True,
                    "master_inputs":self.master_inputs,"int_writes":self.int_writes,
                    "char_writes":self.char_writes,"changed_records":changed}}


def derive(archive,exe):
    raw=exe.read_bytes()
    _,take,_,_,_=cap.original_image(raw,cap.SYMBOLS|{"_ENEMY_createEnemy":CREATOR})
    cap.verify_archive(archive,json.loads(cap.REPORT.read_bytes())["source_member"],raw)
    if hashlib.sha256(take(CREATOR,END-CREATOR)).hexdigest()!="272ea96beb6b4209879d853a08d75d1331726c501dff585b2d858c1e7579dc0b":
        raise ValueError("original creator identity differs")
    source=REPORT.read_bytes()
    if hashlib.sha256(source).hexdigest()!=REPORT_SHA:
        raise ValueError("accepted native allocation report differs")
    prior=json.loads(source)
    rows=[]
    globals_=symbols(raw)
    # Distinct nonzero/zero values isolate master field routing. Existing
    # nine-case allocation and 34-case birth computations remain unchanged.
    for i,(tactics,pet_flag,capture_default) in enumerate(
            ((0,0,0),(2,1,17),(7,0,100),(1,1,-1),(3,1,55),(5,0,1))):
        expected=prior["cases"][i]
        occupied=expected["creation"]["occupied_other_slots"]
        continuation=CompleteCreation(take,occupied,{"tactics":tactics,
                  "pet_flag":pet_flag,"capture_default":capture_default})
        row=replay(raw,globals_,expected["inputs"],continuation=continuation)
        # The original report's birth and allocated numeric state remain
        # identical, while the new tail invokes extra native helpers.
        for key in ("inputs","offsets","allocation","native"):
            if json.loads(json.dumps(row[key]))!=expected[key]:
                raise AssertionError(f"prior original {key} changed")
        for key in ("allocated_index","birth_fields_after","hp","work","fixed_ai","changed_records"):
            if row["creation"][key]!=expected["creation"][key]:
                raise AssertionError(f"prior allocated {key} changed")
        rows.append({"prior_case":expected["prior_case"],**row})
    return {"schema":"stoneage.pet.recovered25.wild_creation_return.r1",
            "exe_sha256":cap.EXE_SHA,"archive_sha256":cap.ARCHIVE_SHA,
            "accepted_creation_report_sha256":REPORT_SHA,"case_count":len(rows),"cases":rows,
            "complete_ordinary_creator_return_executed":True,"empty_variant_string_inputs":True,
            "actual_master_loader_executed":False,"equipment_or_drop_cases_verified":False,
            "native_rng_generator_executed":False,"historical_official_deployment_verified":False,
            "original_assets_published":False,"official_closures":0}


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--archive",type=Path,required=True)
    ap.add_argument("--exe",type=Path,required=True)
    args=ap.parse_args()
    print(json.dumps(derive(args.archive,args.exe),indent=2,sort_keys=True))


if __name__=="__main__":
    main()
