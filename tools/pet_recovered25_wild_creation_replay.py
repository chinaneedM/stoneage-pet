"""Extend the accepted native birth witness through actual allocation and HP setup.

Reuse the same creator and numerical model. Native default record, allocator,
ordinary random-change gate, compliance and HP setter are within the executed
boundary. Controlled one-row master and scripted raw RNG; no actual table loader,
world startup, drops, equipment, or full enemy creator return is claimed.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as cap
from tools.pet_recovered25_wild_birth_replay import (
    CREATOR,END,ALLOCATOR_CALL,FIELDS,replay,symbols,
)
from tools.pet_recovered25_native_base_projection import WORK_KEYS
from tools.stoneage_player_growth_model import base_derived_stats

BIRTH_REPORT=Path(__file__).resolve().parents[1]/"evidence/source-screen/recovered25-wild-birth-replay.json"
BIRTH_SHA="5a6384ebc4b7ed9ce9b79b418e220bb812a8d6f51a7d9f02d8e8245a9526e154"
ALLOC_RETURN=ALLOCATOR_CALL+5
RANDOM_CHANGE=(0x46bab0,CREATOR)
COMPLIANCE_RETURN=0x46c58e
HP_RETURN=0x46c5d1
COMPLIANCE=0x438840
TYPE_FIELD=54
OTHER_START,OTHER_END=12,16


class Creation:
    stop_at_hp = True

    def __init__(self,take,occupied):
        self.take=take
        self.occupied=tuple(occupied)
        _,self.registry,self.callbacks=cap.program_data(take)
        self.events=[]
        self.adapter_calls=Counter()
        self.initial=None
        self.allocated=None
        self.after=None
        self.done=None
        self.index=None

    def initialize(self,cpu,scratch,case,get,put):
        self.cpu=cpu
        self.table=scratch+0x8000
        self.case=case
        if self.table+OTHER_END*cap.CHAR_STRIDE > scratch+0x30000:
            raise ValueError("character table overlaps stack")
        # Same actual allocator bootstrap inputs as the bounded WORLD36 replay,
        # with a four-slot other/enemy partition instead of a captured-pet slot.
        for start,end in cap.WRITABLE_SOURCE:
            cpu.mem_write(start,self.take(start,end-start))
        put(0x6c63f0,self.table)
        put(0x5ab500,OTHER_END)
        put(0x5ab510,3)
        put(0x5ab520,9)
        put(0x5ab4f0,900)
        for index in range(OTHER_END):
            cpu.mem_write(self.record(index),bytes([0xa5])*cap.CHAR_STRIDE)
            put(self.record(index),int(index in self.occupied or index in (0,1,2)))
        self.before=[hashlib.sha256(bytes(cpu.mem_read(self.record(i),cap.CHAR_STRIDE))).hexdigest()
                     for i in range(OTHER_END)]

    def record(self,index):
        return self.table+index*cap.CHAR_STRIDE

    def allowed(self,address,size):
        return any(lo<=address and address+size<=hi for lo,hi in cap.CODE+(RANDOM_CHANGE,))

    def values(self,address,get):
        result={name:get(address+4+key*4)[0] for name,key in FIELDS.items()}
        result["allocpoint"] &= 0xffffffff
        return result

    def preallocation(self,record,snapshot):
        if self.initial is not None:
            raise AssertionError("multiple native allocation requests")
        self.initial=dict(snapshot)

    def observe(self,machine,address,size,esp,get,put):
        from unicorn.x86_const import UC_X86_REG_EAX,UC_X86_REG_ESP,UC_X86_REG_EIP
        if address==ALLOC_RETURN:
            self.index=machine.reg_read(UC_X86_REG_EAX)
            expected=next((i for i in range(OTHER_START,OTHER_END) if i not in self.occupied),None)
            if expected is None or self.index!=expected:
                raise AssertionError(f"native enemy allocation mismatch {self.index} != {expected}")
            rec=self.record(self.index)
            self.allocated=self.values(rec,get)
            if get(rec)[0]!=1 or get(rec+4+TYPE_FIELD*4)[0]!=2:
                raise AssertionError("allocated record not an active enemy")
            if self.allocated!=self.initial:
                raise AssertionError("allocator changed birth fields")
            self.events.append("allocated")
        elif address==COMPLIANCE:
            if self.index is None or get(esp,2)!=(COMPLIANCE_RETURN,self.index):
                raise AssertionError("unexpected ordinary compliance call")
            self.events.append("compliance_entry")
        elif address==COMPLIANCE_RETURN:
            rec=self.record(self.index)
            internal=tuple(self.initial[k] for k in ("vital","strength","toughness","dexterity"))
            work={name:get(rec+cap.WORK_OFFSET+key*4)[0] for name,key in WORK_KEYS.items()}
            if work!=base_derived_stats(*internal):
                raise AssertionError(f"native derived work mismatch {work} vs {base_derived_stats(*internal)}")
            if self.values(rec,get)!=self.initial:
                raise AssertionError("compliance changed birth fields")
            self.after={"work":work,"fixed_ai":get(rec+cap.WORK_OFFSET+36*4)[0]}
            self.events.append("compliance_return")
        elif address==HP_RETURN:
            if self.after is None:
                raise AssertionError("HP set before observed compliance")
            rec=self.record(self.index)
            hp=get(rec+4+10*4)[0]
            if hp!=self.after["work"]["max_hp"] or self.values(rec,get)!=self.initial:
                raise AssertionError("native HP setter mismatch")
            changed=[i for i,old in enumerate(self.before)
                     if old!=hashlib.sha256(bytes(machine.mem_read(self.record(i),cap.CHAR_STRIDE))).hexdigest()]
            if changed!=[self.index]:
                raise AssertionError(f"unexpected changed character records {changed}")
            self.done={"allocated_index":self.index,"birth_fields_after":self.values(rec,get),
                       "work":self.after["work"],"hp":hp,"fixed_ai":self.after["fixed_ai"],
                       "changed_records":changed}
            self.events.append("hp_initialized")
            if self.stop_at_hp:
                machine.emu_stop()
                return True
        # Only approved helper boundaries may be adapted. The parent handles
        # direct creator memset, raw RNG, and name-copy calls.
        if address not in (0x55af60,0x55b150,0x4177f0,0x4062a0,0x55af70):
            return False
        ret=get(esp)[0]
        if CREATOR<=ret<END:
            return False
        if not self.allowed(ret,1):
            raise ValueError(f"helper adapter caller outside verified code {ret:#x}")
        def cstr(ptr,limit=64):
            data=bytearray()
            if ptr==0:
                return b""
            for i in range(limit):
                b=bytes(machine.mem_read(ptr+i,1))
                if b==b"\0":
                    return bytes(data)
                data.extend(b)
            raise ValueError("unterminated helper string")
        if address in (0x55af60,0x55b150):
            dest,second,count=get(esp+4,3)
            if not 0<=count<=0x4000:
                raise ValueError("oversized bounded memory operation")
            data=(bytes([second&255])*count if address==0x55af60 else
                  bytes(machine.mem_read(second,count)))
            machine.mem_write(dest,data)
            result=dest
        elif address==0x4177f0:
            name=cstr(get(esp+4)[0],32)
            if name and name not in self.registry:
                raise ValueError(f"unqualified native callback name {name!r}")
            result=self.registry.get(name,0)
        elif address==0x4062a0:
            dest,count,source=get(esp+4,3)
            if not 0<count<=256:
                raise ValueError("bounded copy size")
            machine.mem_write(dest,cstr(source,count)[:count-1]+b"\0")
            result=dest
        else:
            ptr,character=get(esp+4,2)
            pos=cstr(ptr).find(bytes([character&255]))
            result=0 if pos<0 else ptr+pos
        self.adapter_calls[cap.STUBS[address]]+=1
        machine.reg_write(UC_X86_REG_EAX,result)
        machine.reg_write(UC_X86_REG_ESP,esp+4)
        machine.reg_write(UC_X86_REG_EIP,ret)
        return True

    def result(self):
        if self.done is None or self.events!=["allocated","compliance_entry","compliance_return","hp_initialized"]:
            raise AssertionError(f"native creation boundary not completed {self.events}")
        return {**self.done,"events":self.events,
                "occupied_other_slots":list(self.occupied),"helper_adapters":dict(self.adapter_calls)}


def derive(archive,exe):
    raw=exe.read_bytes()
    _,take,_,_,_=cap.original_image(raw,cap.SYMBOLS|{"_ENEMY_createEnemy":CREATOR})
    cap.verify_archive(archive,json.loads(cap.REPORT.read_bytes())["source_member"],raw)
    source=BIRTH_REPORT.read_bytes()
    if hashlib.sha256(source).hexdigest()!=BIRTH_SHA:
        raise ValueError("accepted native birth receipt differs")
    prior=json.loads(source)
    # One case in each previously verified rank band, plus one random-level
    # and two raw-RNG boundary controls. No per-species re-computation.
    selected=(0,4,8,12,16,20,23,24,33)
    rows=[]
    globals_=symbols(raw)
    for i,which in enumerate(selected):
        expected=prior["cases"][which]
        occupied=tuple(range(OTHER_START,OTHER_START+i%3))
        row=replay(raw,globals_,expected["inputs"],continuation=Creation(take,occupied))
        # Compare the exact original preallocation observation, not only the
        # shared model; JSON normalizes tuple/list inputs for reproducibility.
        if json.loads(json.dumps({k:v for k,v in row.items() if k!="creation"}))!=expected:
            raise AssertionError("accepted original preallocation result changed")
        rows.append({"prior_case":which,**row})
    return {"schema":"stoneage.pet.recovered25.wild_creation.r1",
            "exe_sha256":cap.EXE_SHA,"archive_sha256":cap.ARCHIVE_SHA,
            "accepted_birth_report_sha256":BIRTH_SHA,"case_count":len(rows),"cases":rows,
            "native_default_executed":True,"native_allocation_executed":True,
            "native_compliance_and_hp_setter_executed":True,
            "complete_creator_return_verified":False,"actual_master_loader_executed":False,
            "equipment_or_drop_cases_verified":False,"native_rng_generator_executed":False,
            "historical_official_deployment_verified":False,"original_assets_published":False,
            "official_closures":0}


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--archive",type=Path,required=True)
    ap.add_argument("--exe",type=Path,required=True)
    args=ap.parse_args()
    print(json.dumps(derive(args.archive,args.exe),indent=2,sort_keys=True))


if __name__=="__main__":
    main()
