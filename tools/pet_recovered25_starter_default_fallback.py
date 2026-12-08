"""Recover the native default starter selection and configuration linkage.
Controlled elder return is not proof of original character initialization.
No original files or complete disassembly are emitted.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import struct

from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_starter_selector_origin import TABLE, SELECTOR
from tools.pet_recovered25_starter_setter_source import SETTER
from tools.pet_recovered25_enemy_loader_replay import STACK
from tools.pet_recovered25_wild_birth_replay import map_image
from tools.stoneage_recovered25_enemy_exp_binary_preflight import sections

ROOT = Path(__file__).resolve().parents[1]
BEGIN = 0x439d0b
END = 0x439d2f
FALLBACK = (0x43a160, 0x43a210)
CHAR_INT = 0x42db90
KEYS = ("PET1", "PET2", "PET3", "PET4", "PETLV")


def configuration(raw, exe):
    base, rows = sections(raw)
    regions = [(str(name), base+rva, raw[offset:offset+size])
               for name,rva,size,offset,_ in rows if size]
    def occurrences(needle):
        hits=[]
        for name, start, content in regions:
            i=content.find(needle)
            while i>=0:
                hits.append((name,start+i))
                i=content.find(needle,i+1)
        return hits
    pointers = []
    for index in range(1,5):
        for name,address in occurrences(struct.pack("<I", TABLE+4*index)):
            pointers.append((index,name,address))
    descriptors,labels = [],{}
    for key in KEYS:
        locations=occurrences(key.encode("ascii")+b"\0")
        labels[key]=[dict(section=s,address=hex(a)) for s,a in locations]
        for _,loc in locations:
            for section,address in occurrences(struct.pack("<I",loc)):
                for index,ptrsection,ptr in pointers:
                    if section==ptrsection and 0<abs(ptr-address)<=32:
                        descriptors.append(dict(key=key,slot=index,section=section,
                            key_pointer_address=hex(address),slot_pointer_address=hex(ptr),
                            delta=ptr-address))
    setup=(exe.parent/"setup.cf").read_bytes()
    values=[]
    for ordinal,line in enumerate(setup.splitlines(),1):
        m=re.match(rb"^\s*(PET[1-4]|PETLV)\s*=\s*(.*?)\s*$",line,re.I)
        if not m:
            continue
        value=m[2]
        numeric=int(value) if re.fullmatch(rb"[+-]?\d+",value) else None
        values.append(dict(key=m[1].decode("ascii").upper(),line=ordinal,
                           value=numeric,empty=not value,line_sha256=sha256(line).hexdigest()))
    return dict(binary_label_locations=labels,nearby_pointer_candidates=descriptors,
        slot_pointer_counts={str(i):sum(p[0]==i for p in pointers) for i in range(1,5)},
        setup_sha256=sha256(setup).hexdigest(),exact_setup_key_rows=values,
        descriptor_semantics_verified=False,configuration_parser_executed=False)


def derive(archive,exe):
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE
    from unicorn.x86_const import (UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX,
        UC_X86_REG_EDX, UC_X86_REG_ESI, UC_X86_REG_EDI, UC_X86_REG_EIP,
        UC_X86_REG_ESP, UC_X86_REG_EBP, UC_X86_REG_EFLAGS)
    raw=exe.read_bytes()
    prior=json.loads(capture.REPORT.read_bytes())
    capture.verify_archive(archive,prior["source_member"],raw)
    rp=ROOT/"evidence/source-screen/recovered25-starter-image-join-receipt.json"
    receipt=json.loads(rp.read_bytes())
    archived=rp.with_name("recovered25-starter-image-join.json").read_bytes()
    assert sha256(archived).hexdigest()==receipt["raw_sha256"]
    image=json.loads(archived)
    assert image["exe_sha256"]==sha256(raw).hexdigest()
    assert image["after_master_load_cells"]==[0]*5
    assert not image["table_manually_seeded"] and not image["selector_stubbed"]
    evidence=configuration(raw,exe)
    cpu=Uc(UC_ARCH_X86,UC_MODE_32)
    map_image(cpu,raw)
    cpu.mem_map(STACK,0x20000)
    def get(address,n=1):
        return struct.unpack("<"+"i"*n,cpu.mem_read(address,4*n))
    def put(address,*values):
        cpu.mem_write(address,struct.pack("<"+"i"*len(values),*values))
    assert get(TABLE,5)==(0,0,0,0,0)
    current={}
    events=[]
    owner=7
    def guard(machine,address,size,_):
        sp=machine.reg_read(UC_X86_REG_ESP)
        if address==SELECTOR:
            events.append(dict(kind="native_get",slot=get(sp+4)[0]))
        elif address==SETTER:
            idx,value=get(sp+4,2)
            assert idx==0
            events.append(dict(kind="native_set",slot=idx,value=value))
        elif address==CHAR_INT:
            args=get(sp+4,4)
            events.append(dict(kind="controlled_char_int",args=list(args),
                               returned=current["elder"]))
            ret=get(sp)[0]
            cpu.reg_write(UC_X86_REG_EAX,current["elder"]&0xffffffff)
            cpu.reg_write(UC_X86_REG_ESP,sp+4)
            cpu.reg_write(UC_X86_REG_EIP,ret)
        elif not (BEGIN<=address<END or FALLBACK[0]<=address<FALLBACK[1]
                  or SELECTOR<=address<SELECTOR+26 or SETTER<=address<SETTER+18):
            raise ValueError(f"unexpected native fallback path {address:#x}")
    hook=cpu.hook_add(UC_HOOK_CODE,guard)
    def run(elder,label):
        current["elder"]=elder
        events.clear()
        before=get(TABLE,5)
        frame=STACK+0x1b000;sp=STACK+0x15000
        put(frame-11788,owner)
        for reg in (UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX,
                    UC_X86_REG_ESI,UC_X86_REG_EDI):
            cpu.reg_write(reg,0)
        cpu.reg_write(UC_X86_REG_EBX,owner)
        cpu.reg_write(UC_X86_REG_EBP,frame)
        cpu.reg_write(UC_X86_REG_ESP,sp)
        cpu.reg_write(UC_X86_REG_EFLAGS,2)
        cpu.emu_start(BEGIN,END,count=20000)
        assert cpu.reg_read(UC_X86_REG_EIP)==END
        after=get(TABLE,5)
        assert after[1:]==before[1:]
        assert events and events[0]==dict(kind="native_get",slot=0)
        writes=[e for e in events if e["kind"]=="native_set"]
        if before[0]>0:
            assert not writes and after==before
        else:
            assert writes and after[0]==writes[-1]["value"]
        return dict(case=label,controlled_elder=elder,initial=list(before),final=list(after),
                    events=list(events),reached_slot_loop=True)
    cases=[]
    for elder in (0,1,2,3,4,-1):
        put(TABLE,0,0,0,0,0)
        cases.append(run(elder,"independent_default"))
    put(TABLE,0,0,0,0,0)
    sequence=[run(1,"first_character"),run(3,"second_character_same_process")]
    put(TABLE,4,0,0,0,0)
    configured=run(1,"controlled_existing_positive_default")
    cpu.hook_del(hook)
    descendant={1:2,2:3,3:4}
    return dict(schema="stoneage.pet.recovered25.starter_default_fallback.r1",
        archive_sha256=capture.ARCHIVE_SHA,exe_sha256=sha256(raw).hexdigest(),
        prior_image_sha256=receipt["raw_sha256"],configuration=evidence,
        cases=cases,same_process_sequence=sequence,configured_control=configured,
        observed_mapping={str(c["controlled_elder"]):c["final"][0] for c in cases},
        matches_descendant_fallback=all(c["final"][0]==descendant.get(c["controlled_elder"],1) for c in cases),
        native_getter_executed=True,native_setter_executed=True,native_fallback_executed=True,
        controlled_character_int=True,original_character_field_verified=False,
        source_initialization_executed=False,actual_grant_executed=False,
        full_original_process_started=False,historical_official_deployment_verified=False,
        original_assets_published=False,official_closures=0,npc_locked=True)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe),sort_keys=True))
