"""Join actual PE initial starter table cells to native master lookup.
The mapped PE image is not a fully initialized historical server process.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_starter_lookup_replay import BEGIN, END, LOOKUP, GRANT
from tools.pet_recovered25_starter_selector_origin import TABLE, SELECTOR
from tools.pet_recovered25_starter_setter_source import SETTER
from tools.pet_recovered25_enemy_loader_replay import (
    STACK, HEAP, HEAP_SIZE, LoaderObservation, code_boundaries, TABLES,
)
from tools.pet_recovered25_wild_birth_replay import map_image, symbols
from tools.stoneage_recovered25_enemy_exp_binary_preflight import sections
from tools.stoneage_encount_chain_probe import parse_enemy

ROOT = Path(__file__).resolve().parents[1]


def derive(archive, exe):
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE, UC_HOOK_BLOCK
    from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_EBP, UC_X86_REG_EFLAGS
    raw = exe.read_bytes()
    prior = json.loads(capture.REPORT.read_bytes())
    capture.verify_archive(archive, prior["source_member"], raw)
    rp = ROOT/"evidence/source-screen/recovered25-starter-setter-source-receipt.json"
    receipt = json.loads(rp.read_bytes())
    saved = rp.with_name("recovered25-starter-setter-source.json").read_bytes()
    assert sha256(saved).hexdigest() == receipt["raw_sha256"]
    evidence = json.loads(saved)
    assert evidence["exe_sha256"] == sha256(raw).hexdigest()
    assert any(x["target"] == hex(SETTER) for x in evidence["direct_calls"])
    cpu = Uc(UC_ARCH_X86, UC_MODE_32)
    map_image(cpu, raw)
    cpu.mem_map(STACK, 0x20000)
    cpu.mem_map(HEAP, HEAP_SIZE)
    def get(addr, n=1):
        return struct.unpack("<"+"i"*n, cpu.mem_read(addr, 4*n))
    def put(addr, *values):
        cpu.mem_write(addr, struct.pack("<"+"i"*len(values), *values))
    image_values = get(TABLE, 5)
    base, rows = sections(raw)
    file_backed = []
    for i in range(5):
        address = TABLE+i*4
        candidates = [(name, offset+address-base-rva) for name,rva,size,offset,_ in rows
                      if base+rva <= address and address+4 <= base+rva+size]
        assert len(candidates) <= 1
        if candidates:
            name, pos = candidates[0]
            assert struct.unpack_from("<i",raw,pos)[0] == image_values[i]
            file_backed.append(dict(index=i,section=str(name),value=image_values[i],file_backed=True))
        else:
            file_backed.append(dict(index=i,value=image_values[i],file_backed=False))
    observer = LoaderObservation(cpu,*code_boundaries(raw))
    hook = cpu.hook_add(UC_HOOK_BLOCK,observer.hook)
    proof = json.loads((ROOT/"evidence/source-screen/recovered25-starter-grant-preflight.json").read_bytes())
    for name,key,prefix,_ in TABLES:
        rel = "data/enemybase.txt" if prefix=="ENEMYTEMP" else "data/enemy.txt"
        content=(exe.parent/rel).read_bytes()
        assert sha256(content).hexdigest()==proof["member_sha256"][rel]
        observer.load(name,rel,content)
    cpu.hook_del(hook)
    loaded_values = get(TABLE,5)
    globals_ = symbols(raw)
    pointer = observer.ints(globals_["ENEMY_enemy"])[0]
    count = observer.ints(globals_["ENEMY_enemynum"])[0]
    _,source_rows,bad,_,_=parse_enemy(exe.parent/"data/enemy.txt")
    assert not bad
    source_by_id = {}
    for row in source_rows:
        assert row["id"] not in source_by_id
        source_by_id[row["id"]]=row
    table_hashes = {p:sha256(bytes(cpu.mem_read(p,n))).hexdigest() for p,n in observer.allocations.items()}
    cases=[]
    current={}
    events=[]
    owner=7
    def guard(machine,address,size,_):
        sp=machine.reg_read(UC_X86_REG_ESP)
        if address==SELECTOR:
            assert get(sp+4)[0]==current["index"]
            events.append(["selector",current["index"]])
        elif address==LOOKUP:
            assert get(sp+4)[0]==current["selected"]
            events.append(["lookup",current["selected"]])
        elif address==GRANT:
            args=get(sp+4,2)
            assert args[0]==owner
            events.append(["grant_boundary",*args])
            ret=get(sp)[0]
            cpu.reg_write(UC_X86_REG_EAX,0xffffffff)
            cpu.reg_write(UC_X86_REG_ESP,sp+4)
            cpu.reg_write(UC_X86_REG_EIP,ret)
        elif not (BEGIN<=address<END or SELECTOR<=address<SELECTOR+26 or LOOKUP<=address<LOOKUP+64):
            raise ValueError(f"unexpected code at {address:#x}")
    # Resolve expected indices independently from source-loaded master records.
    expected={}
    for v in set(loaded_values):
        if v>0 and v in source_by_id:
            record=observer.read_record(pointer,count,v,12)
            assert record["record_int_prefix"][0]==v
            assert record["record_int_prefix"][1]==source_by_id[v]["tempno"]
            expected[v]=record["record_index"]
    h=cpu.hook_add(UC_HOOK_CODE,guard)
    for index,value in enumerate(loaded_values):
        selected=value if value>0 else -1
        current.update(index=index,selected=selected)
        events.clear()
        frame=STACK+0x1b000;sp=STACK+0x17000
        put(frame-11792,index);put(frame-11788,owner)
        cpu.reg_write(UC_X86_REG_EBP,frame)
        cpu.reg_write(UC_X86_REG_ESP,sp)
        cpu.reg_write(UC_X86_REG_EFLAGS,2)
        cpu.emu_start(BEGIN,END,count=200000)
        result=expected.get(selected,-1)
        assert cpu.reg_read(UC_X86_REG_EIP)==END
        assert events==[["selector",index],["lookup",selected],["grant_boundary",owner,result]]
        cases.append(dict(index=index,mapped_cell=value,selected_id=selected,native_lookup_index=result,
            template=source_by_id[selected]["tempno"] if selected in expected else None,events=list(events)))
    cpu.hook_del(h)
    assert get(TABLE,5)==loaded_values
    assert all(sha256(bytes(cpu.mem_read(p,n))).hexdigest()==table_hashes[p] for p,n in observer.allocations.items())
    return dict(schema="stoneage.pet.recovered25.starter_image_join.r1",
        archive_sha256=capture.ARCHIVE_SHA,exe_sha256=sha256(raw).hexdigest(),
        prior_setter_raw_sha256=receipt["raw_sha256"],image_cells=file_backed,
        after_master_load_cells=list(loaded_values),cases=cases,
        native_master_load_executed=True,native_selector_executed=True,native_lookup_executed=True,
        selector_stubbed=False,table_manually_seeded=False,grant_stubbed=True,
        full_initialization_executed=False,hometown_rule_verified=False,actual_grant_executed=False,
        historical_official_deployment_verified=False,full_original_process_started=False,
        original_assets_published=False,official_closures=0,npc_locked=True)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe),sort_keys=True))
