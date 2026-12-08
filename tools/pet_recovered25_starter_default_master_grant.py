"""Join native default selection to the same-bundle master and grant entry.

Only character-int is controlled during default selection; actual positive
grant execution is not claimed. A bounded grant entry probe records the first
external dependency or native return, without replacing any dependency.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_starter_default_fallback import BEGIN as FB_BEGIN, END as FB_END, FALLBACK, CHAR_INT
from tools.pet_recovered25_starter_selector_origin import TABLE, SELECTOR
from tools.pet_recovered25_starter_setter_source import SETTER
from tools.pet_recovered25_starter_lookup_replay import BEGIN, END, LOOKUP, GRANT
from tools.pet_recovered25_enemy_loader_replay import STACK, HEAP, HEAP_SIZE, LoaderObservation, code_boundaries, TABLES
from tools.pet_recovered25_wild_birth_replay import map_image, symbols
from tools.pet_recovered25_wild_birth_preflight import code_symbols, describe_operand

ROOT = Path(__file__).resolve().parents[1]
OWNER = 7
GRANT_END = GRANT + 1808


def derive(archive, exe):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE, UC_HOOK_BLOCK
    from unicorn.x86_const import (UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX,
        UC_X86_REG_EDX, UC_X86_REG_ESI, UC_X86_REG_EDI, UC_X86_REG_EIP,
        UC_X86_REG_ESP, UC_X86_REG_EBP, UC_X86_REG_EFLAGS)
    raw=exe.read_bytes()
    _,take,_,_,_=capture.original_image(raw,capture.SYMBOLS)
    prior=json.loads(capture.REPORT.read_bytes())
    capture.verify_archive(archive,prior["source_member"],raw)
    rp=ROOT/"evidence/source-screen/recovered25-starter-default-fallback-receipt.json"
    receipt=json.loads(rp.read_bytes())
    saved=rp.with_name("recovered25-starter-default-fallback.json").read_bytes()
    assert sha256(saved).hexdigest()==receipt["raw_sha256"]
    fallback=json.loads(saved)
    assert fallback["exe_sha256"]==sha256(raw).hexdigest()
    assert fallback["observed_mapping"]=={"0":1,"1":2,"2":3,"3":4,"4":1,"-1":1}
    assert all(x["empty"] for x in fallback["configuration"]["exact_setup_key_rows"] if x["key"]!="PETLV")
    assert next(x["value"] for x in fallback["configuration"]["exact_setup_key_rows"] if x["key"]=="PETLV")==1
    proof=json.loads((ROOT/"evidence/source-screen/recovered25-starter-grant-preflight.json").read_bytes())
    cpu=Uc(UC_ARCH_X86,UC_MODE_32)
    map_image(cpu,raw)
    cpu.mem_map(STACK,0x20000)
    cpu.mem_map(HEAP,HEAP_SIZE)
    def get(addr,n=1):
        return struct.unpack("<"+"i"*n,cpu.mem_read(addr,4*n))
    def put(addr,*values):
        cpu.mem_write(addr,struct.pack("<"+"i"*len(values),*values))
    assert get(TABLE,5)==(0,)*5
    observer=LoaderObservation(cpu,*code_boundaries(raw))
    h=cpu.hook_add(UC_HOOK_BLOCK,observer.hook)
    for name,key,prefix,_ in TABLES:
        rel="data/enemybase.txt" if prefix=="ENEMYTEMP" else "data/enemy.txt"
        data=(exe.parent/rel).read_bytes()
        assert sha256(data).hexdigest()==proof["member_sha256"][rel]
        observer.load(name,rel,data)
    cpu.hook_del(h)
    assert get(TABLE,5)==(0,)*5
    g=symbols(raw)
    pointer=observer.ints(g["ENEMY_enemy"])[0]
    count=observer.ints(g["ENEMY_enemynum"])[0]
    records={}
    for b in proof["candidate_bindings"]:
        record=observer.read_record(pointer,count,b["instance"],12)
        assert tuple(record["record_int_prefix"][:4])==(b["instance"],b["template"],1,1)
        records[b["instance"]]=(b,record["record_index"])
    allocations={p:sha256(bytes(cpu.mem_read(p,n))).hexdigest() for p,n in observer.allocations.items()}
    current={}
    events=[]
    def intercept(value):
        sp=cpu.reg_read(UC_X86_REG_ESP)
        ret=get(sp)[0]
        cpu.reg_write(UC_X86_REG_EAX,value&0xffffffff)
        cpu.reg_write(UC_X86_REG_ESP,sp+4)
        cpu.reg_write(UC_X86_REG_EIP,ret)
    def guard(machine,address,size,_):
        sp=machine.reg_read(UC_X86_REG_ESP)
        if address==SELECTOR:
            events.append(["selector",get(sp+4)[0]])
        elif address==SETTER:
            idx,value=get(sp+4,2)
            assert idx==0
            events.append(["setter",idx,value])
        elif address==CHAR_INT:
            assert get(sp+4,2)==(OWNER,59)
            events.append(["controlled_elder",current["elder"]])
            intercept(current["elder"])
        elif address==LOOKUP:
            events.append(["lookup",get(sp+4)[0]])
        elif address==GRANT:
            args=get(sp+4,2)
            assert args[0]==OWNER
            events.append(["grant_boundary",*args])
            intercept(-1)
        elif not (FB_BEGIN<=address<FB_END or FALLBACK[0]<=address<FALLBACK[1]
                  or BEGIN<=address<END or SELECTOR<=address<SELECTOR+26
                  or SETTER<=address<SETTER+18 or LOOKUP<=address<LOOKUP+64):
            raise ValueError(f"unexpected joined instruction {address:#x}")
    hook=cpu.hook_add(UC_HOOK_CODE,guard)
    def execute(start,end,index=0):
        frame=STACK+0x1b000;sp=STACK+0x15000
        put(frame-11788,OWNER);put(frame-11792,index)
        for reg in (UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_ESI,UC_X86_REG_EDI):
            cpu.reg_write(reg,0)
        cpu.reg_write(UC_X86_REG_EBX,OWNER)
        cpu.reg_write(UC_X86_REG_EBP,frame)
        cpu.reg_write(UC_X86_REG_ESP,sp)
        cpu.reg_write(UC_X86_REG_EFLAGS,2)
        cpu.emu_start(start,end,count=200000)
        assert cpu.reg_read(UC_X86_REG_EIP)==end
    def run(elder, reset):
        if reset: put(TABLE,0,0,0,0,0)
        current["elder"]=elder
        events.clear()
        initial=get(TABLE,5)
        execute(FB_BEGIN,FB_END)
        selected=get(TABLE)[0]
        assert selected==(initial[0] if initial[0]>0 else fallback["observed_mapping"][str(elder)])
        default_events=list(events)
        assert get(TABLE,5)[1:]==(0,)*4
        slots=[]
        for i in range(5):
            events.clear()
            execute(BEGIN,END,i)
            enemy=selected if i==0 else -1
            expected=records[enemy][1] if i==0 else -1
            assert events==[["selector",i],["lookup",enemy],["grant_boundary",OWNER,expected]]
            slots.append(dict(slot=i,enemy=enemy,master_index=expected,
                template=records[enemy][0]["template"] if i==0 else None,events=list(events)))
        return dict(elder=elder,initial=list(initial),default_events=default_events,
            selected=selected,slots=slots)
    cases=[run(elder,True) for elder in (0,1,2,3,4,-1)]
    sequence=[run(1,True),run(3,False)]
    assert [x["selected"] for x in sequence]==[2,2]
    cpu.hook_del(hook)
    assert all(sha256(bytes(cpu.mem_read(p,n))).hexdigest()==allocations[p] for p,n in observer.allocations.items())

    # Identify every direct dependency of the exact grant function, not just
    # the earlier focused subset. Record a real entry probe through its first
    # call boundary, or native return; no dependency is simulated here.
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    payload=take(GRANT,GRANT_END-GRANT)
    assert sha256(payload).hexdigest()==proof["compiled_windows"]["_ENEMY_createPetFromEnemyIndex"]["sha256"]
    decoded=list(cs.disasm(payload,GRANT))
    assert decoded[-1].address+decoded[-1].size==GRANT_END
    labels={}
    for name,addr,*_ in code_symbols(raw): labels.setdefault(addr,set()).add(name)
    direct=[]
    for ins in decoded:
        if ins.mnemonic=="call" and len(ins.operands)==1 and ins.operands[0].type==X86_OP_IMM:
            target=ins.operands[0].imm
            direct.append(dict(offset=ins.address-GRANT,target=hex(target),symbols=sorted(labels.get(target,set()))))
    first_call_targets={int(d["target"],16) for d in direct}
    grant_probes=[]
    stop=STACK+0x80
    for idx in (-1,*(records[x][1] for x in (1,2,3,4))):
        trace=[]
        def entry_guard(machine,address,size,_):
            if not GRANT<=address<GRANT_END:
                assert address in first_call_targets
                sp=machine.reg_read(UC_X86_REG_ESP)
                trace.append(dict(kind="native_call_boundary",target=hex(address),
                    symbols=sorted(labels.get(address,set())),return_address=hex(get(sp)[0])))
                machine.emu_stop()
        entry=cpu.hook_add(UC_HOOK_CODE,entry_guard)
        sp=STACK+0x15000
        put(sp,stop,OWNER,idx)
        for reg in (UC_X86_REG_EAX,UC_X86_REG_EBX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBP):
            cpu.reg_write(reg,0)
        cpu.reg_write(UC_X86_REG_ESP,sp);cpu.reg_write(UC_X86_REG_EFLAGS,2)
        cpu.emu_start(GRANT,stop,count=20000)
        ip=cpu.reg_read(UC_X86_REG_EIP)
        if ip==stop:
            val=struct.unpack("<i",struct.pack("<I",cpu.reg_read(UC_X86_REG_EAX)))[0]
            trace.append(dict(kind="native_return",result=val))
        assert trace
        cpu.hook_del(entry)
        grant_probes.append(dict(master_index=idx,trace=trace))
    return dict(schema="stoneage.pet.recovered25.starter_default_master_grant.r1",
        archive_sha256=capture.ARCHIVE_SHA,exe_sha256=sha256(raw).hexdigest(),
        prior_fallback_sha256=receipt["raw_sha256"],cases=cases,same_process_sequence=sequence,
        native_master_loaded=True,native_default_executed=True,native_lookup_executed=True,
        character_int_controlled=True,grant_boundary_joined=True,grant_entry_probes=grant_probes,
        grant_direct_calls=direct,grant_complete_execution=False,owner_slot_mutation_verified=False,
        full_initialization_executed=False,full_original_process_started=False,
        historical_official_deployment_verified=False,original_assets_published=False,
        official_closures=0,npc_locked=True)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe),sort_keys=True))
