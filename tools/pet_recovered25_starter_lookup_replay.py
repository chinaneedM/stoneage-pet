"""Execute native starter ID lookup in the actual character-creation callsite.

The upstream selector and downstream grant are controlled endpoints. Original
enemy loaders and lookup execute. No full character creation or grant claim.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_starter_grant_preflight import derive as preflight
from tools.pet_recovered25_enemy_loader_replay import (
    STACK, HEAP, HEAP_SIZE, LoaderObservation, code_boundaries, TABLES,
)
from tools.pet_recovered25_wild_birth_replay import map_image, symbols
from tools.pet_recovered25_wild_birth_preflight import code_symbols, describe_operand

ROOT=Path(__file__).resolve().parents[1]
CALLER=0x4398e0
BEGIN=CALLER+1337
LOOKUP=0x46b1f0
GRANT=0x46d470
END=CALLER+1377


def derive(archive,exe):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_BLOCK, UC_HOOK_CODE
    from unicorn.x86_const import (UC_X86_REG_EAX,UC_X86_REG_EIP,UC_X86_REG_ESP,
        UC_X86_REG_EBP,UC_X86_REG_EFLAGS)
    raw=exe.read_bytes()
    _,take,_,_,_=capture.original_image(raw,capture.SYMBOLS)
    path=ROOT/"evidence/source-screen/recovered25-starter-grant-preflight.json"
    receipt=json.loads(path.with_name("recovered25-starter-grant-preflight-receipt.json").read_bytes())
    assert sha256(path.read_bytes()).hexdigest()==receipt["raw_sha256"]
    proof=preflight(archive,exe)
    assert proof==json.loads(path.read_bytes())
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    insns=list(cs.disasm(take(BEGIN,END-BEGIN),BEGIN))
    assert insns[-1].address+insns[-1].size==END
    calls=[x for x in insns if x.mnemonic=="call"]
    assert len(calls)==3 and all(len(x.operands)==1 and x.operands[0].type==X86_OP_IMM for x in calls)
    assert calls[0].address==CALLER+1346 and [x.operands[0].imm for x in calls[1:]]==[LOOKUP,GRANT]
    selector=calls[0].operands[0].imm
    syms=code_symbols(raw)
    selector_info={"address":hex(selector),"symbols":sorted({n for n,a,*_ in syms if a==selector})}
    starts=[s for n,a,k,storage,s in syms if a==selector and n.startswith("_") and (k&0x20 or storage in (2,3))]
    if starts:
        ends=sorted({a for n,a,k,storage,s in syms if s==starts[0] and a>selector and n.startswith("_") and (k&0x20 or storage in (2,3))})
        if ends and 0<ends[0]-selector<=512:
            code=take(selector,ends[0]-selector)
            selector_info.update(bytes=len(code),sha256=sha256(code).hexdigest(),
                operand_trace=[dict(offset=x.address-selector,operation=x.mnemonic,
                    operands=[describe_operand(op,x) for op in x.operands])
                    for x in cs.disasm(code,selector)][:24])
    cpu=Uc(UC_ARCH_X86,UC_MODE_32);map_image(cpu,raw)
    cpu.mem_map(STACK,0x20000);cpu.mem_map(HEAP,HEAP_SIZE)
    observer=LoaderObservation(cpu,*code_boundaries(raw))
    hook=cpu.hook_add(UC_HOOK_BLOCK,observer.hook)
    globals_=symbols(raw)
    for name,key,prefix,_ in TABLES:
        rel="data/enemybase.txt" if prefix=="ENEMYTEMP" else "data/enemy.txt"
        content=(exe.parent/rel).read_bytes()
        assert sha256(content).hexdigest()==proof["member_sha256"][rel]
        observer.load(name,rel,content)
    cpu.hook_del(hook)
    pointer=observer.ints(globals_["ENEMY_enemy"])[0]
    count=observer.ints(globals_["ENEMY_enemynum"])[0]
    records={b["instance"]:observer.read_record(pointer,count,b["instance"],12) for b in proof["candidate_bindings"]}
    for b in proof["candidate_bindings"]:
        actual=tuple(records[b["instance"]]["record_int_prefix"][:4])
        expected=(b["instance"],b["template"],1,1)
        assert actual==expected,(actual,expected)
    table_hashes={p:sha256(bytes(cpu.mem_read(p,n))).hexdigest() for p,n in observer.allocations.items()}
    current={};events=[];owner=7
    def get(addr,n=1):
        return struct.unpack("<"+"i"*n,cpu.mem_read(addr,4*n))
    def put(addr,*values):
        cpu.mem_write(addr,struct.pack("<"+"i"*len(values),*values))
    def intercept(value):
        sp=cpu.reg_read(UC_X86_REG_ESP);ret=get(sp)[0]
        cpu.reg_write(UC_X86_REG_EAX,value&0xffffffff)
        cpu.reg_write(UC_X86_REG_ESP,sp+4)
        cpu.reg_write(UC_X86_REG_EIP,ret)
    def guard(machine,address,size,_):
        sp=machine.reg_read(UC_X86_REG_ESP)
        if address==selector:
            assert get(sp+4)[0]==current["opaque_argument"]
            events.append(["selector",get(sp+4)[0],current["selected_id"]])
            intercept(current["selected_id"])
        elif address==LOOKUP:
            assert get(sp+4)[0]==current["selected_id"]
            events.append(["native_lookup",get(sp+4)[0]])
        elif address==GRANT:
            args=get(sp+4,2);assert args[0]==owner
            events.append(["grant_boundary",*args]);intercept(-1)
        elif not (BEGIN<=address<END or LOOKUP<=address<LOOKUP+64):
            raise ValueError(f"lookup block escaped admitted code {address:#x}")
    h=cpu.hook_add(UC_HOOK_CODE,guard)
    cases=[]
    for i,enemy_id in enumerate((1,2,3,4,-1,2147483647)):
        current.update(opaque_argument=100+i,selected_id=enemy_id)
        events.clear()
        frame=STACK+0x1b000;sp=STACK+0x17000
        put(frame-11792,current["opaque_argument"]);put(frame-11788,owner)
        cpu.reg_write(UC_X86_REG_EBP,frame);cpu.reg_write(UC_X86_REG_ESP,sp)
        cpu.reg_write(UC_X86_REG_EFLAGS,2)
        cpu.emu_start(BEGIN,END,count=200000)
        expected=records[enemy_id]["record_index"] if enemy_id in records else -1
        assert cpu.reg_read(UC_X86_REG_EIP)==END
        assert events==[["selector",current["opaque_argument"],enemy_id],
            ["native_lookup",enemy_id],["grant_boundary",owner,expected]],events
        cases.append(dict(selected_id=enemy_id,opaque_argument=current["opaque_argument"],
            native_lookup_index=expected,grant_owner=owner,events=list(events)))
    cpu.hook_del(h)
    assert all(sha256(bytes(cpu.mem_read(p,n))).hexdigest()==table_hashes[p] for p,n in observer.allocations.items())
    return dict(schema="stoneage.pet.recovered25.starter_lookup_replay.r1",
        archive_sha256=capture.ARCHIVE_SHA,exe_sha256=sha256(raw).hexdigest(),
        native_loader_executed=True,native_id_lookup_executed=True,
        native_character_callsite_slice_executed=True,selector=selector_info,
        selector_output_controlled=True,grant_stubbed=True,cases=cases,
        loaded_master_unchanged=True,actual_starter_grant_executed=False,
        hometown_rule_verified=False,full_original_process_started=False,
        historical_official_deployment_verified=False,original_assets_published=False,
        official_closures=0,npc_locked=True)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe),sort_keys=True))
