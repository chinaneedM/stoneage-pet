"""Bounded native GetPet execution up to the ordinary grant entry.

Actual archived master loaders and NPC handler instructions execute. Stop
before any pet allocation, then separately test full roster and unknown ID.
Do not turn synthetic fixture inputs into historical acquisition claims.
"""
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as cap
from tools.pet_recovered25_enemy_loader_replay import (
    STACK, HEAP, HEAP_SIZE, STOP, TABLES, LoaderObservation, code_boundaries,
)
from tools.pet_recovered25_rebirth_binary_screen import EXE_SHA, ARCHIVE_SHA
from tools.pet_recovered25_starter_lookup_replay import GRANT
from tools.pet_recovered25_wild_birth_replay import map_image, symbols
from tools.pet_recovered25_wild_birth_preflight import code_symbols
from tools.stoneage_recovered25_enemy_exp_binary_preflight import sections

ROOT = Path(__file__).resolve().parents[1]
HANDLER = 0x4abba0
GRANT_CALL = 0x4abcbd
POOL = 0x20000000
OWNER = cap.ACTOR
NPC = 0
N = 13
TOKEN = STACK + 0x13000
MASTER_HASHES = {
    "data/enemy.txt": "cc7418d3b6726f1c458fef9e44a24696d05f076b67c62a56ed2293e26ae63bb6",
    "data/enemybase.txt": "1be7d5226798f7abaabe1f1e74aa1533fcd10e3eaf43f6497d63afa91df3e8b7",
}


def digest(b):
    return hashlib.sha256(b).hexdigest()


def file_sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def derive(archive, exe):
    from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_32, UC_HOOK_BLOCK, UC_HOOK_CODE
    from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_EFLAGS, UC_X86_REG_FPCW
    raw = exe.read_bytes()
    if digest(raw) != EXE_SHA or file_sha(archive) != ARCHIVE_SHA:
        raise ValueError("source fingerprint drift")
    _, take, _, _, _ = cap.original_image(raw, cap.SYMBOLS)
    cap.verify_archive(archive, json.loads(cap.REPORT.read_bytes())["source_member"], raw)
    labels = defaultdict(set)
    starts = defaultdict(set)
    named = defaultdict(set)
    for name, address, kind, storage, section in code_symbols(raw):
        labels[address].add(name)
        # COFF may use one or two leading underscores for a source symbol.
        # Collapse only aliases at the same address; ambiguity still fails closed.
        named[name.lstrip("_").split("@", 1)[0]].add((address, section))
        if name.startswith("_") and (kind & 0x20 or storage in (2, 3)):
            starts[section].add(address)

    def window(name):
        matches = named[name.lstrip("_").split("@", 1)[0]]
        if len(matches) != 1:
            raise ValueError(f"missing/ambiguous native boundary {name}")
        address, section = next(iter(matches))
        end = min(p for p in starts[section] if p > address)
        if not 0 < end-address <= 65536:
            raise ValueError(f"unexpected native boundary {name}")
        return address, end

    handler_window = window("_NPC_EventAddPet")
    assert handler_window[0] == HANDLER
    # Verify the exact known direct call instruction without publishing bytes.
    call = take(GRANT_CALL, 5)
    assert call[0] == 0xe8 and GRANT_CALL+5+struct.unpack("<i",call[1:])[0] == GRANT
    cpu = Uc(UC_ARCH_X86, UC_MODE_32)
    map_image(cpu, raw)
    cpu.mem_map(STACK,0x20000)
    cpu.mem_map(HEAP,HEAP_SIZE)
    cpu.mem_map(POOL,0x40000)
    observer = LoaderObservation(cpu,*code_boundaries(raw))
    hook = cpu.hook_add(UC_HOOK_BLOCK,observer.hook)
    for name,_,prefix,_ in TABLES:
        rel = "data/enemybase.txt" if prefix=="ENEMYTEMP" else "data/enemy.txt"
        data = (exe.parent/rel).read_bytes()
        if digest(data) != MASTER_HASHES[rel]:
            raise ValueError(f"master fingerprint drift: {rel}")
        observer.load(name,rel,data)
    cpu.hook_del(hook)
    g = symbols(raw)
    ep = observer.ints(g["ENEMY_enemy"])[0]
    ec = observer.ints(g["ENEMY_enemynum"])[0]
    bp = observer.ints(g["ENEMYTEMP_enemy"])[0]
    bc = observer.ints(g["ENEMYTEMP_enemynum"])[0]
    known = {key:observer.read_record(ep,ec,key,12) for key in (1479,2547)}
    assert tuple(known[1479]["record_int_prefix"][:4]) == (1479,718,1,1)
    assert tuple(known[2547]["record_int_prefix"][:4]) == (2547,401,1,1)
    for t in (718,401):
        assert observer.read_record(bp,bc,t,12)["record_int_prefix"][0] == t
    hashes = {p:digest(bytes(cpu.mem_read(p,n))) for p,n in observer.allocations.items()}
    image_base,_=sections(raw)
    pe=struct.unpack_from("<I",raw,60)[0]
    size=(struct.unpack_from("<I",raw,pe+24+56)[0]+4095)&~4095
    assert 0<size<=0x2000000
    baseline = [(image_base,bytes(cpu.mem_read(image_base,size))),
                (STACK,bytes(cpu.mem_read(STACK,0x20000))),
                (HEAP,bytes(cpu.mem_read(HEAP,HEAP_SIZE)))]
    regs=cpu.context_save()
    native_windows = tuple(window(n) for n in ("_NPC_EventAddPet","_CHAR_getCharPet",
        "_CHAR_CHECKINDEX","_ENEMY_getEnemyNum","_ENEMY_getInt"))
    # Independently pin these entry points to the accepted native direct-call
    # receipt; aliases must not admit a different routine.
    assert tuple(lo for lo, _ in native_windows) == (
        4897696, 4385296, 4381024, 4629008, 4628736)
    observer.allowed += native_windows + cap.CODE
    # Only string search and controlled RNG are added to the existing source
    # loader adapters. All other unadmitted dependencies fail closed.
    strchr=window("_strchr")[0]
    rand=window("_rand")[0]

    def get(addr,n=1):
        return struct.unpack("<"+"i"*n,cpu.mem_read(addr,4*n))

    def put(addr,*v):
        cpu.mem_write(addr,struct.pack("<"+"i"*len(v),*v))

    def rec(i):
        return POOL+i*cap.CHAR_STRIDE

    def ret(value):
        sp=cpu.reg_read(UC_X86_REG_ESP)
        cpu.reg_write(UC_X86_REG_EAX,value&0xffffffff)
        cpu.reg_write(UC_X86_REG_ESP,sp+4)
        cpu.reg_write(UC_X86_REG_EIP,get(sp)[0])

    cases=[]
    for key, mode, slots in (
        (1479,0,[-1]*5),(1479,1,[3,-1,-1,-1,-1]),
        (1479,0,[3,4,5,6,7]),(999999,0,[-1]*5),
        (2547,0,[-1]*5),
    ):
        cpu.context_restore(regs)
        for addr,data in baseline:
            cpu.mem_write(addr,data)
        cpu.mem_write(POOL,bytes(0x40000))
        put(0x6c63f0,POOL);put(0x5ab500,N);put(0x5ab510,cap.PET_START)
        put(0x5ab520,cap.PET_END-cap.PET_START)
        for i in (OWNER,NPC):
            put(rec(i),1)
        put(rec(OWNER)+4+54*4,1)
        put(rec(OWNER)+cap.ROSTER_OFFSET,*slots)
        for i in slots:
            if i>=0: put(rec(i),1)
        cpu.mem_write(TOKEN,str(key).encode("ascii")+b"\0")
        before=digest(bytes(cpu.mem_read(POOL,0x40000)))
        observer.calls.clear()
        traces=[]
        blocked=[]
        boundary=[]
        def trace(machine,addr,size,_):
            sp=machine.reg_read(UC_X86_REG_ESP)
            if addr==GRANT:
                boundary.append(dict(return_va=get(sp)[0],owner=get(sp+4)[0],
                                     instance_record_index=get(sp+8)[0]))
                machine.emu_stop()
                return
            if addr==strchr:
                ptr,ch=get(sp+4,2)
                s=observer.cstr(ptr)
                k=s.find(bytes([ch&255]))
                ret(ptr+k if k>=0 else 0)
                traces.append("strchr")
                return
            if addr==rand:
                traces.append("controlled_rand")
                ret(0)
                return
            if addr in observer.adapters:
                observer.hook(machine,addr,size,None)
                return
            if not any(lo<=addr and addr+size<=hi for lo,hi in observer.allowed):
                blocked.append(dict(address=hex(addr),symbols=sorted(labels[addr])))
                machine.emu_stop()
        hh=cpu.hook_add(UC_HOOK_CODE,trace)
        sp=STACK+0x15000
        put(sp,STOP,NPC,OWNER,TOKEN,mode)
        cpu.reg_write(UC_X86_REG_ESP,sp)
        cpu.reg_write(UC_X86_REG_EFLAGS,2)
        cpu.reg_write(UC_X86_REG_FPCW,0x037f)
        try:
            cpu.emu_start(HANDLER,STOP,count=500000)
        except UcError as exc:
            blocked.append(dict(address=hex(cpu.reg_read(UC_X86_REG_EIP)),error=str(exc)))
        finally:
            cpu.hook_del(hh)
        returned=cpu.reg_read(UC_X86_REG_EIP)==STOP
        result=struct.unpack("<i",struct.pack("<I",cpu.reg_read(UC_X86_REG_EAX)))[0] if returned else None
        assert not blocked, (key,mode,slots,blocked)
        assert digest(bytes(cpu.mem_read(POOL,0x40000)))==before
        assert list(get(rec(OWNER)+cap.ROSTER_OFFSET,5))==slots
        assert all(digest(bytes(cpu.mem_read(p,n)))==hashes[p] for p,n in observer.allocations.items())
        positive=key in known and -1 in slots
        if positive:
            assert not returned and len(boundary)==1
            assert boundary[0]==dict(return_va=GRANT_CALL+5,owner=OWNER,
                instance_record_index=known[key]["record_index"])
        else:
            assert returned and not boundary and result==0
        cases.append(dict(literal=key,mode=mode,roster=slots,
            expected_boundary=positive,grant_boundary=boundary,actual_native_return=returned,
            return_value=result,adapter_calls=dict(observer.calls),other_adapter_calls=traces,
            roster_and_master_unchanged=True))
    return dict(schema="stoneage.pet.recovered25.native_getpet_lookup.r1",
        exe_sha256=EXE_SHA,archive_sha256=ARCHIVE_SHA,master_hashes=MASTER_HASHES,
        handler_entry=HANDLER,grant_call=GRANT_CALL,loaded_enemy_rows=ec,loaded_template_rows=bc,
        cases=cases,native_single_literal_lookup_executed=True,
        actual_pet_grant_executed=False,actual_quest_completion_verified=False,
        helper401_input_is_control_not_acquisition=True,
        historical_official_deployment_verified=False,original_assets_published=False,
        official_closures=0,npc_locked=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe),sort_keys=True))
