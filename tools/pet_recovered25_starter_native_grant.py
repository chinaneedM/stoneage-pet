"""Execute native starter grant with loaded master and controlled owner roster.

Actual guest instructions perform allocation and owner binding when admitted.
Stop at an unsupported dependency rather than fabricate its return.
No historical deployment, full server process, or unrestricted execution claim.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

from tools import stoneage_capture_roster_source as cap
from tools.pet_recovered25_enemy_loader_replay import STACK, HEAP, HEAP_SIZE, LoaderObservation, code_boundaries, TABLES
from tools.pet_recovered25_starter_lookup_replay import GRANT
from tools.pet_recovered25_wild_birth_replay import map_image, symbols, FIELDS, RAW_RAND_SCALE
from tools.pet_recovered25_wild_birth_preflight import code_symbols
from tools.stoneage_recovered25_enemy_exp_binary_preflight import sections
from tools.stoneage_recovered25_enemybase_runtime import load_recovered25_enemybase_runtime
from tools.stoneage_tw10_25_bridge_model import build_pet_birth_bridge

ROOT=Path(__file__).resolve().parents[1]
GRANT_END=GRANT+1808
PET_ALLOC=(0x468b20,0x468de0)
POOL=0x20000000
OWNER=cap.ACTOR
N=13
STOP=STACK+0x80


def derive(archive,exe):
    from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE, UC_HOOK_BLOCK
    from unicorn.x86_const import UC_X86_REG_EAX,UC_X86_REG_ESP,UC_X86_REG_EIP,UC_X86_REG_FPCW,UC_X86_REG_EFLAGS
    raw=exe.read_bytes()
    _,take,_,_,_=cap.original_image(raw,cap.SYMBOLS)
    cap.verify_archive(archive,json.loads(cap.REPORT.read_bytes())["source_member"],raw)
    rp=ROOT/"evidence/source-screen/recovered25-starter-default-master-grant-receipt.json"
    receipt=json.loads(rp.read_bytes())
    previous=rp.with_name("recovered25-starter-default-master-grant.json").read_bytes()
    assert sha256(previous).hexdigest()==receipt["raw_sha256"]
    source=json.loads(previous)
    assert source["exe_sha256"]==sha256(raw).hexdigest()
    proof=json.loads((ROOT/"evidence/source-screen/recovered25-starter-grant-preflight.json").read_bytes())
    assert sha256(take(GRANT,GRANT_END-GRANT)).hexdigest()==proof["compiled_windows"]["_ENEMY_createPetFromEnemyIndex"]["sha256"]
    _,registry,_=cap.program_data(take)
    master_templates=load_recovered25_enemybase_runtime(data_dir=exe.parent/'data',setup=exe.parent/'setup.cf').templates
    labels={}
    for name,addr,*_ in code_symbols(raw): labels.setdefault(addr,set()).add(name)
    # Load the source masters once. The native grant uses the same immutable
    # table across cases; restore guest image, CPU registers, stack and roster
    # from a post-loader baseline, and verify allocated master bytes each time.
    cpu=Uc(UC_ARCH_X86,UC_MODE_32)
    map_image(cpu,raw)
    cpu.mem_map(STACK,0x20000);cpu.mem_map(HEAP,HEAP_SIZE)
    cpu.mem_map(POOL,0x40000)
    def get(addr,n=1): return struct.unpack("<"+"i"*n,cpu.mem_read(addr,4*n))
    def put(addr,*v): cpu.mem_write(addr,struct.pack("<"+"i"*len(v),*v))
    def rec(i): return POOL+i*cap.CHAR_STRIDE
    def cstr(ptr,limit=256):
        data=bytearray()
        for k in range(limit):
            b=bytes(cpu.mem_read(ptr+k,1))
            if b==b"\0": return bytes(data)
            data.extend(b)
        return bytes(data)
    def fields(addr):
        out={k:get(addr+4+4*v)[0] for k,v in FIELDS.items()}
        out["allocpoint"]&=0xffffffff
        return out
    observer=LoaderObservation(cpu,*code_boundaries(raw))
    h=cpu.hook_add(UC_HOOK_BLOCK,observer.hook)
    for name,key,prefix,_ in TABLES:
        rel="data/enemybase.txt" if prefix=="ENEMYTEMP" else "data/enemy.txt"
        data=(exe.parent/rel).read_bytes()
        assert sha256(data).hexdigest()==proof["member_sha256"][rel]
        observer.load(name,rel,data)
        print("native master loaded: "+prefix,file=sys.stderr,flush=True)
    cpu.hook_del(h)
    g=symbols(raw)
    hashes={p:sha256(bytes(cpu.mem_read(p,n))).hexdigest() for p,n in observer.allocations.items()}
    base,_=sections(raw)
    pe=struct.unpack_from("<I",raw,60)[0]
    size=struct.unpack_from("<I",raw,pe+24+56)[0]
    assert 0<size<=0x2000000
    size=(size+4095)&~4095
    image_snapshot=bytes(cpu.mem_read(base,size))
    stack_snapshot=bytes(cpu.mem_read(STACK,0x20000))
    heap_snapshot=bytes(cpu.mem_read(HEAP,HEAP_SIZE))
    regs=cpu.context_save()
    rows=[]
    for enemy,full in [(None,False),(1,True),(1,False),(2,False),(3,False),(4,False)]:
        cpu.context_restore(regs)
        cpu.mem_write(base,image_snapshot)
        cpu.mem_write(STACK,stack_snapshot)
        cpu.mem_write(HEAP,heap_snapshot)
        cpu.mem_write(POOL,bytes(0x40000))
        assert all(sha256(bytes(cpu.mem_read(p,n))).hexdigest()==hashes[p] for p,n in observer.allocations.items())
        print(f"starting native grant: enemy={enemy} full={full}",file=sys.stderr,flush=True)
        index=-1
        candidate=None
        if enemy is not None:
            candidate=next(b for b in proof["candidate_bindings"] if b["instance"]==enemy)
            record=observer.read_record(observer.ints(g["ENEMY_enemy"])[0],observer.ints(g["ENEMY_enemynum"])[0],enemy,12)
            index=record["record_index"]
            assert tuple(record["record_int_prefix"][:4])==(enemy,candidate["template"],1,1)
        for lo,hi in cap.WRITABLE_SOURCE: cpu.mem_write(lo,take(lo,hi-lo))
        put(0x6c63f0,POOL);put(0x5ab500,N);put(0x5ab510,cap.PET_START)
        put(0x5ab520,cap.PET_END-cap.PET_START);put(0x5ab4e0,41);put(0x5ab4f0,900)
        put(0x6bf390,123456789)
        slots=[3,4,5,6,7] if full else [-1]*5
        put(rec(OWNER),1);put(rec(OWNER)+4+54*4,1)
        put(rec(OWNER)+4+8*4,1)
        put(rec(OWNER)+cap.ROSTER_OFFSET,*slots)
        for i in slots:
            if i>=0: put(rec(i),1)
        cpu.mem_write(rec(OWNER)+cap.STRINGS_OFFSET,b"OwnerName\0")
        cpu.mem_write(rec(OWNER)+cap.STRINGS_OFFSET+128,b"OwnerAccount\0")
        before=[sha256(bytes(cpu.mem_read(rec(i),cap.CHAR_STRIDE))).hexdigest() for i in range(N)]
        events=[];blocked=[];rng=[];adapters={}
        windows=cap.CODE+((GRANT,GRANT_END),PET_ALLOC)
        def intercept(value):
            sp=cpu.reg_read(UC_X86_REG_ESP);ret=get(sp)[0]
            cpu.reg_write(UC_X86_REG_EAX,value&0xffffffff)
            cpu.reg_write(UC_X86_REG_ESP,sp+4);cpu.reg_write(UC_X86_REG_EIP,ret)
        def hook(machine,addr,size,_):
            sp=machine.reg_read(UC_X86_REG_ESP)
            def args(n): return get(sp+4,n)
            if addr in (0x55af60,0x55b150,0x4062a0,0x55af70,0x4177f0,0x55b030,0x55ae10,0x404e80,0x55b000):
                adapters[hex(addr)]=adapters.get(hex(addr),0)+1
                if addr in (0x55af60,0x55b150):
                    dest,value,n=args(3)
                    assert 0<=n<=0x4000
                    payload=bytes([value&255])*n if addr==0x55af60 else bytes(cpu.mem_read(value,n))
                    cpu.mem_write(dest,payload);result=dest
                elif addr==0x4062a0:
                    dest,n,src=args(3);assert 0<n<=1024
                    cpu.mem_write(dest,cstr(src,n)[:n-1]+b"\0");result=dest
                elif addr==0x55af70:
                    src,ch=args(2);pos=cstr(src).find(bytes([ch&255]));result=src+pos if pos>=0 else 0
                elif addr==0x4177f0:
                    name=cstr(args(1)[0],32);assert not name or name in registry
                    result=registry.get(name,0)
                elif addr==0x55b030:
                    result=RAW_RAND_SCALE//2;rng.append(hex(get(sp)[0]-5))
                    assert len(rng)<64
                elif addr==0x55ae10:
                    result=123456789
                    if args(1)[0]: put(args(1)[0],result)
                elif addr==0x55b000:
                    # Existing WORLD36 serial format adapter, exact original
                    # string required. No generic sprintf emulation.
                    dest,fmt,timestamp,separator,server,counter=args(6)
                    if cstr(fmt)!=b"%ld%s%d%d":
                        blocked.append(dict(kind="unadmitted_serial_format",address=hex(addr),
                                            format_sha256=sha256(cstr(fmt)).hexdigest()))
                        machine.emu_stop();return
                    sep=cstr(separator,64)
                    payload=b"%d%s%d%d"%(timestamp,sep,server,counter)
                    assert 0<len(payload)<64
                    assert (STACK<=dest<=STACK+0x20000-len(payload)-1 or
                            POOL<=dest<=POOL+0x40000-len(payload)-1)
                    cpu.mem_write(dest,payload+b"\0")
                    events.append(dict(kind="serial_format",length=len(payload),source_format_verified=True))
                    result=len(payload)
                else: result=2
                intercept(result);return
            if not any(lo<=addr and addr+size<=hi for lo,hi in windows):
                blocked.append(dict(kind="unadmitted_dependency",address=hex(addr),symbols=sorted(labels.get(addr,set()))))
                machine.emu_stop();return
            if addr==0x42ec10: events.append(dict(kind="find_free_slot",owner=args(1)[0]))
            elif addr==PET_ALLOC[0]:
                pointer=args(1)[0]
                events.append(dict(kind="native_pet_allocator_entry",fields=fields(pointer)))
            elif addr==0x432230: events.append(dict(kind="native_attach",arguments=list(args(3))))
            elif addr==0x42df10: events.append(dict(kind="native_string_write",actor=args(5)[2],field=args(5)[3]))
        hh=cpu.hook_add(UC_HOOK_CODE,hook)
        sp=STACK+0x15000;put(sp,STOP,OWNER,index)
        cpu.reg_write(UC_X86_REG_ESP,sp);cpu.reg_write(UC_X86_REG_EFLAGS,2);cpu.reg_write(UC_X86_REG_FPCW,0x037f)
        try:
            cpu.emu_start(GRANT,STOP,count=200000)
        except UcError as e:
            blocked.append(dict(kind="cpu_fault",address=hex(cpu.reg_read(UC_X86_REG_EIP)),detail=str(e)))
        cpu.hook_del(hh)
        returned=cpu.reg_read(UC_X86_REG_EIP)==STOP
        result=struct.unpack("<i",struct.pack("<I",cpu.reg_read(UC_X86_REG_EAX)))[0] if returned else None
        after=list(get(rec(OWNER)+cap.ROSTER_OFFSET,5))
        changed=[i for i,x in enumerate(before) if x!=sha256(bytes(cpu.mem_read(rec(i),cap.CHAR_STRIDE))).hexdigest()]
        owned=None
        if returned and result is not None and result>=0:
            assert enemy is not None and not full
            assert cap.PET_START<=result<cap.PET_END and result in after
            owned=fields(rec(result))
            assert owned["template"]==candidate["template"] and owned["level"]==1
            assert get(rec(result))[0]==1
            assert set(changed)<={OWNER,result}
        if returned and (full or enemy is None):
            assert result==-1 and after==slots and not changed
        if not returned and not blocked:
            blocked.append(dict(kind="instruction_budget",address=hex(cpu.reg_read(UC_X86_REG_EIP))))
        assert all(sha256(bytes(cpu.mem_read(p,n))).hexdigest()==hashes[p] for p,n in observer.allocations.items())
        differential=None
        allocations=[e['fields'] for e in events if e['kind']=='native_pet_allocator_entry']
        if candidate is not None and allocations:
            assert len(allocations)==1
            t=master_templates[candidate['template']]
            # Same fixed raw midpoint draws: four zero offsets and ten
            # allocation draws of 2. Keep any mismatch visible.
            b=build_pet_birth_bridge(t,level=1,birth_offsets=(0,)*4,spawn_allocation_rolls=(2,)*10)
            expected=dict(level=1,template=t.tempno,modai=t.ai,variable_ai=0,
                allocpoint=b.alloc_point,petrank=b.pet_rank,vital=b.internal_vital,
                strength=b.internal_strength,toughness=b.internal_toughness,dexterity=b.internal_dexterity)
            differential=dict(native=allocations[0],shared_bridge=expected,exact_match=allocations[0]==expected)
        rows.append(dict(enemy=enemy,master_index=index,full_roster=full,returned=returned,result=result,
            birth_differential=differential,
            before_slots=slots,after_slots=after,changed_records=changed,owned_fields=owned,
            events=events,blocked=blocked,scripted_rng_calls=rng,adapter_counts=adapters))
        print(f"finished native grant: enemy={enemy} returned={returned} blocked={blocked}",file=sys.stderr,flush=True)
    return dict(schema="stoneage.pet.recovered25.starter_native_grant.r1",
        exe_sha256=sha256(raw).hexdigest(),archive_sha256=cap.ARCHIVE_SHA,
        prior_join_sha256=receipt["raw_sha256"],cases=rows,
        completed_positive_grants=sum(c["owned_fields"] is not None for c in rows),
        completed_negative_guards=sum(c["returned"] and c["result"]==-1 for c in rows[:2]),
        native_master_loaded=True,master_loader_passes=1,isolated_post_loader_snapshots=True,
        controlled_owner_roster=True,scripted_rng=True,
        full_original_process_started=False,historical_official_deployment_verified=False,
        original_assets_published=False,official_closures=0,npc_locked=True)


if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--archive",type=Path,required=True);p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe),sort_keys=True))
