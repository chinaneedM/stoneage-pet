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
from tools.pet_recovered25_native_base_projection import WORK_KEYS
from tools.stoneage_enemybase_probe import parse_file
from tools.stoneage_tw10_25_bridge_model import c_atoi

ROOT=Path(__file__).resolve().parents[1]
GRANT_END=GRANT+1808
PET_ALLOC=(0x468b20,0x468de0)
POOL=0x20000000
OWNER=cap.ACTOR
N=13
STOP=STACK+0x80


def derive(archive,exe,*,quest_grant=False,quest_refresh=False,quest_post=False,quest_fields=False):
    if quest_fields:
        quest_post=True
        # Existing WORLD36 witnessed field 58 reset, not a threshold write.
        prior_world36=(ROOT/'.shared-governance/research/recovered/STONEAGE-STAGE-A-WORLD36-CAPTURE-ROSTER-SOURCE-R1.json').read_bytes()
        from hashlib import sha1
        assert sha1(b'blob '+str(len(prior_world36)).encode()+b'\0'+prior_world36).hexdigest()=='57188e87663adc8c26791adc38840fe51f2f60f7'
    if quest_post:
        quest_refresh=True
        import re
    if quest_refresh:
        quest_grant=True
        from tools.pet_recovered25_loyalty_model import visible_loyalty
        refresh_call=4898152
        refresh_end=refresh_call+5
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
    baseline_path=ROOT/'evidence/source-screen/recovered25-starter-native-grant.json'
    baseline_bytes=baseline_path.read_bytes()
    assert sha256(baseline_bytes).hexdigest()=='8a530c4e3368737c0b3c1d864cd6747f9ccfaa117dd9310afeeb97fd2f37e0a1'
    baseline=json.loads(baseline_bytes)
    assert baseline['completed_positive_grants']==4 and baseline['completed_negative_guards']==2
    assert source["exe_sha256"]==sha256(raw).hexdigest()
    proof=json.loads((ROOT/"evidence/source-screen/recovered25-starter-grant-preflight.json").read_bytes())
    assert sha256(take(GRANT,GRANT_END-GRANT)).hexdigest()==proof["compiled_windows"]["_ENEMY_createPetFromEnemyIndex"]["sha256"]
    _,registry,_=cap.program_data(take)
    owned_baseline=(ROOT/'evidence/source-screen/recovered25-starter-owned-fields.json').read_bytes()
    assert sha256(owned_baseline).hexdigest()=='880078cd911c72a629ca96ec237c31c3cec8ab36c9867492d9293a70b33fd4e1'
    owned_baseline=json.loads(owned_baseline)
    source_rows,_,malformed,_,_=parse_file(exe.parent/'data/enemybase.txt')
    assert not malformed
    source_templates={int(row['TEMPNO']):row for row in source_rows}
    assert len(source_templates)==len(source_rows)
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
    midpoint=RAW_RAND_SCALE//2
    schedule=[(enemy,full,midpoint) for enemy,full in
        [(None,False),(1,True),(1,False),(2,False),(3,False),(4,False)]]
    # Boundary RNG controls on one representative; no per-template repetition.
    schedule.extend([(1,False,0),(1,False,RAW_RAND_SCALE-1)])
    if quest_grant:
        # Previously verified single literal and native call site; the second
        # mode exercises a partially occupied roster, not repeated quest eligibility.
        schedule=[(1479,False,midpoint),(1479,False,midpoint)]
        from tools.pet_recovered25_native_getpet_lookup import HANDLER,GRANT_CALL,TOKEN
        boundaries={}
        starts={}
        for name,addr,kind,storage,section in code_symbols(raw):
            if name.startswith("_") and (kind & 0x20 or storage in (2,3)):
                starts.setdefault(section,set()).add(addr)
            key=name.lstrip("_").split("@",1)[0]
            boundaries.setdefault(key,set()).add((addr,section))
        def native_window(name,address):
            matches=boundaries[name]
            assert len(matches)==1
            lo,section=next(iter(matches)); assert lo==address
            hi=min(p for p in starts[section] if p>lo)
            assert 0<hi-lo<=65536
            return lo,hi
        lookup_windows=tuple(native_window(name,addr) for name,addr in (
            ("NPC_EventAddPet",4897696),("CHAR_getCharPet",4385296),
            ("CHAR_CHECKINDEX",4381024),("ENEMY_getEnemyNum",4629008),
            ("ENEMY_getInt",4628736)))
        call=take(GRANT_CALL,5)
        assert call[0]==0xe8 and GRANT_CALL+5+struct.unpack("<i",call[1:])[0]==GRANT
        observer.allowed+=lookup_windows+cap.CODE
        if quest_refresh:
            refresh_instruction=take(refresh_call,5)
            assert refresh_instruction[0]==0xe8
            assert refresh_end+struct.unpack("<i",refresh_instruction[1:])[0]==0x438840
    for case_index,(enemy,full,raw_roll) in enumerate(schedule):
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
            candidate=({"instance":1479,"template":718} if quest_grant else
                       next(b for b in proof["candidate_bindings"] if b["instance"]==enemy))
            record=observer.read_record(observer.ints(g["ENEMY_enemy"])[0],observer.ints(g["ENEMY_enemynum"])[0],enemy,12)
            index=record["record_index"]
            assert tuple(record["record_int_prefix"][:4])==(enemy,candidate["template"],1,1)
            if quest_grant:
                assert index==1102
        for lo,hi in cap.WRITABLE_SOURCE: cpu.mem_write(lo,take(lo,hi-lo))
        put(0x6c63f0,POOL);put(0x5ab500,N);put(0x5ab510,cap.PET_START)
        put(0x5ab520,cap.PET_END-cap.PET_START);put(0x5ab4e0,41);put(0x5ab4f0,900)
        put(0x6bf390,123456789)
        slots=[3,4,5,6,7] if full else [-1]*5
        if quest_grant:
            if case_index==1: slots=[3,-1,-1,-1,-1]
            put(rec(0),1)
        put(rec(OWNER),1);put(rec(OWNER)+4+54*4,1)
        put(rec(OWNER)+4+8*4,1)
        if quest_refresh:
            # The effective charm input uses the independently verified work
            # field; it is controlled, not an assertion of a natural quest owner.
            put(rec(OWNER)+cap.WORK_OFFSET+34*4,50)
            put(rec(OWNER)+4+79*4,0)
        put(rec(OWNER)+cap.ROSTER_OFFSET,*slots)
        for i in slots:
            if i>=0: put(rec(i),1)
        cpu.mem_write(rec(OWNER)+cap.STRINGS_OFFSET,b"OwnerName\0")
        cpu.mem_write(rec(OWNER)+cap.STRINGS_OFFSET+128,b"OwnerAccount\0")
        before=[sha256(bytes(cpu.mem_read(rec(i),cap.CHAR_STRIDE))).hexdigest() for i in range(N)]
        events=[];blocked=[];rng=[];adapters={}
        created=[]
        refresh_calls=[]
        post_calls=[]
        post_pending={}
        field_witness={}
        formatted={}
        post_sinks={
            0x4abd84:0x55ae20,0x4abdc8:0x55ae20,0x4abe29:0x55ae20,
            0x4abdaa:0x4387d0,0x4abdee:0x4387d0,
            0x4abe4c:0x471f90,0x4abf6b:0x418210,
        }
        post_setters={0x4abfbe:0x42dcf0,0x4abfe2:0x433750}
        if quest_post:
            for site,target in {**post_sinks,**post_setters}.items():
                ins=take(site,5)
                assert ins[0]==0xe8 and site+5+struct.unpack("<i",ins[1:])[0]==target
        def snapshot_pet():
            assert len(created)==1
            return bytes(cpu.mem_read(rec(created[0]),cap.CHAR_STRIDE))
        def changed_words(before_bytes,after_bytes):
            assert len(before_bytes)==len(after_bytes) and len(before_bytes)%4==0
            return [dict(offset=i,before=struct.unpack_from("<i",before_bytes,i)[0],
                         after=struct.unpack_from("<i",after_bytes,i)[0])
                    for i in range(0,len(before_bytes),4)
                    if before_bytes[i:i+4]!=after_bytes[i:i+4]]
        windows=cap.CODE+((GRANT,GRANT_END),PET_ALLOC)
        if quest_grant:
            windows+=lookup_windows
        def intercept(value):
            sp=cpu.reg_read(UC_X86_REG_ESP);ret=get(sp)[0]
            cpu.reg_write(UC_X86_REG_EAX,value&0xffffffff)
            cpu.reg_write(UC_X86_REG_ESP,sp+4);cpu.reg_write(UC_X86_REG_EIP,ret)
        def hook(machine,addr,size,_):
            sp=machine.reg_read(UC_X86_REG_ESP)
            def args(n): return get(sp+4,n)
            if quest_grant and addr==GRANT:
                events.append(dict(kind="native_getpet_grant_entry",owner=args(2)[0],
                    master_index=args(2)[1],return_va=get(sp)[0]))
            if quest_refresh and addr==GRANT_CALL+5:
                pet_id=struct.unpack("<i",struct.pack("<I",machine.reg_read(UC_X86_REG_EAX)))[0]
                assert cap.PET_START<=pet_id<cap.PET_END and not created
                created.append(pet_id)
                events.append(dict(kind="native_creator_return",
                    actor=pet_id,roster=list(get(rec(OWNER)+cap.ROSTER_OFFSET,5)),
                    fixed_ai=get(rec(pet_id)+cap.WORK_OFFSET+36*4)[0]))
            if quest_refresh and addr==0x438840 and get(sp)[0]==refresh_end:
                assert len(created)==1 and args(1)[0]==created[0]
                refresh_calls.append(args(1)[0])
                events.append(dict(kind="native_handler_compliance_entry",actor=args(1)[0],
                    fixed_ai=get(rec(args(1)[0])+cap.WORK_OFFSET+36*4)[0]))
            if quest_fields and addr==GRANT_CALL+5:
                assert len(created)==1 and not field_witness
                address=rec(created[0])
                field_witness.update(creator_event_word=get(address+4+67*4)[0],
                    creator_current_exp=get(address+4+58*4)[0])
                assert field_witness["creator_event_word"]==0
                assert field_witness["creator_current_exp"]==0
            if quest_post and addr in (site+5 for site in post_setters):
                entry=post_pending.pop(addr)
                entry["changes"]=changed_words(entry.pop("before_bytes"),snapshot_pet())
                entry["native_return_eax"]=struct.unpack("<i",struct.pack("<I",machine.reg_read(UC_X86_REG_EAX)))[0]
                post_calls.append(entry)
            if quest_post and get(sp)[0]-5 in post_setters and addr==post_setters[get(sp)[0]-5]:
                site=get(sp)[0]-5
                assert site+5 not in post_pending
                if quest_fields and site==0x4abfe2:
                    # Native control flow reaches this call BEFORE compliance.
                    # Inject exactly at the actual helper entry, not at a later
                    # status refresh boundary. Prior natural reports stay unchanged.
                    assert len(created)==1 and "sentinel_current_exp" not in field_witness
                    address=rec(created[0])
                    field_witness.update(current_exp_before_fixture=get(address+4+58*4)[0],
                        sentinel_current_exp=98765,fixture_injected_at_native_helper_entry=True)
                    put(address+4+58*4,98765)
                post_pending[site+5]=dict(kind="native_setter_return",call_va=site,target_va=addr,
                    first_three_stack_args=list(args(3)),before_bytes=snapshot_pet())
                if quest_fields:
                    if site==0x4abfbe:
                        post_pending[site+5]["native_int_setter_actor_field_value"]=list(args(5)[2:])
                    else:
                        post_pending[site+5]["native_exp_helper_actor_level"]=list(args(2))
            if quest_post and get(sp)[0]-5 in post_sinks and addr==post_sinks[get(sp)[0]-5]:
                site=get(sp)[0]-5
                entry=dict(kind="controlled_external_adapter",call_va=site,target_va=addr)
                result=0
                if addr==0x55ae20:
                    dest,capacity,fmt=args(3)
                    assert 0<capacity<=4096 and STACK<=dest<=STACK+0x20000-capacity
                    template=cstr(fmt,256)
                    assert len(template)<256
                    parts=re.split(rb"(%%|%[diusxXc])",template)
                    values=[]
                    count=0
                    for part in parts:
                        if part==b"%%":
                            values.append(b"%")
                        elif re.fullmatch(rb"%[diusxXc]",part):
                            value=get(sp+16+4*count)[0];count+=1
                            assert count<=12
                            if part==b"%s":
                                payload=cstr(value,256)
                                assert len(payload)<256
                            elif part==b"%c":
                                payload=bytes([value&255])
                            elif part in (b"%u",b"%x",b"%X"):
                                payload=part.replace(b"u",b"d")%(value&0xffffffff)
                            else:
                                payload=b"%d"%value
                            values.append(payload)
                        else:
                            assert b"%" not in part, "unadmitted format conversion"
                            values.append(part)
                    payload=b"".join(values)
                    output=payload[:capacity-1]
                    cpu.mem_write(dest,output+b"\0")
                    formatted[dest]=output
                    result=len(payload)
                    entry.update(format_sha256=sha256(template).hexdigest(),
                                 output_sha256=sha256(output).hexdigest(),argument_count=count,
                                 capacity=capacity,output_length=len(output))
                elif addr==0x4387d0:
                    owner,pointer=args(2)
                    assert owner==OWNER and pointer in formatted
                    payload=cstr(pointer,256)
                    assert payload==formatted[pointer] and re.fullmatch(rb"[KW][0-4]",payload)
                    entry["status_request"]=payload.decode("ascii")
                    entry["owner"]=owner
                # Talk and log are explicit no-effect boundaries, not execution
                # of the original I/O. The caller instructions remain native.
                entry["controlled_return"]=result
                post_calls.append(entry)
                intercept(result);return
            if quest_grant and addr in observer.adapters and observer.adapters[addr][0]=="atoi":
                observer.hook(machine,addr,size,None)
                adapters["quest_atoi"]=adapters.get("quest_atoi",0)+1
                return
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
                    result=raw_roll;rng.append(hex(get(sp)[0]-5))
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
        sp=STACK+0x15000
        endpoint=STOP
        if quest_grant:
            cpu.mem_write(TOKEN,b"1479\0")
            put(sp,STOP,0,OWNER,TOKEN,case_index)
            entry=HANDLER
            endpoint=STOP if quest_post else (refresh_end if quest_refresh else GRANT_CALL+5)
        else:
            put(sp,STOP,OWNER,index)
            entry=GRANT
        cpu.reg_write(UC_X86_REG_ESP,sp);cpu.reg_write(UC_X86_REG_EFLAGS,2);cpu.reg_write(UC_X86_REG_FPCW,0x037f)
        try:
            cpu.emu_start(entry,endpoint,count=500000 if quest_grant else 200000)
        except UcError as e:
            blocked.append(dict(kind="cpu_fault",address=hex(cpu.reg_read(UC_X86_REG_EIP)),detail=str(e)))
        cpu.hook_del(hh)
        returned=cpu.reg_read(UC_X86_REG_EIP)==endpoint
        result=struct.unpack("<i",struct.pack("<I",cpu.reg_read(UC_X86_REG_EAX)))[0] if returned else None
        if quest_post and returned:
            post_native_handler_return=result
            assert not post_pending
        if quest_refresh and returned:
            assert len(created)==len(refresh_calls)==1 and created==refresh_calls
            result=created[0]
        after=list(get(rec(OWNER)+cap.ROSTER_OFFSET,5))
        changed=[i for i,x in enumerate(before) if x!=sha256(bytes(cpu.mem_read(rec(i),cap.CHAR_STRIDE))).hexdigest()]
        owned=None
        owner_projection=None
        status_projection=None
        if returned and result is not None and result>=0:
            assert enemy is not None and not full
            assert cap.PET_START<=result<cap.PET_END and result in after
            owned=fields(rec(result))
            assert owned["template"]==candidate["template"] and owned["level"]==1
            assert get(rec(result))[0]==1
            assert set(changed)<={OWNER,result}
            address=rec(result)
            owner_account=cstr(address+cap.STRINGS_OFFSET+3*64,64)
            owner_name=cstr(address+cap.STRINGS_OFFSET+4*64,64)
            serial=cstr(address+cap.STRINGS_OFFSET+6*64,64)
            assert owner_account==b'OwnerAccount' and owner_name==b'OwnerName'
            assert serial and get(address+cap.WORK_OFFSET+83*4)[0]==OWNER
            assert get(address+4+54*4)[0]==3
            owner_projection=dict(owner_account_matches=True,owner_name_matches=True,
                owner_work_index=OWNER,pet_type=3,serial_present=True,
                serial_length=len(serial),rebirth_count=get(address+4+79*4)[0],
                fixed_ai_at_grant_return=get(address+cap.WORK_OFFSET+36*4)[0],
                hp=get(address+4+10*4)[0],
                derived_work={name:get(address+cap.WORK_OFFSET+4*key)[0] for name,key in WORK_KEYS.items()})
            if quest_refresh:
                final_ai=owner_projection["fixed_ai_at_grant_return"]
                creator=[e for e in events if e["kind"]=="native_creator_return"][0]
                owner_projection["fixed_ai_at_grant_return"]=creator["fixed_ai"]
                owner_projection["fixed_ai_after_native_handler_compliance"]=final_ai
                expected_ai=visible_loyalty(owner_level=1,effective_charm=50,
                    pet_level=owned["level"],modai=owned["modai"],variable_ai=owned["variable_ai"],
                    owner_valid=True,owner_transmigration=0)
                assert final_ai==expected_ai, (final_ai,expected_ai)
                assert creator["fixed_ai"]==0
                events.append(dict(kind="native_handler_compliance_return",actor=result,
                    fixed_ai=final_ai,shared_loyalty_projection=expected_ai))
            t=master_templates[candidate["template"]]
            source_row=source_templates[t.tempno]
            # Numbered data positions are crosswalk hypotheses from the
            # shared capture record and descendant grant source. Preserve
            # observations even if a source value or candidate differs.
            candidate_keys={"graphic_id":1,"base_graphic_id":2,"mp":11,
                "earth":19,"water":20,"fire":21,"wind":22,
                "max_skill_slots":23,"critical":24,"counter":25,"rare":26,
                "poison":33,"paralysis":34,"sleep":35,"stone":36,
                "drunk":37,"confusion":38,"exp":58}
            numeric={key:get(address+4+4*idx)[0] for key,idx in candidate_keys.items()}
            numeric["max_mp"]=get(address+cap.WORK_OFFSET+14*4)[0]
            source_keys={"graphic_id":"IMGNUMBER","base_graphic_id":"IMGNUMBER",
                "earth":"EARTHAT","water":"WATERAT","fire":"FIREAT","wind":"WINDAT",
                "max_skill_slots":"SLOT","critical":"CRITICAL","counter":"COUNTER",
                "rare":"RARE","poison":"POISON","paralysis":"PARALYSIS",
                "sleep":"SLEEP","stone":"STONE","drunk":"DRUNK","confusion":"CONFUSION"}
            expected={name:c_atoi(source_row[key]) for name,key in source_keys.items()
                      if source_row.get(key) is not None}
            raw_skills=list(get(address+cap.ROSTER_OFFSET,7))
            expected_skills=list(t.skill_slot_ids)
            observed_name=cstr(address+cap.STRINGS_OFFSET,64)
            try:
                name_matches=(observed_name.decode("cp950")==t.name
                              and observed_name.decode("big5")==t.name)
            except UnicodeDecodeError:
                name_matches=False
            defaults={name:0 for name in ("mp","max_mp","exp","poison","paralysis",
                                           "sleep","stone","drunk","confusion")}
            status_projection=dict(numbered_field_crosswalk=candidate_keys,
                observed=numeric,source_expected=expected,
                source_equal={k:numeric[k]==v for k,v in expected.items()},
                local_zero_defaults_equal={k:numeric[k]==v for k,v in defaults.items()},
                raw_skill_slots=raw_skills,source_skill_slots=expected_skills,
                skill_slots_exact_equal=raw_skills==expected_skills,
                positive_skill_ids_equal=[x for x in raw_skills if x>0]==list(t.skill_ids),
                native_name_matches_source_consensus=name_matches,
                numbered_fields_are_candidate_crosswalk=True,
                rename_flag_verified=False,next_exp_field_verified=False)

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
            # Same controlled raw RNG mapping as the admitted ordinary birth.
            offsets=(raw_roll*5//RAW_RAND_SCALE-2,)*4
            allocations_rolls=(raw_roll*4//RAW_RAND_SCALE,)*10
            b=build_pet_birth_bridge(t,level=1,birth_offsets=offsets,spawn_allocation_rolls=allocations_rolls)
            expected=dict(level=1,template=t.tempno,modai=t.ai,variable_ai=0,
                allocpoint=b.alloc_point,petrank=b.pet_rank,vital=b.internal_vital,
                strength=b.internal_strength,toughness=b.internal_toughness,dexterity=b.internal_dexterity)
            differential=dict(native=allocations[0],shared_bridge=expected,exact_match=allocations[0]==expected)
            if owner_projection is not None:
                projected=b.combat_projection()
                actual=owner_projection['derived_work']
                owner_projection['shared_combat_projection_matches']=(
                    owner_projection['hp']==projected['max_hp'] and
                    actual['max_hp']==projected['max_hp'] and
                    actual['attack_power']==projected['attack'] and
                    actual['defence_power']==projected['defense'] and
                    actual['quick']==projected['quick'])
                owner_projection['birth_fields_retained']=owned==expected
        if quest_grant:
            assert returned and not blocked and result is not None and result>=0
            expected_slots=list(slots); expected_slots[expected_slots.index(-1)]=result
            assert after==expected_slots
            calls=[e for e in events if e["kind"]=="native_getpet_grant_entry"]
            assert calls==[dict(kind="native_getpet_grant_entry",owner=OWNER,
                                master_index=1102,return_va=GRANT_CALL+5)]
            assert differential is not None and differential["exact_match"]
            assert owner_projection["birth_fields_retained"] and owner_projection["shared_combat_projection_matches"]
            assert status_projection["positive_skill_ids_equal"]
        rows.append(dict(enemy=enemy,master_index=index,full_roster=full,returned=returned,result=result,
            birth_differential=differential,raw_roll=raw_roll,owner_projection=owner_projection,
            status_projection=status_projection,
            before_slots=slots,after_slots=after,changed_records=changed,owned_fields=owned,
            events=events,blocked=blocked,scripted_rng_calls=rng,adapter_counts=adapters))
        if quest_post:
            setters=[x for x in post_calls if x["kind"]=="native_setter_return"]
            assert returned and not blocked and not post_pending
            assert all(x["call_va"] in post_setters for x in setters)
            rows[-1].update(post_compliance_calls=post_calls,
                native_handler_return_under_controlled_sinks=post_native_handler_return,
                setter_calls_returned=len(setters),
                status_notice_native_execution_verified=False)
            if quest_fields:
                assert len(created)==1 and field_witness
                addr=rec(created[0])
                field_witness.update(final_event_word=get(addr+4+67*4)[0],
                    final_current_exp=get(addr+4+58*4)[0])
                event_setters=[x for x in setters if x["call_va"]==0x4abfbe]
                exp_setters=[x for x in setters if x["call_va"]==0x4abfe2]
                assert len(exp_setters)==1
                assert exp_setters[0]["native_exp_helper_actor_level"]==[created[0],1]
                assert exp_setters[0]["changes"]==[dict(offset=4+58*4,before=98765,after=0)], (field_witness, exp_setters, event_setters)
                assert field_witness["final_current_exp"]==0
                assert len(event_setters)==int(case_index==0)
                if event_setters:
                    assert event_setters[0]["native_int_setter_actor_field_value"]==[created[0],67,1]
                    assert event_setters[0]["changes"]==[dict(offset=4+67*4,before=0,after=1)]
                assert field_witness["final_event_word"]==int(case_index==0)
                rows[-1]["field_witness"]=field_witness
        print(f"finished native grant: enemy={enemy} returned={returned} blocked={blocked}",file=sys.stderr,flush=True)
    if quest_fields:
        assert len(rows)==2 and all(r["field_witness"] for r in rows)
        return dict(schema="stoneage.pet.recovered25.native_getpet_field_crosswalk.r1",
            exe_sha256=sha256(raw).hexdigest(),archive_sha256=cap.ARCHIVE_SHA,
            literal=1479,template=718,modes=[0,1],cases=rows,
            mode_zero_sets_native_field67_to_one=True,mode_one_leaves_field67_zero=True,
            current_exp_field58_reset_verified=True,controlled_nonzero_exp_sentinel=98765,
            prior_failed_run=48056809306,prior_failure_late_fixture_injection_corrected=True,
            field67_pet_endevent_name_is_descendant_crosswalk_candidate=True,
            rename_flag_semantics_verified=False,next_exp_threshold_semantics_verified=False,
            controlled_io_adapters=True,full_quest_execution_verified=False,
            historical_official_deployment_verified=False,official_closures=0,npc_locked=True)
    if quest_post:
        assert len(rows)==2 and any(r["setter_calls_returned"] for r in rows)
        return dict(schema="stoneage.pet.recovered25.native_getpet_post_compliance.r1",
            exe_sha256=sha256(raw).hexdigest(),archive_sha256=cap.ARCHIVE_SHA,
            literal=1479,template=718,handler_entry=HANDLER,modes=[0,1],
            cases=rows,native_handler_returned_under_controlled_sinks=True,
            controlled_notice_talk_log_adapters=True,
            setter_word_deltas_observed=True,
            rename_flag_semantics_verified=False,next_exp_field_semantics_verified=False,
            status_notice_executed=False,outer_quest_gate_verified=False,
            post_grant_item_event_effects_verified=False,full_original_process_started=False,
            historical_official_deployment_verified=False,original_assets_published=False,
            official_closures=0,npc_locked=True)
    if quest_refresh:
        assert len(rows)==2
        return dict(schema="stoneage.pet.recovered25.native_getpet_refresh.r1",
            exe_sha256=sha256(raw).hexdigest(),archive_sha256=cap.ARCHIVE_SHA,
            literal=1479,template=718,handler_entry=HANDLER,grant_return_site=GRANT_CALL+5,
            handler_compliance_call=refresh_call,handler_compliance_return=refresh_end,
            cases=rows,modes=[0,1],controlled_owner_level=1,controlled_effective_charm=50,
            controlled_owner_transmigration=0,actual_shared_native_allocation_returned=True,
            native_handler_compliance_returned=True,native_and_shared_loyalty_match=True,
            native_handler_full_return_verified=False,status_notice_executed=False,
            outer_quest_gate_verified=False,post_grant_item_event_effects_verified=False,
            controlled_owner_roster=True,scripted_rng=True,native_master_loaded=True,
            full_original_process_started=False,historical_official_deployment_verified=False,
            original_assets_published=False,official_closures=0,npc_locked=True)
    if quest_grant:
        assert len(rows)==2
        return dict(schema="stoneage.pet.recovered25.native_quest_grant_return.r1",
            exe_sha256=sha256(raw).hexdigest(),archive_sha256=cap.ARCHIVE_SHA,
            literal=1479,template=718,handler_entry=HANDLER,grant_return_site=GRANT_CALL+5,
            cases=rows,modes=[0,1],actual_shared_native_allocation_returned=True,
            native_handler_full_return_verified=False,outer_quest_gate_verified=False,
            post_grant_npc_status_item_event_effects_verified=False,
            controlled_owner_roster=True,scripted_rng=True,native_master_loaded=True,
            full_original_process_started=False,historical_official_deployment_verified=False,
            original_assets_published=False,official_closures=0,npc_locked=True)
    # Do not replace the previous accepted positive/negative witness.
    for old,new in zip(baseline['cases'],rows[:6]):
        for key in ('enemy','master_index','full_roster','returned','result','after_slots','owned_fields','birth_differential'):
            assert old[key]==new[key],(key,old[key],new[key])
    for old,new in zip(owned_baseline["cases"],rows):
        for key in ("enemy","raw_roll","full_roster","returned","result","after_slots",
                    "owned_fields","birth_differential","owner_projection"):
            assert old[key]==new[key],(key,old[key],new[key])
    return dict(schema="stoneage.pet.recovered25.starter_status_fields.r1",
        prior_owned_field_cases_reproduced=8,
        source_status_readback_executed=True,
        baseline_native_grant_sha256=sha256(baseline_bytes).hexdigest(),
        baseline_cases_reproduced=6,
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
    p.add_argument("--quest-grant",action="store_true")
    p.add_argument("--quest-refresh",action="store_true")
    p.add_argument("--quest-post",action="store_true")
    p.add_argument("--quest-fields",action="store_true")
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe,quest_grant=a.quest_grant,
                                           quest_refresh=a.quest_refresh,quest_post=a.quest_post,quest_fields=a.quest_fields),sort_keys=True))
