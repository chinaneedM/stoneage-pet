"""Exact native KS receive -> PET_SelectBattleEntryPet semantic probe.

Static local operands and a bounded original CPU replay are separate. Unknown
dependencies stop the fixture; they are never silently replaced by stubs.
Neither the numeric field name nor live protocol delivery is assumed.
"""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_wild_birth_preflight import code_symbols, describe_operand
from tools.pet_recovered25_wild_birth_replay import map_image

ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "evidence/source-screen/recovered25-native-follow-field23-matrix.json"
MATRIX_SHA = "2edc08b8527818d27c6e6c00f8cb6b235a06327df5a78da693bfbae496ce8f1a"
SELECTOR, KS_RECV, KS_SITE = 4625408, 4281152, 4281250
POOL, STACK, OWNER, PET, ROSTER = 0x2A000000, 0x2B000000, 1, 2, 0x1CBC
STOP = STACK + 0x100
ACCESSORS = {"CHAR_getInt", "CHAR_getIntStrict", "CHAR_setInt"}
ADMITTED = ACCESSORS | {"CHAR_CHECKINDEX", "CHAR_CHECKPETINDEX", "CHAR_getFlg", "CHAR_getCharPet", "CHAR_getWorkInt", "CHAR_setWorkInt"}


def derive(archive, executable, *, entry_screen_only=False, entry_probe_only=False, new_entry_probe_only=False, table_screen_only=False, initializer_probe_only=False, initializer_clear_only=False, create_battle_probe_only=False, battle_cursor_probe_only=False, entry_record_only=False, entry_work_only=False, entry_flag_only=False, entry_status_only=False, entry_dirty_status_only=False, entry_property_only=False, entry_property_copy_only=False, entry_property_compat_only=False, entry_functable_only=False, entry_tail_only=False, entry_compose_only=False):
    entry_tail_only = entry_tail_only or entry_compose_only
    entry_functable_only = entry_functable_only or entry_tail_only
    entry_property_compat_only = entry_property_compat_only or entry_functable_only
    entry_property_copy_only = entry_property_copy_only or entry_property_compat_only
    entry_property_only = entry_property_only or entry_property_copy_only
    entry_dirty_status_only = entry_dirty_status_only or entry_property_only
    entry_status_only = entry_status_only or entry_dirty_status_only
    entry_flag_only = entry_flag_only or entry_status_only
    entry_work_only = entry_work_only or entry_flag_only
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_EBP
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
    from unicorn.x86_const import UC_X86_REG_ESP, UC_X86_REG_EAX, UC_X86_REG_EIP, UC_X86_REG_EFLAGS
    matrix_raw = MATRIX.read_bytes()
    assert sha256(matrix_raw).hexdigest() == MATRIX_SHA
    matrix = json.loads(matrix_raw)
    assert all(matrix["gates"].values()) and matrix["source_field_name_verified"] is False
    raw = executable.read_bytes()
    capture.verify_archive(archive, json.loads(capture.REPORT.read_bytes())["source_member"], raw)
    _, take, *_ = capture.original_image(raw, capture.SYMBOLS)
    names, sections, starts = defaultdict(set), {}, defaultdict(set)
    for name, address, kind, storage, section in code_symbols(raw):
        if name == ".text":
            continue
        names[address].add(name.lstrip("_"))
        sections[address] = section
        if name.startswith("_") and (kind & 32 or storage in (2, 3)):
            starts[section].add(address)
    assert "PET_SelectBattleEntryPet" in names[SELECTOR]
    assert "lssproto_KS_recv" in names[KS_RECV]
    cs = Cs(CS_ARCH_X86, CS_MODE_32)
    cs.detail = True

    def window(lo):
        hi = min(a for a in starts[sections[lo]] if a > lo)
        assert 0 < hi-lo <= 65536
        body = take(lo, hi-lo)
        ins = list(cs.disasm(body, lo))
        assert ins and ins[-1].address + ins[-1].size == hi, ("incomplete", lo, hi)
        return hi, body, ins

    def row(i):
        return {"site":i.address,"mnemonic":i.mnemonic,
                "operands":[describe_operand(o,i) for o in i.operands],
                "instruction_sha256":sha256(bytes(i.bytes)).hexdigest()}

    def static(lo):
        hi, body, ins = window(lo)
        edges = []
        for pos, i in enumerate(ins):
            if i.mnemonic != "call" or not i.operands or i.operands[0].type != X86_OP_IMM:
                continue
            a = i.operands[0].imm
            edges.append({"site":i.address,"return_site":i.address+i.size,"target":a,
                          "names":sorted(names[a]),"preceding":[row(k) for k in ins[max(0,pos-12):pos]],
                          "following":[row(k) for k in ins[pos+1:pos+4]]})
        refs = sorted({o.mem.disp for i in ins for o in i.operands if
                       o.type == X86_OP_MEM and o.mem.base == X86_REG_EBP and not o.mem.index and o.mem.disp >= 8})
        return {"start":lo,"end":hi,"sha256":sha256(body).hexdigest(),"calls":edges,
                "positive_ebp_refs":refs,"returns":[i.address for i in ins if i.mnemonic.startswith("ret")]}

    if create_battle_probe_only or battle_cursor_probe_only:
        from unicorn import UC_HOOK_MEM_INVALID
        create=5337600
        count_global,pointer_global=33752080,33757840
        hi,body,ins=window(create)
        if hi!=5338000 or sha256(body).hexdigest()!="c72787911b521ad680aae2d72c7b17b24d156c54159cc06cf5c9cc075442eb34":
            raise ValueError("create battle window changed")
        st=static(create)
        st["instructions"]=[row(i) for i in ins]
        def trial_create(count,occupied,*,cursor=None,initial_counter=0):
            cpu=Uc(UC_ARCH_X86,UC_MODE_32)
            map_image(cpu,raw)
            table=POOL
            capacity=8192
            cpu.mem_map(table,capacity)
            cpu.mem_map(STACK,0x10000)
            def put(a,*v):
                cpu.mem_write(a,struct.pack("<"+"I"*len(v),*(x&0xffffffff for x in v)))
            def get(a,n=1):
                return struct.unpack("<"+"I"*n,cpu.mem_read(a,4*n))
            # #813 controlled zero-record outcome, not native initializer execution.
            # Occupancy values are explicit field-zero perturbations, not recovered active records.
            cpu.mem_write(table,bytes(count*1096)+bytes([165])*(capacity-count*1096))
            for index in occupied:
                if not 0<=index<count:
                    raise ValueError("invalid occupied fixture")
                put(table+index*1096,1)
            put(count_global,count)
            put(pointer_global,table)
            cursor_global,counter_global=6408368,6408352
            if cursor is not None:
                if not 0<=cursor<=count+1:
                    raise ValueError("invalid explicit cursor fixture")
                put(cursor_global,cursor)
                put(counter_global,initial_counter)
            before=bytes(cpu.mem_read(table,capacity))
            sp=STACK+0xd000
            put(sp,STOP,0,0,0,0,0)
            cpu.reg_write(UC_X86_REG_ESP,sp)
            cpu.reg_write(UC_X86_REG_EFLAGS,2)
            writes,boundary=[],[]
            global_writes=[]
            def dispatch(machine,address,size,_):
                if address==STOP:
                    machine.emu_stop()
                    return
                if not create<=address or address+size>hi:
                    ret,*args=get(machine.reg_read(UC_X86_REG_ESP),5)
                    boundary.append({"kind":"unadmitted_code","address":address,
                                     "names":sorted(names.get(address,())),"return_site":ret,
                                     "stack_args":args})
                    machine.emu_stop()
            def write(machine,access,address,size,value,_):
                if STACK<=address and address+size<=STACK+0x10000:
                    return
                if cursor is not None and address in (cursor_global,counter_global):
                    site=machine.reg_read(UC_X86_REG_EIP)
                    expected_site={cursor_global:5337701,counter_global:5337966}[address]
                    if size!=4 or site!=expected_site:
                        raise RuntimeError("unexpected cursor/counter write")
                    global_writes.append({"address":address,"site":site,"before":get(address)[0],
                                          "value":value&0xffffffff})
                    return
                if table<=address and address+size<=table+count*1096:
                    idx,off=divmod(address-table,1096)
                    if off+size>1096:
                        raise RuntimeError("cross-record write")
                    writes.append({"record":idx,"offset":off,"size":size,
                                   "before":int.from_bytes(machine.mem_read(address,size),"little"),
                                   "value":value&((1<<(8*size))-1)})
                    return
                boundary.append({"kind":"unadmitted_write","address":address,"size":size})
                raise RuntimeError("create battle write boundary")
            def invalid(machine,access,address,size,value,_):
                boundary.append({"kind":"unmapped_dependency","address":address,"size":size,
                                 "access":access,"eip":machine.reg_read(UC_X86_REG_EIP)})
                return False
            cpu.hook_add(UC_HOOK_CODE,dispatch)
            cpu.hook_add(UC_HOOK_MEM_WRITE,write)
            cpu.hook_add(UC_HOOK_MEM_INVALID,invalid)
            error=None
            try:
                cpu.emu_start(create,STOP,count=50000)
            except Exception as exc:
                error=type(exc).__name__+": "+str(exc)
            after=bytes(cpu.mem_read(table,capacity))
            if after[count*1096:]!=before[count*1096:]:
                raise ValueError("guard changed")
            eip=cpu.reg_read(UC_X86_REG_EIP)
            result={"count":count,"field0_nonzero_records":occupied,"returned":eip==STOP and not boundary and error is None,
                    "eax":struct.unpack("<i",struct.pack("<I",cpu.reg_read(UC_X86_REG_EAX)))[0],
                    "eip":eip,"writes":writes,"boundary":boundary,"error":error,
                    "field0_after":[get(table+i*1096)[0] for i in range(count)],
                    "changed_records":[i for i in range(count) if before[i*1096:(i+1)*1096]!=after[i*1096:(i+1)*1096]],
                    "record_hashes":[sha256(after[i*1096:(i+1)*1096]).hexdigest() for i in range(count)],
                    "guard_unchanged":True}
            if cursor is not None:
                result.update(cursor_before=cursor,cursor_after=get(cursor_global)[0],
                              counter_before=initial_counter,counter_after=get(counter_global)[0],
                              global_writes=global_writes)
            return result
        if battle_cursor_probe_only:
            cases={}
            for count,occupied,cursor,counter in (
                (0,[],0,0),(1,[],0,0),(1,[],1,0),(1,[0],0,1),
                (2,[],0,0),(2,[],1,0),(2,[],2,0),(2,[0],0,1),
                (2,[1],1,1),(2,[0,1],1,2),(4,[],0,0),(4,[],3,0),
                (4,[],4,0),(4,[],5,0),(4,[0,1],0,2),
                (4,[2,3],2,2),(4,[0,1,2],1,3),(4,[0,2,3],3,3),
                (4,[0,1,2,3],3,4)):
                key=f"{count}:{','.join(map(str,occupied))}:{cursor}:{counter}"
                cases[key]=trial_create(count,occupied,cursor=cursor,initial_counter=counter)
            return {"schema":"stoneage.pet.recovered25.native_battle_cursor.r1",
                    "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
                    "prior_create_sha256":"5408ff31db7a120413b6feeccff27f8b79a1aa75ce5c18b6bcb80ce771bd1fe5",
                    "static":st,"cases":cases,"case_count":len(cases),
                    "controlled_zero_table":True,"original_initializer_verified":False,
                    "automatic_entry_verified":False,"original_formation_verified":False,
                    "native_action_code":None,"official_closures":0,"npc_locked":True,
                    "scope":"Original BATTLE_CreateBattle with controlled initial table and cursor/counter fixtures; only two exact global write sites admitted, every record write bounded. Numeric fields retained without names; no participant placement or natural live battle."}
        cases={}
        for count,occupied in ((0,[]),(1,[]),(1,[0]),(2,[]),(2,[0]),(2,[1]),(2,[0,1]),
                               (4,[]),(4,[0,1]),(4,[0,1,2]),(4,[0,1,2,3])):
            cases[f"{count}:"+",".join(map(str,occupied))]=trial_create(count,occupied)
        return {"schema":"stoneage.pet.recovered25.native_create_battle_preflight.r1",
                "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
                "prior_clear_sha256":"44a901325359b6dad4c221b7dfddd65aec02457bafb62a370e98fae218e83556",
                "static":st,"cases":cases,"case_count":len(cases),
                "controlled_zero_table":True,"original_initializer_verified":False,
                "automatic_entry_verified":False,"original_formation_verified":False,
                "native_action_code":None,"official_closures":0,"npc_locked":True,
                "scope":"Original BATTLE_CreateBattle code on explicitly controlled zero table with field-zero perturbations; all helpers stop, no creation or live participation claimed without completed evidence."}

    if initializer_probe_only or initializer_clear_only:
        from unicorn import UC_HOOK_MEM_INVALID
        init, allocator = 5337424,4254720
        count_global, pointer_global = 33752080,33757840
        hi, body, ins = window(init)
        digest=sha256(body).hexdigest()
        if hi!=5337600 or digest!="7dbb18fb3acb57fbde17c775336c7bbb7e02c0dd84b74f7daa88498d6da2572a":
            raise ValueError("initializer window changed")
        st=static(init)
        st["instructions"]=[row(i) for i in ins]
        matching=[c for c in st["calls"] if c["site"]==5337450 and c["target"]==allocator]
        if len(matching)!=1 or matching[0]["return_site"]!=5337455:
            raise ValueError("allocation call mismatch")

        clear_target=5615456
        if initializer_clear_only:
            if "memset" not in names[clear_target]:
                raise ValueError("clear symbol changed")
            clear_hi,clear_body,clear_ins=window(clear_target)
            clear_static=static(clear_target)
            clear_static["instructions"]=[row(i) for i in clear_ins]
            if not any(c["site"]==5337576 and c["target"]==clear_target and
                       c["return_site"]==5337581 for c in st["calls"]):
                raise ValueError("clear call changed")

        def init_trial(count,success,fill,*,clear_mode=None):
            cpu=Uc(UC_ARCH_X86,UC_MODE_32)
            map_image(cpu,raw)
            table=POOL
            capacity=8192
            cpu.mem_map(table,capacity)
            cpu.mem_write(table,bytes([fill])*capacity)
            cpu.mem_map(STACK,0x10000)
            def put(a,*v):
                cpu.mem_write(a,struct.pack("<"+"I"*len(v),*(x&0xffffffff for x in v)))
            def get(a,n=1):
                return struct.unpack("<"+"I"*n,cpu.mem_read(a,n*4))
            sp=STACK+0xd000
            put(sp,STOP,count)
            cpu.reg_write(UC_X86_REG_ESP,sp)
            cpu.reg_write(UC_X86_REG_EFLAGS,2)
            trace, writes, boundary=[],[],[]
            clear_calls=[]
            def dispatch(machine,address,size,_):
                if address==STOP:
                    machine.emu_stop()
                    return
                if address==allocator:
                    cur=machine.reg_read(UC_X86_REG_ESP)
                    ret,requested=get(cur,2)
                    if ret!=5337455 or trace or requested!=1096*count or requested>capacity:
                        raise ValueError("unexpected allocator request")
                    result=table if success else 0
                    trace.append({"kind":"controlled_allocator_return","target":address,
                                  "names":sorted(names.get(address,())),"bytes":requested,
                                  "return_site":ret,"result":result})
                    machine.reg_write(UC_X86_REG_EAX,result)
                    machine.reg_write(UC_X86_REG_ESP,cur+4)
                    machine.reg_write(UC_X86_REG_EIP,ret)
                    return
                if clear_mode is not None and address==clear_target:
                    cur=machine.reg_read(UC_X86_REG_ESP)
                    ret,dst,fill_arg,length=get(cur,4)
                    expected=table+len(clear_calls)*1096
                    if (not success or len(clear_calls)>=count or
                            (ret,dst,fill_arg,length)!=(5337581,expected,0,1096)):
                        raise ValueError("unexpected clear call arguments")
                    call={"destination_offset":dst-table,"fill":fill_arg,"length":length,
                          "return_site":ret,"mode":clear_mode,"returned_to_initializer":False}
                    clear_calls.append(call)
                    if clear_mode=="controlled":
                        # Explicit comparator, NOT execution of the original helper.
                        machine.mem_write(dst,bytes(length))
                        machine.reg_write(UC_X86_REG_EAX,dst)
                        machine.reg_write(UC_X86_REG_ESP,cur+4)
                        machine.reg_write(UC_X86_REG_EIP,ret)
                        return
                if clear_mode is not None and address==5337581:
                    if not clear_calls or clear_calls[-1]["returned_to_initializer"]:
                        raise ValueError("unexpected clear return")
                    call=clear_calls[-1]
                    dst=table+call["destination_offset"]
                    call["returned_to_initializer"]=True
                    call["returned_pointer"]=machine.reg_read(UC_X86_REG_EAX)
                    call["record_zero_after"]=not any(machine.mem_read(dst,1096))
                    if not call["record_zero_after"] or call["returned_pointer"]!=dst:
                        raise ValueError("clear helper postcondition mismatch")
                if clear_mode=="native" and clear_target<=address and address+size<=clear_hi:
                    return
                if not init<=address or address+size>hi:
                    boundary.append({"kind":"unadmitted_code","address":address,
                                     "names":sorted(names.get(address,()))})
                    machine.emu_stop()
            def write(machine,access,address,size,value,_):
                if STACK<=address and address+size<=STACK+0x10000:
                    return
                if ((address in (count_global,pointer_global) and size==4) or
                    (success and table<=address and address+size<=table+count*1096)):
                    if clear_mode is not None and table<=address<table+count*1096:
                        if not clear_calls or clear_calls[-1]["returned_to_initializer"]:
                            raise RuntimeError("record write outside clear call")
                        dst=table+clear_calls[-1]["destination_offset"]
                        if not dst<=address or address+size>dst+1096:
                            raise RuntimeError("record write outside current record")
                    writes.append({"address":address,"size":size,
                                   "before":int.from_bytes(machine.mem_read(address,size),"little"),
                                   "value":value&((1<<(8*size))-1)})
                    return
                boundary.append({"kind":"unadmitted_write","address":address,"size":size})
                raise RuntimeError("initializer write boundary")
            def invalid(machine,access,address,size,value,_):
                boundary.append({"kind":"unmapped_dependency","address":address,"size":size,
                                 "access":access,"eip":machine.reg_read(UC_X86_REG_EIP)})
                return False
            cpu.hook_add(UC_HOOK_CODE,dispatch)
            cpu.hook_add(UC_HOOK_MEM_WRITE,write)
            cpu.hook_add(UC_HOOK_MEM_INVALID,invalid)
            error=None
            try:
                cpu.emu_start(init,STOP,count=50000)
            except Exception as exc:
                error=type(exc).__name__+": "+str(exc)
            eip=cpu.reg_read(UC_X86_REG_EIP)
            after=bytes(cpu.mem_read(table,capacity))
            if after[count*1096:]!=bytes([fill])*(capacity-count*1096):
                raise ValueError("out-of-fixture table changes")
            result={"count":count,"controlled_success":success,"initial_fill":fill,
                    "allocator_calls":trace,"writes":writes,"boundary":boundary,"error":error,
                    "returned":eip==STOP and not boundary and error is None,
                    "eax":cpu.reg_read(UC_X86_REG_EAX),"eip":eip,
                    "count_after":get(count_global)[0],"pointer_after":get(pointer_global)[0],
                    "record_hashes":[sha256(after[i*1096:(i+1)*1096]).hexdigest() for i in range(count)],
                    "changed_record_bytes":sum(v!=fill for v in after[:count*1096])}
            if clear_mode is not None:
                result.update(clear_calls=clear_calls,clear_mode=clear_mode,
                              all_records_zero=not any(after[:count*1096]),
                              cleared_records=sum(c["returned_to_initializer"] and c.get("record_zero_after",False)
                                                  for c in clear_calls),
                              original_clear_calls_completed=sum(c["returned_to_initializer"] and c["mode"]=="native"
                                                                 for c in clear_calls),
                              reached_logging_boundary=any(b.get("address")==5614896 for b in boundary))
            return result
        if initializer_clear_only:
            cases={}
            for count,success,fill in ((0,True,165),(1,True,0),(2,True,0),(4,True,0),
                                       (1,True,165),(2,True,165),(4,True,165),(1,False,165),(2,False,165)):
                for mode in ("native","controlled"):
                    cases[f"{mode}:{count}:{int(success)}:{fill}"]=init_trial(count,success,fill,clear_mode=mode)
            return {"schema":"stoneage.pet.recovered25.native_battle_clear.r1",
                    "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
                    "prior_initializer_sha256":"943e060052222c22c6887ffbc2554df378bb7087ae56ecf0e9b06802836df775",
                    "initializer_static":st,"clear_static":clear_static,"cases":cases,"case_count":len(cases),
                    "allocator_controlled":True,"original_allocator_verified":False,
                    "automatic_entry_verified":False,"original_formation_verified":False,
                    "original_initializer_success_return_verified":False,
                    "native_action_code":None,"official_closures":0,"npc_locked":True,
                    "scope":"Paired original clear window versus explicitly controlled clear return. Both use controlled allocator; stop at unadmitted dependencies and logging. Only original helper returns count as native clear evidence."}
        cases={}
        for count,success,fill in ((0,True,0),(1,True,0),(2,True,0),(4,True,0),
                                   (1,True,165),(2,True,165),(1,False,0),(2,False,0)):
            cases[f"{count}:{int(success)}:{fill}"]=init_trial(count,success,fill)
        return {"schema":"stoneage.pet.recovered25.native_battle_initializer.r1",
                "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
                "prior_table_screen_sha256":"7d68625f47888d222c220a8dfb0cafabbe05fcfacda818a9bcd484493d23c8de",
                "static":st,"cases":cases,"case_count":len(cases),
                "original_cpu_execution":True,"allocator_controlled":True,
                "original_allocator_verified":False,"automatic_entry_verified":False,
                "original_formation_verified":False,"native_action_code":None,
                "official_closures":0,"npc_locked":True,
                "scope":"Original initializer instructions with an explicitly controlled allocator return; zero or poison-filled mapped fixture; unadmitted helpers stop execution. No invented battle records or actual allocator/formation claim."}

    if table_screen_only:
        from capstone import CS_AC_WRITE, CS_AC_READ
        from tools.pet_recovered25_wild_birth_preflight import sections as pe_sections
        from tools.pet_recovered25_native_follow_callers import raw_rel32_sites
        globals_seen = {33752080,33757840}
        entry_address=5339888
        base, pe_rows=pe_sections(raw)
        pe=struct.unpack_from("<I",raw,60)[0]
        ptr,count=struct.unpack_from("<II",raw,pe+12)
        strings=ptr+18*count
        data_symbols=[]
        i=0
        while i<count:
            p=ptr+18*i
            sym=raw[p:p+8]
            if sym[:4]==bytes(4):
                off=strings+struct.unpack_from("<I",sym,4)[0]
                sym=raw[off:raw.index(bytes(1),off)]
            value,section,typ,storage,aux=struct.unpack_from("<IhHBB",raw,p+8)
            if 0<section<=len(pe_rows):
                sec,rva,size,_,flags=pe_rows[section-1]
                addr=base+rva+value
                if addr in globals_seen and not flags&0x20000000:
                    data_symbols.append({"name":sym.rstrip(bytes(1)).decode("ascii","strict"),
                                         "address":addr,"section":sec,"storage":storage,"type":typ})
            i+=1+aux
        result=[]
        skipped=[]
        scanned=0
        for section, bounds in sorted(starts.items()):
            ordered=sorted(bounds)
            for lo,hi in zip(ordered,ordered[1:]):
                if not 0<hi-lo<=65536:
                    skipped.append({"start":lo,"end":hi,"reason":"size"})
                    continue
                try:
                    body=take(lo,hi-lo)
                except ValueError:
                    skipped.append({"start":lo,"end":hi,"reason":"raw section unavailable"})
                    continue
                global_prefilter=sorted(v for v in globals_seen if struct.pack("<I",v) in body)
                call_prefilter=raw_rel32_sites(body,lo,{entry_address})
                scanned+=1
                if not global_prefilter and not call_prefilter:
                    continue
                ins=list(cs.disasm(body,lo))
                refs=[]
                calls=[]
                for pos,op in enumerate(ins):
                    for o in op.operands:
                        if o.type==X86_OP_MEM and not o.mem.base and not o.mem.index and o.mem.disp in globals_seen:
                            refs.append({"address":o.mem.disp,"read":bool(o.access&CS_AC_READ),
                                         "write":bool(o.access&CS_AC_WRITE),"instruction":row(op),
                                         "preceding":[row(k) for k in ins[max(0,pos-8):pos]] if o.access&CS_AC_WRITE else []})
                    if (op.mnemonic in ("call","jmp") and op.operands and
                        op.operands[0].type==X86_OP_IMM and op.operands[0].imm==entry_address):
                        calls.append({"instruction":row(op),"preceding":[row(k) for k in ins[max(0,pos-12):pos]]})
                decoded_end=ins[-1].address+ins[-1].size if ins else lo
                result.append({"start":lo,"end":hi,"names":sorted(names[lo]),"sha256":sha256(body).hexdigest(),
                               "decoded_end":decoded_end,"global_prefilter":global_prefilter,
                               "call_prefilter":sorted(call_prefilter),"global_refs":refs,"entry_edges":calls})
        # The entry routine itself must corroborate the prior exact source.
        self_rows=[w for w in result if w["start"]==entry_address]
        if len(self_rows)!=1 or self_rows[0]["sha256"]!="01533fa55154aac781eca6c42283f14749e88342aa6177449ceb14c3bbe0086a":
            raise ValueError("entry lineage mismatch")
        if {r["address"] for r in self_rows[0]["global_refs"]}!=globals_seen:
            raise ValueError("entry global reference mismatch")
        return {"schema":"stoneage.pet.recovered25.native_battle_table_screen.r1",
                "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
                "data_symbols":data_symbols,"windows":result,"scanned_windows":scanned,
                "skipped_windows":skipped,"globals":sorted(globals_seen),"entry_address":entry_address,
                "prior_entry_sha256":"b0ba95f61ba50271086daeff35f0fb617469f85bf22e01548af3f9616a5f065c",
                "scope":"Bounded direct absolute global references and relative entry call candidates; linear decode and local operands only. Not exhaustive dataflow or initialized battle table.",
                "original_cpu_execution":False,"automatic_entry_verified":False,
                "original_formation_verified":False,"native_action_code":None,
                "official_closures":0,"npc_locked":True}

    if entry_screen_only:
        # Same exact preserved carrier and existing screen, not a later header
        # or the controlled placement fixture. Retain all decoded call edges.
        from hashlib import sha1
        screen_raw = (ROOT / "evidence/source-screen/recovered25-native-field23-source-screen.json").read_bytes()
        if sha1(b"blob %d" % len(screen_raw) + bytes([0]) + screen_raw).hexdigest() != "ede5793c7dc3e6171b222a2dc45c3406534687d5":
            raise ValueError("changed archived source screen")
        screen = json.loads(screen_raw)
        if (screen["archive_sha256"], screen["executable_sha256"]) != (capture.ARCHIVE_SHA, capture.EXE_SHA):
            raise ValueError("source carrier mismatch")
        targets = {"BATTLE_NewEntry", "BATTLE_PetDefaultEntry", "BATTLE_PetDefaultExit",
                   "BATTLE_PartyNewEntry", "BATTLE_RescueEntry", "BATTLE_getRidePet",
                   "BATTLE_PetIn", "BATTLE_PetOut"}
        result = {}
        for prior in screen["selected_windows"]:
            matching = targets.intersection(prior["names"])
            if not matching:
                continue
            name, = matching
            if name in result:
                raise ValueError("ambiguous entry window: " + name)
            lo = prior["start"]
            hi, body, ins = window(lo)
            digest = sha256(body).hexdigest()
            if (hi, digest) != (prior["end"], prior["window_sha256"]):
                raise ValueError("entry window changed: " + name)
            direct = []
            indirect = []
            offset_candidates = []
            for pos, i in enumerate(ins):
                if i.mnemonic in ("call", "jmp") and i.operands:
                    op = i.operands[0]
                    if op.type == X86_OP_IMM:
                        target = op.imm
                        # Internal jumps are not inter-function edges.
                        if i.mnemonic == "call" or not lo <= target < hi:
                            labels = sorted(names.get(target, ()))
                            edge = {"site": i.address, "kind": i.mnemonic,
                                    "target": target, "names": labels,
                                    "instruction_sha256": sha256(bytes(i.bytes)).hexdigest()}
                            if any(n.startswith(("CHAR_", "BATTLE_", "PET_")) for n in labels):
                                edge["preceding"] = [row(k) for k in ins[max(0,pos-12):pos]]
                                edge["following"] = [row(k) for k in ins[pos+1:pos+4]]
                            direct.append(edge)
                    else:
                        indirect.append(row(i))
                if any(o.type == X86_OP_MEM and o.mem.disp == 96 for o in i.operands):
                    # A displacement is not a verified character-record base.
                    offset_candidates.append(row(i))
            prior_edges = {(e["site"], e["target"], e["kind"]) for e in prior["edges"]}
            all_edges = {(e["site"], e["target"], e["kind"]) for e in direct}
            if not prior_edges <= all_edges:
                raise ValueError("lost previously decoded edge: " + name)
            result[name] = {"start":lo, "end":hi, "sha256":digest, "direct_edges":direct,
                            "indirect_transfers":indirect, "offset96_candidates":offset_candidates,
                            "prior_edges_retained":len(prior_edges)}
        if set(result) != targets:
            raise ValueError("missing entry windows")
        return {"schema":"stoneage.pet.recovered25.native_entry_chain_screen.r1",
                "archive_sha256":capture.ARCHIVE_SHA, "executable_sha256":capture.EXE_SHA,
                "windows":result, "prior_screen_blob":"ede5793c7dc3e6171b222a2dc45c3406534687d5",
                "source_field_name_verified":False, "automatic_entry_verified":False,
                "original_cpu_execution":False, "native_action_code":None,
                "official_closures":0, "npc_locked":True,
                "scope":"Same-carrier linear static call edges and displacement candidates; no reaching-definition, dynamic eligibility, execution or official deployment claim."}

    receiver, selector = static(KS_RECV), static(SELECTOR)
    assert any(e["site"] == KS_SITE and e["target"] == SELECTOR for e in receiver["calls"])
    windows = [(SELECTOR, selector["end"])]
    admitted_entries = {a for a,n in names.items() if n & ADMITTED}
    for a in sorted(admitted_entries):
        hi, _, _ = window(a)
        windows.append((a, hi))
    entry, ride, downstream = 5347328, 5439712, 5339888
    if entry_probe_only or entry_compose_only:
        for address, name, digest in (
            (entry, "BATTLE_PetDefaultEntry", "237aa43db888874efcc0d9ccbf62a08e8483cdd195ec8e4237e699b5b24a095c"),
            (ride, "BATTLE_getRidePet", "cc7911b03f1df73d950a7c4e8a303d986375a0d0f003013183c4624b4cd90013"),
        ):
            hi, body, _ = window(address)
            if name not in names[address] or sha256(body).hexdigest() != digest:
                raise ValueError("native probe window changed: " + name)
            windows.append((address, hi))
        if "BATTLE_NewEntry" not in names[downstream]:
            raise ValueError("wrong downstream boundary")
    if new_entry_probe_only or entry_record_only or entry_work_only:
        hi, body, ins = window(downstream)
        if ("BATTLE_NewEntry" not in names[downstream] or
                sha256(body).hexdigest() != "01533fa55154aac781eca6c42283f14749e88342aa6177449ceb14c3bbe0086a"):
            raise ValueError("downstream window changed")
        windows.append((downstream,hi))
        # Full local operand stream permits later review of arguments and
        # globals. No battle table allocation or initialization is invented.
        new_entry_static = static(downstream)
        new_entry_static["instructions"] = [row(i) for i in ins]
    if entry_flag_only:
        flag_address=4383248
        if "CHAR_setFlg" not in names[flag_address]:
            raise ValueError("flag helper symbol differs")
        hi,body,ins=window(flag_address)
        windows.append((flag_address,hi))
        admitted_entries.add(flag_address)
        flag_static=static(flag_address)
        flag_static["instructions"]=[row(i) for i in ins]
    if entry_status_only:
        status_address=5334944
        if "BATTLE_BadStatusAllClr" not in names[status_address]:
            raise ValueError("status helper symbol differs")
        if flag_static["sha256"]!="f4c55f925de72100ca1b2d9a70319a33d40d955e902b115ab17d6ddd4c2ef7b0":
            raise ValueError("accepted flag window differs")
        hi,body,ins=window(status_address)
        windows.append((status_address,hi))
        admitted_entries.add(status_address)
        status_static=static(status_address)
        status_static["instructions"]=[row(i) for i in ins]
    if entry_dirty_status_only:
        if status_static["sha256"]!="e46cc442c9db0571de73335747084ad8d92374d0d0c24fa05f08348b7dd11c55":
            raise ValueError("accepted status window differs")
        pointer_address=4384288
        if "CHAR_getCharPointer" not in names[pointer_address]:
            raise ValueError("pointer helper symbol differs")
        hi,body,ins=window(pointer_address)
        windows.append((pointer_address,hi))
        admitted_entries.add(pointer_address)
        pointer_static=static(pointer_address)
        pointer_static["instructions"]=[row(i) for i in ins]
        dirty_fields=(41,42,43,44,45,46,47,48,49,50,131,132,133,134,135,136,137,138,139,142,143,144,177,178,179,186,187,188,189)
    if entry_property_only:
        if pointer_static["sha256"]!="3d0d31f021210c79fc2eaeca425783cf571a2d5fdd595ae11a824268471182e6":
            raise ValueError("accepted pointer window differs")
        copy_address=4219552
        if "strcpysafe" not in names[copy_address]:
            raise ValueError("copy helper symbol differs")
        hi,body,ins=window(copy_address)
        windows.append((copy_address,hi))
        admitted_entries.add(copy_address)
        copy_static=static(copy_address)
        copy_static["instructions"]=[row(i) for i in ins]
        property_seed=b"PROPERTY_FIXTURE\x00"+b"\xa5"*15
        assert len(property_seed)==32
    if entry_property_copy_only:
        if copy_static["sha256"]!="26a37bb831fc264b76715e2bd4bf22818763bff39fc654d52c468b8185be866c":
            raise ValueError("accepted property helper differs")
        strlen_address, strcpy_address, functable_address=5615600,5615216,4387936
        for address,name in ((strlen_address,"strlen"),(strcpy_address,"strcpy"),
                             (functable_address,"CHAR_constructFunctable")):
            if name not in names[address]:
                raise ValueError("native dependency symbol differs: "+name)
        if not any(edge["site"]==4219587 and edge["target"]==strlen_address
                   for edge in copy_static["calls"]):
            raise ValueError("accepted length call absent")
        _,_,copy_ins=window(copy_address)
        if not any(i.address==4219714 and i.mnemonic=="jmp" and i.operands[0].type==X86_OP_IMM
                   and i.operands[0].imm==strcpy_address for i in copy_ins):
            raise ValueError("accepted copy tail absent")
        dependency_static={}
        for address in (strlen_address,strcpy_address,functable_address):
            hi,body,ins=window(address)
            dependency_static[str(address)]=static(address)
            dependency_static[str(address)]["instructions"]=[row(i) for i in ins]
            if address!=functable_address:
                windows.append((address,hi))
                admitted_entries.add(address)
    if entry_property_compat_only:
        # Explicit synthetic ABI adapters for the single verified empty-source
        # call, not recovered CRT implementations. Original IAT thunks execute.
        length_iat, copy_iat=33760148,33760140
        adapter_base=0x2d000000
        adapter_code={adapter_base:bytes.fromhex("31c0c3"),
                      adapter_base+16:bytes.fromhex("8b442404c60000c3")}
        for address,iat,digest in ((strlen_address,length_iat,"0a55c8a07bdc5e5548b712e81926a95f043efb5d81d3e0ce13b0c656645396a9"),
                                   (strcpy_address,copy_iat,"c5f0fa829f83718389a6719d57b84da3b9ee17a4e3168a5ecf59b18f8241eea9")):
            d=dependency_static[str(address)]
            if d["sha256"]!=digest or take(address,6)!=b"\xff\x25"+struct.pack("<I",iat):
                raise ValueError("accepted import thunk differs")
        for address,code in adapter_code.items():
            windows.append((address,address+len(code)))
    if entry_functable_only:
        lookup_address=4290544
        table_static=dependency_static[str(functable_address)]
        if table_static["sha256"]!="a58f45c04cbc2e4e1047f4aa99cec11bce09305f0603ddbbb014b653f68419b0":
            raise ValueError("accepted function-table window differs")
        if "getFunctionPointerFromName" not in names[lookup_address] or not any(
                e["target"]==lookup_address and e["return_site"]==4388061 for e in table_static["calls"]):
            raise ValueError("lookup dependency differs")
        for addr in (functable_address,lookup_address):
            hi,body,ins=window(addr)
            windows.append((addr,hi))
            admitted_entries.add(addr)
        lookup_static=static(lookup_address)
        lookup_static["instructions"]=[row(i) for i in window(lookup_address)[2]]
        # Sentinels are inert fixture data, never invoked as function pointers.
        table_seed=[0x13570000+i for i in range(19)]
    if entry_tail_only:
        if new_entry_static["sha256"]!="01533fa55154aac781eca6c42283f14749e88342aa6177449ceb14c3bbe0086a":
            raise ValueError("accepted original entry differs")
        tail_expected={5341101:(8,0),5341136:(191,0),5341174:(192,-1)}
        if not set(tail_expected)<= {e["return_site"] for e in new_entry_static["calls"]
                                     if "CHAR_setWorkInt" in e["names"]}:
            raise ValueError("entry tail calls differ")
        connection_address=4235280
        if "CONNECT_SetBattleRecvTime" not in names[connection_address]:
            raise ValueError("connection dependency differs")
        connection_static=static(connection_address)
        connection_static["instructions"]=[row(i) for i in window(connection_address)[2]]
    if entry_compose_only:
        caller_static=static(entry)
        caller_static["instructions"]=[row(i) for i in window(entry)[2]]
        if caller_static["sha256"]!="237aa43db888874efcc0d9ccbf62a08e8483cdd195ec8e4237e699b5b24a095c":
            raise ValueError("accepted default entry differs")
        if not any(e["target"]==downstream and e["return_site"]==5347537 for e in caller_static["calls"]):
            raise ValueError("default entry downstream call differs")
        if not any("CHAR_setInt" in e["names"] and e["return_site"]==5347447 for e in caller_static["calls"]):
            raise ValueError("default selection clear call differs")
    stride, work = capture.CHAR_STRIDE, capture.WORK_OFFSET
    owner = POOL + OWNER*stride
    pet = POOL + PET*stride
    pool_bytes = 4*stride

    assert selector["positive_ebp_refs"] == [8, 12], "selector ABI not two arguments"

    def trial(slot, seed, owned, battle, *, probe=None, field10=1, owner54=1, ride_slot=-1, other_slot=None, new_args=None, pet54=0, record_fixture=None, compose_flag8=False):
        cpu = Uc(UC_ARCH_X86, UC_MODE_32)
        map_image(cpu, raw)
        cpu.mem_map(POOL, (pool_bytes+4095)&~4095)
        cpu.mem_map(STACK, 0x10000)

        def put(a,*v):
            cpu.mem_write(a,struct.pack(f"<{len(v)}i",*v))

        def get(a,n=1):
            return struct.unpack(f"<{n}i",cpu.mem_read(a,4*n))

        if entry_property_compat_only:
            original_iat={"strlen":get(length_iat)[0],"strcpy":get(copy_iat)[0]}
            if original_iat["strlen"]!=29566872:
                raise ValueError("original length import target differs")
            cpu.mem_map(adapter_base,4096)
            for addr,code in adapter_code.items():
                cpu.mem_write(addr,code)
            cpu.mem_protect(adapter_base,4096,5)
            put(length_iat,adapter_base)
            put(copy_iat,adapter_base+16)
        # Explicit isolated owner/pet fixture, not a native character grant.
        put(0x5AB500,4)
        put(0x6C63F0,POOL)
        put(owner,1)
        put(pet,1)
        put(pet+4,1)
        put(owner+work,battle)
        put(owner+4+FIELD*4,seed)
        put(owner+ROSTER,*[PET if owned and i==slot else -1 for i in range(5)])
        if probe is not None:
            put(owner+4+54*4,owner54)
            put(owner+4+87*4,ride_slot)
            put(pet+4+10*4,field10)
            if other_slot is not None:
                if other_slot == slot:
                    raise ValueError("fixture slots overlap")
                other = POOL + 3*stride
                put(other,1)
                put(other+4,1)
                put(other+4+10*4,field10)
                put(owner+ROSTER+other_slot*4,3)
        if record_fixture is not None:
            # Byte-exact template independently checked against #815 original
            # CreateBattle result; the later side/slot perturbations are fixtures.
            table=0x2C000000
            cpu.mem_map(table,4096)
            record=bytearray(1096)
            for off,val in ((0,1),(4,0),(8,1)):
                struct.pack_into("<i",record,off,val)
            for side in range(2):
                for i in range(10):
                    for delta in (0,4,24,28,32):
                        struct.pack_into("<i",record,172+side*372+i*36+delta,-1)
            for off in (920,1000):
                for i in range(20):
                    struct.pack_into("<i",record,off+i*4,-1)
            if sha256(record).hexdigest()!="ff13746a575a0401bc7cc4eacec804ddcbd0ea6852f9b1a50ff3a124cda439f9":
                raise ValueError("record template differs from accepted original")
            side_state, occupied, active, owner_work83=record_fixture
            for side,kind in enumerate(side_state):
                struct.pack_into("<i",record,160+372*side,kind)
            for side,i in occupied:
                # Explicit occupancy discriminator only; not a complete actor.
                struct.pack_into("<i",record,172+372*side+36*i,3)
            struct.pack_into("<i",record,0,active)
            put(pet+work+83*4,owner_work83)
            put(33752080,1)
            put(33757840,table)
            cpu.mem_write(table,bytes(record)+bytes([165])*(4096-1096))
            record_before=bytes(cpu.mem_read(table,4096))
            record_writes=[]
        sp = STACK+0xD000
        put(sp,STOP,OWNER,slot,-1,-1,-1)
        if probe == "new-entry":
            put(pet+4+54*4,pet54)
            if entry_compose_only:
                put(sp,STOP,OWNER,new_args[1],new_args[2],-1,-1)
            else:
                put(sp,STOP,*new_args,-1,-1)
        if probe == "entry":
            # The two trailing arguments are explicit sentinels; their original
            # meanings and formation mapping are not asserted by this probe.
            put(sp,STOP,OWNER,41,42,-1,-1)
        cpu.reg_write(UC_X86_REG_ESP,sp)
        cpu.reg_write(UC_X86_REG_EFLAGS,2)
        accesses, writes, boundary = [], [], []
        if entry_dirty_status_only:
            for field in dirty_fields:
                put(pet+work+4*field,1000+field)
            cpu.mem_write(pet+1213,b"\x80" if entry_compose_only and not compose_flag8 else b"\x81")
        if entry_property_only:
            cpu.mem_write(pet+8020,property_seed)
        if entry_functable_only:
            put(pet+9304,*table_seed)
        before = bytes(cpu.mem_read(POOL,pool_bytes))

        external_reads, seen_reads = [], set()
        active_setter = None
        work_calls = []
        flag_calls, flag_writes = [], []
        active_flag = None
        active_status = False
        status_calls, status_returns = [], []
        pointer_calls, pointer_returns = [], []
        copy_calls, copy_returns, copy_writes = [], [], []
        active_copy=False
        length_calls,length_returns,tail_calls=[],[],[]
        compat_calls=[]
        table_calls,table_returns,lookup_calls,lookup_returns,table_writes=[],[],[],[],[]
        active_table=False
        downstream_calls,downstream_returns,owner_clear_calls=[],[],[]
        active_downstream=False
        def dispatch(machine,address,size,_):
            nonlocal active_setter, active_flag, active_status, active_copy, active_table, active_downstream
            if entry_compose_only and active_downstream and address==5347537:
                active_downstream=False
                downstream_returns.append({"site":address,"eax":struct.unpack("<i",struct.pack("<I",machine.reg_read(UC_X86_REG_EAX)))[0]})
            if entry_functable_only and active_table and address==4388061:
                value=machine.reg_read(UC_X86_REG_EAX)
                if len(lookup_calls)!=len(lookup_returns)+1 or value!=0:
                    boundary.append({"kind":"unadmitted_lookup_result","address":address,"value":value})
                    machine.emu_stop()
                    return
                lookup_returns.append({"site":address,"value":value})
            if entry_functable_only and active_table and address==5335633:
                active_table=False
                if len(table_writes)!=19 or get(pet+9304,19)!=(0,)*19:
                    boundary.append({"kind":"incomplete_function_table_return","address":address})
                    machine.emu_stop()
                    return
                table_returns.append({"site":address,"slots":19})
            if entry_property_copy_only and active_copy and address==4219592 and length_calls:
                n=machine.reg_read(UC_X86_REG_EAX)
                if n!=0 or length_returns:
                    boundary.append({"kind":"unexpected_length_return","address":address,"value":n})
                    machine.emu_stop()
                    return
                length_returns.append({"site":address,"value":n})
            if entry_property_only and active_copy and address==5335625:
                active_copy=False
                after=bytes(machine.mem_read(pet+8020,32))
                if after[0]!=0:
                    boundary.append({"kind":"copy_return_without_clear","address":address})
                    machine.emu_stop()
                    return
                copy_returns.append({"site":address,"property_hex":after.hex()})
            if entry_dirty_status_only and active_status and address == 5335585 and pointer_calls:
                value=machine.reg_read(UC_X86_REG_EAX)
                if value!=pet:
                    boundary.append({"kind":"unexpected_pointer_return","address":address,"value":value})
                    machine.emu_stop()
                    return
                pointer_returns.append({"site":address,"value":value})
            if entry_status_only and active_status and address == 5341061:
                active_status=False
                status_returns.append({"site":address,"work_writes":len(writes),"flag_writes":len(flag_writes)})
                if entry_functable_only and not entry_tail_only:
                    boundary.append({"kind":"verified_status_return_stop","address":address})
                    machine.emu_stop()
                    return
            if entry_flag_only and active_flag is not None and address == active_flag["return_site"]:
                active_flag = None
            if entry_work_only and active_setter is not None and address == active_setter["return_site"]:
                active_setter = None
            if address == STOP:
                machine.emu_stop()
                return
            if probe == "entry" and address == downstream:
                ret,*args=get(machine.reg_read(UC_X86_REG_ESP),4)
                boundary.append({"kind":"downstream_entry_not_executed","address":address,
                                 "return_site":ret,"stack_args":args})
                machine.emu_stop()
                return
            if entry_compose_only and address==downstream:
                ret,*args=get(machine.reg_read(UC_X86_REG_ESP),4)
                if (ret!=5347537 or args!=list(new_args) or args[0]!=PET
                        or active_downstream or downstream_calls or not owned or field10<=0 or compose_flag8):
                    boundary.append({"kind":"unadmitted_default_entry_arguments","address":address,
                                     "return_site":ret,"stack_args":args})
                    machine.emu_stop()
                    return
                active_downstream=True
                downstream_calls.append({"return_site":ret,"args":args})
            if entry_compose_only and "CHAR_setInt" in names.get(address, ()):
                ret,*args=get(machine.reg_read(UC_X86_REG_ESP),6)
                if (ret!=5347447 or args[2:5]!=[OWNER,23,-1] or active_setter is not None
                        or active_downstream or owner_clear_calls):
                    boundary.append({"kind":"unadmitted_default_clear_arguments","address":address,
                                     "return_site":ret,"stack_args":args})
                    machine.emu_stop()
                    return
                active_setter={"return_site":ret,"actor":OWNER,"field":23,"value":-1,"offset":96}
                owner_clear_calls.append(dict(active_setter))
            elif entry_work_only and probe == "new-entry" and "CHAR_setWorkInt" in names.get(address, ()):
                ret,*args=get(machine.reg_read(UC_X86_REG_ESP),6)
                direct_sites={edge["return_site"] for edge in new_entry_static["calls"]
                              if edge["target"]==address}
                if entry_status_only and active_status:
                    direct_sites={edge["return_site"] for edge in status_static["calls"] if edge["target"]==address}
                actor,field,value=args[2:5]
                if entry_tail_only and ret in tail_expected:
                    if (not status_returns or active_status or (field,value)!=tail_expected[ret]
                            or sum(c["return_site"]==ret for c in work_calls)):
                        boundary.append({"kind":"unadmitted_entry_tail_arguments","address":address,
                                         "return_site":ret,"stack_args":args})
                        machine.emu_stop()
                        return
                if (active_setter is not None or ret not in direct_sites or actor != PET
                        or not 0 <= field < (stride-work)//4):
                    boundary.append({"kind":"unadmitted_work_setter_arguments","address":address,
                                     "return_site":ret,"stack_args":args})
                    machine.emu_stop()
                    return
                active_setter={"return_site":ret,"actor":actor,"field":field,"value":value,
                               "offset":work+field*4}
                work_calls.append(dict(active_setter))
            elif entry_functable_only and address==functable_address:
                ret,actor=get(machine.reg_read(UC_X86_REG_ESP),2)
                if (not active_status or active_table or table_calls or not copy_returns
                        or ret!=5335633 or actor!=PET):
                    boundary.append({"kind":"unadmitted_table_arguments","address":address,
                                     "return_site":ret,"actor":actor})
                    machine.emu_stop()
                    return
                active_table=True
                table_calls.append({"return_site":ret,"actor":actor})
            elif entry_functable_only and address==lookup_address:
                ret,source=get(machine.reg_read(UC_X86_REG_ESP),2)
                slot=len(lookup_calls)
                if (not active_table or ret!=4388061 or not 0<=slot<19
                        or len(table_writes)!=slot or len(lookup_returns)!=slot
                        or source!=pet+7444+32*slot or bytes(machine.mem_read(source,1))!=b"\x00"):
                    boundary.append({"kind":"unadmitted_lookup_arguments","address":address,
                                     "return_site":ret,"source":source,"slot":slot})
                    machine.emu_stop()
                    return
                lookup_calls.append({"return_site":ret,"slot":slot,"source_offset":source-pet})
            elif entry_property_compat_only and address in adapter_code:
                sp=machine.reg_read(UC_X86_REG_ESP)
                if address==adapter_base:
                    ret,source=get(sp,2)
                    valid=(active_copy and active_status and ret==4219592 and source==5926929
                           and len(length_calls)==1 and not compat_calls
                           and bytes(machine.mem_read(source,1))==b"\x00")
                    kind="strlen_empty"
                else:
                    ret,dest,source=get(sp,3)
                    valid=(active_copy and active_status and ret==5335625 and dest==pet+8020
                           and source==5926929 and len(tail_calls)==1 and len(compat_calls)==1
                           and len(length_returns)==1 and bytes(machine.mem_read(source,1))==b"\x00")
                    kind="strcpy_empty"
                if not valid:
                    boundary.append({"kind":"unadmitted_compat_call","address":address})
                    machine.emu_stop()
                    return
                compat_calls.append(kind)
            elif entry_property_copy_only and address==strlen_address:
                ret,source=get(machine.reg_read(UC_X86_REG_ESP),2)
                if (not active_copy or not active_status or ret!=4219592 or source!=5926929
                        or length_calls or bytes(machine.mem_read(source,1))!=b"\x00"):
                    boundary.append({"kind":"unadmitted_length_arguments","address":address,
                                     "return_site":ret,"source":source})
                    machine.emu_stop()
                    return
                length_calls.append({"return_site":ret,"source":source})
            elif entry_property_copy_only and address==strcpy_address:
                ret,dest,source=get(machine.reg_read(UC_X86_REG_ESP),3)
                if (not active_copy or not active_status or ret!=5335625 or dest!=pet+8020
                        or source!=5926929 or not length_returns or tail_calls
                        or bytes(machine.mem_read(source,1))!=b"\x00"):
                    boundary.append({"kind":"unadmitted_tail_arguments","address":address,
                                     "return_site":ret,"dest":dest,"source":source})
                    machine.emu_stop()
                    return
                tail_calls.append({"return_site":ret,"actor":PET,"offset":8020,"source":source})
            elif entry_property_only and active_status and address==copy_address:
                ret,dest,capacity,source=get(machine.reg_read(UC_X86_REG_ESP),4)
                if (ret!=5335625 or dest!=pet+8020 or capacity!=32 or source!=5926929
                        or bytes(machine.mem_read(source,1))!=b"\x00" or copy_calls):
                    boundary.append({"kind":"unadmitted_copy_arguments","address":address,
                                     "return_site":ret,"dest":dest,"capacity":capacity,"source":source})
                    machine.emu_stop()
                    return
                active_copy=True
                copy_calls.append({"return_site":ret,"actor":PET,"offset":8020,"capacity":capacity,
                                   "source":source,"source_first_byte":0})
            elif entry_dirty_status_only and active_status and address == pointer_address:
                ret,actor=get(machine.reg_read(UC_X86_REG_ESP),2)
                if ret!=5335585 or actor!=PET or pointer_calls:
                    boundary.append({"kind":"unadmitted_pointer_arguments","address":address,"return_site":ret,"actor":actor})
                    machine.emu_stop()
                    return
                pointer_calls.append({"return_site":ret,"actor":actor})
            elif entry_status_only and probe == "new-entry" and address == status_address and not status_calls:
                ret,actor=get(machine.reg_read(UC_X86_REG_ESP),2)
                if ret!=5341061 or actor!=PET or active_setter is not None or active_flag is not None:
                    boundary.append({"kind":"unadmitted_status_arguments","address":address,"return_site":ret,"actor":actor})
                    machine.emu_stop()
                    return
                active_status=True
                status_calls.append({"return_site":ret,"actor":actor})
            elif entry_status_only and probe == "new-entry" and address == flag_address and active_status:
                ret,*args=get(machine.reg_read(UC_X86_REG_ESP),6)
                actor,field,value=args[2:5]
                direct_sites={edge["return_site"] for edge in status_static["calls"] if edge["target"]==address}
                if (ret not in direct_sites or actor!=PET or not 0<=field<32 or value not in (0,1)
                        or active_setter is not None or active_flag is not None):
                    boundary.append({"kind":"unadmitted_status_flag_arguments","address":address,"return_site":ret,"stack_args":args})
                    machine.emu_stop()
                    return
                active_flag={"return_site":ret,"actor":actor,"field":field,"value":value}
                flag_calls.append(dict(active_flag))
            elif entry_flag_only and probe == "new-entry" and address == flag_address and not flag_calls:
                ret,*args=get(machine.reg_read(UC_X86_REG_ESP),6)
                if ret!=5341053 or args[2:5]!=[PET,1,1] or active_setter is not None or active_flag is not None:
                    boundary.append({"kind":"unadmitted_flag_arguments","address":address,"return_site":ret,"stack_args":args})
                    machine.emu_stop()
                    return
                active_flag={"return_site":ret,"actor":PET,"field":1,"value":1}
                flag_calls.append(dict(active_flag))
            elif probe == "new-entry" and any(n in names.get(address, ()) for n in
                    ("CHAR_setWorkInt", "CHAR_setInt", "CHAR_setFlg", "BATTLE_BadStatusAllClr")):
                ret,*args=get(machine.reg_read(UC_X86_REG_ESP),6)
                boundary.append({"kind":"state_change_helper_not_executed","address":address,
                                 "names":sorted(names[address]),"return_site":ret,"stack_args":args})
                machine.emu_stop()
                return
            if address in admitted_entries:
                cur=machine.reg_read(UC_X86_REG_ESP)
                ret,*args=get(cur,6)
                accesses.append({"target":address,"names":sorted(names[address]),
                                 "return_site":ret,"stack_args":args})
            if not any(lo <= address and address+size <= hi for lo,hi in windows):
                boundary.append({"kind":"unadmitted_code","address":address,
                    "names":sorted(names[address]),"return_site":get(machine.reg_read(UC_X86_REG_ESP))[0]})
                machine.emu_stop()

        def write(machine,access,address,size,value,_):
            if record_fixture is not None and table<=address and address+size<=table+1096:
                if entry_compose_only and not active_downstream:
                    raise RuntimeError("record write outside delegated entry")
                record_writes.append({"offset":address-table,"size":size,"site":machine.reg_read(UC_X86_REG_EIP),
                                      "before":int.from_bytes(machine.mem_read(address,size),"little"),
                                      "value":value&((1<<(8*size))-1)})
                return
            if entry_functable_only and active_table and POOL <= address and address+size <= POOL+pool_bytes:
                slot=len(table_writes)
                if (not 0<=slot<19 or address!=pet+9304+4*slot or size!=4 or value!=0
                        or len(lookup_returns)!=slot+1 or machine.reg_read(UC_X86_REG_EIP)!=4388068
                        or get(address)[0]!=table_seed[slot]):
                    boundary.append({"kind":"unadmitted_table_write","address":address,"size":size,"value":value})
                    raise RuntimeError("function table write boundary")
                table_writes.append({"actor":PET,"offset":address-pet,"size":4,"site":4388068,
                                     "before":get(address)[0],"value":0})
                return
            if entry_property_only and active_copy and POOL <= address and address+size <= POOL+pool_bytes:
                if not pet+8020<=address<address+size<=pet+8052 or value!=0:
                    boundary.append({"kind":"unadmitted_copy_write","address":address,"size":size,"value":value})
                    raise RuntimeError("property write boundary")
                copy_writes.append({"actor":PET,"offset":address-pet,"size":size,"site":machine.reg_read(UC_X86_REG_EIP),
                                    "before":int.from_bytes(machine.mem_read(address,size),"little"),"value":0})
                return
            if POOL <= address and address+size <= POOL+pool_bytes:
                actor, offset=divmod(address-POOL,stride)
                if entry_flag_only and active_flag is not None:
                    old=int.from_bytes(machine.mem_read(address,size),"little")
                    val=value&((1<<(8*size))-1)
                    delta=old^val
                    if entry_status_only:
                        field=active_flag["field"]
                        bit=1<<(field%8)
                        expected=(old|bit) if active_flag["value"] else (old&~bit)
                        allowed=(actor==PET and size==1 and offset==1212+field//8 and val==expected
                                 and len(flag_writes)<len(flag_calls))
                    else:
                        allowed=(actor==PET and size in (1,2,4) and offset+size<=stride and not flag_writes
                                 and (not delta or (not delta&(delta-1) and bool(val&delta))))
                    if not allowed:
                        boundary.append({"kind":"unadmitted_flag_write","address":address,"size":size,"before":old,"value":val})
                        raise RuntimeError("flag setter write boundary")
                    flag_writes.append({"actor":actor,"offset":offset,"size":size,"site":machine.reg_read(UC_X86_REG_EIP),"before":old,"value":val})
                    return
                if (actor in (OWNER,PET) or (probe is not None and actor==3)) and size==4:
                    signed=struct.unpack("<i",struct.pack("<I",value&0xffffffff))[0]
                    if entry_work_only and (active_setter is None or
                            (actor,offset,signed)!=(active_setter["actor"],active_setter["offset"],active_setter["value"])):
                        boundary.append({"kind":"unadmitted_character_write","address":address,"size":size})
                        raise RuntimeError("work setter write boundary")
                    writes.append([actor,offset,get(address)[0],signed])
                    return
            if STACK <= address and address+size <= STACK+0x10000:
                return
            boundary.append({"kind":"unadmitted_write","address":address,"size":size})
            raise RuntimeError("fixture write boundary")

        cpu.hook_add(UC_HOOK_CODE,dispatch)
        cpu.hook_add(UC_HOOK_MEM_WRITE,write)
        if probe == "new-entry":
            from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_INVALID
            def read(machine,access,address,size,value,_):
                if (POOL <= address and address+size <= POOL+pool_bytes) or (STACK <= address and address+size <= STACK+0x10000):
                    return
                key=(machine.reg_read(UC_X86_REG_EIP),address,size)
                if key not in seen_reads:
                    seen_reads.add(key)
                    if len(external_reads)<128:
                        external_reads.append(list(key))
            def invalid(machine,access,address,size,value,_):
                boundary.append({"kind":"unmapped_dependency","address":address,"size":size,
                                 "access":access,"eip":machine.reg_read(UC_X86_REG_EIP)})
                return False
            cpu.hook_add(UC_HOOK_MEM_READ,read)
            cpu.hook_add(UC_HOOK_MEM_INVALID,invalid)
        error=None
        try:
            cpu.emu_start(entry if entry_compose_only else downstream if probe == 'new-entry' else entry if probe == 'entry' else ride if probe == 'ride' else SELECTOR,STOP,count=20000)
        except Exception as exc:
            error=type(exc).__name__+": "+str(exc)
        eip=cpu.reg_read(UC_X86_REG_EIP)
        returned=eip==STOP and not boundary and error is None
        field23=[a for a in accesses if set(a["names"]) & ACCESSORS and
                 a["stack_args"][2]==OWNER and a["stack_args"][3]==FIELD]
        result = {"slot":slot,"seed":seed,"owned":owned,"battle_work0":battle,"returned":returned,
                "eax":struct.unpack("<i",struct.pack("<I",cpu.reg_read(UC_X86_REG_EAX)))[0],
                "eip":eip,"error":error,"boundary":boundary,"field23_accessor_calls":field23,
                "admitted_calls":accesses,"writes":writes,
                "owner_field23_after":get(owner+4+FIELD*4)[0],
                "owner_roster":list(get(owner+ROSTER,5)),
                "pool_changed":before!=bytes(cpu.mem_read(POOL,pool_bytes))}
        if probe == "new-entry":
            result.update(args=list(new_args),pet54=pet54,external_reads=external_reads,
                          external_read_unique_count=len(seen_reads))
        if entry_work_only:
            pool_after=bytes(cpu.mem_read(POOL,pool_bytes))
            expected=bytearray(before)
            for actor,offset,old,value in writes:
                pos=actor*stride+offset
                if struct.unpack_from("<i",expected,pos)[0]!=old:
                    raise ValueError("character write before value mismatch")
                struct.pack_into("<i",expected,pos,value)
            if entry_flag_only:
                for change in flag_writes:
                    pos=change["actor"]*stride+change["offset"]
                    size=change["size"]
                    if int.from_bytes(expected[pos:pos+size],"little")!=change["before"]:
                        raise ValueError("flag write before value mismatch")
                    expected[pos:pos+size]=change["value"].to_bytes(size,"little")
                result.update(flag_setter_calls=flag_calls,flag_writes=flag_writes)
            if entry_status_only:
                result.update(status_calls=status_calls,status_returns=status_returns)
            if entry_dirty_status_only:
                result.update(pointer_calls=pointer_calls,pointer_returns=pointer_returns,
                              dirty_work_after={str(f):get(pet+work+4*f)[0] for f in dirty_fields},
                              dirty_flag_after=int.from_bytes(cpu.mem_read(pet+1213,1),"little"))
            if entry_property_only:
                for change in copy_writes:
                    pos=change["actor"]*stride+change["offset"]
                    size=change["size"]
                    if int.from_bytes(expected[pos:pos+size],"little")!=change["before"]:
                        raise ValueError("property before value mismatch")
                    expected[pos:pos+size]=change["value"].to_bytes(size,"little")
                result.update(copy_calls=copy_calls,copy_returns=copy_returns,copy_writes=copy_writes,
                              property_after_hex=bytes(cpu.mem_read(pet+8020,32)).hex())
            if entry_property_copy_only:
                result.update(length_calls=length_calls,length_returns=length_returns,
                              tail_calls=tail_calls)
            if entry_property_compat_only:
                if get(length_iat)[0]!=adapter_base or get(copy_iat)[0]!=adapter_base+16:
                    raise ValueError("compat IAT changed")
                result.update(compat_calls=compat_calls,original_iat=original_iat)
            if entry_functable_only:
                for change in table_writes:
                    pos=change["actor"]*stride+change["offset"]
                    size=change["size"]
                    if int.from_bytes(expected[pos:pos+size],"little")!=change["before"]:
                        raise ValueError("function table before value mismatch")
                    expected[pos:pos+size]=change["value"].to_bytes(size,"little")
                result.update(table_calls=table_calls,table_returns=table_returns,
                              lookup_calls=lookup_calls,lookup_returns=lookup_returns,
                              table_writes=table_writes,table_after=list(get(pet+9304,19)))
            if entry_compose_only:
                result.update(downstream_calls=downstream_calls,downstream_returns=downstream_returns,
                              owner_clear_calls=owner_clear_calls,field10=field10,compose_flag8=compose_flag8,
                              ride_slot=ride_slot,other_slot=other_slot)
            if expected!=pool_after:
                raise ValueError("character write replay mismatch")
            result.update(work_setter_calls=work_calls,pool_before_sha256=sha256(before).hexdigest(),
                          pool_after_sha256=sha256(pool_after).hexdigest(),pool_write_replay_verified=True)
        if record_fixture is not None:
            after=bytes(cpu.mem_read(table,4096))
            if after[1096:]!=record_before[1096:]:
                raise ValueError("guard changed")
            slots_before=[[struct.unpack_from("<i",record_before,172+372*side+36*i)[0] for i in range(10)] for side in range(2)]
            slots_after=[[struct.unpack_from("<i",after,172+372*side+36*i)[0] for i in range(10)] for side in range(2)]
            result.update(record_fixture=record_fixture,record_writes=record_writes,
                          record_before_sha256=sha256(record_before[:1096]).hexdigest(),
                          record_after_sha256=sha256(after[:1096]).hexdigest(),
                          slots_before=slots_before,slots_after=slots_after,guard_unchanged=True)
        return result

    if entry_compose_only:
        probes={}
        def composed(key,slot,side,state=1,*,occupied=(),owned=True,field10=1,flag8=False,
                     baseline=None,control=None,ride_slot=-1,other_slot=None):
            states=[0,0]
            states[side]=state
            c=trial(slot,slot,owned,0,probe="new-entry",new_args=(PET,0,side),
                    pet54=2,record_fixture=(states,list(occupied),1,0),
                    field10=field10,compose_flag8=flag8,ride_slot=ride_slot,other_slot=other_slot)
            c.update(baseline_key=baseline,control_key=control)
            probes[key]=c
        for slot in range(5):
            for side in (0,1):
                composed(f"success:{slot}:{side}",slot,side,baseline=f"kind:2:side:{side}:state:1")
                composed(f"reject-state:{slot}:{side}",slot,side,0,baseline=f"kind:2:side:{side}:state:0")
                composed(f"reject-full:{slot}:{side}",slot,side,occupied=[(side,i) for i in range(10)],
                         baseline=f"occupied:2:{side}:10")
                composed(f"flag8:{slot}:{side}",slot,side,flag8=True)
            for value in (-1,0):
                composed(f"unusable:{slot}:{value}",slot,0,field10=value,control=f"entry:{slot}:field10:{value}")
            composed(f"missing:{slot}",slot,0,owned=False,control=f"entry:missing:{slot}")
        composed("clear",-1,0,owned=False,control="entry:clear")
        composed("distinct-ride",4,0,ride_slot=0,other_slot=0,baseline="kind:2:side:0:state:1")
        return {"schema":"stoneage.pet.recovered25.default_entry_composition.r1",
                "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
                "prior_tail_sha256":"818d2392e82fcebc8db0807026bd24c9991327a539672d1b6fdc50126a5e9579",
                "cases":probes,"case_count":len(probes),"caller_static":caller_static,
                "table_seed":table_seed,"table_offset":9304,"property_seed_hex":property_seed.hex(),
                "property_offset":8020,"work_offset":work,"stride":stride,
                "automatic_entry_verified":False,"original_formation_verified":False,
                "original_crt_executed":False,"official_closures":0,"npc_locked":True,
                "scope":"Original BATTLE_PetDefaultEntry on isolated owner roster and battle record, delegated original NewEntry, explicit empty-string CRT compatibility. Controls distinguish absent/unusable and flag8 pets. No claim of full battle-start orchestration or live deployment."}
    if entry_record_only or entry_work_only:
        probes={}
        def test(key,kind,side,states,occupied=(),active=1,actor=2,battle_arg=0,work83=0):
            probes[key]=trial(0,0,True,0,probe="new-entry",new_args=(actor,battle_arg,side),
                              pet54=kind,record_fixture=(states,list(occupied),active,work83))
        for kind in (1,2,3):
            for side in (0,1):
                for state in (0,1):
                    states=[0,0];states[side]=state
                    test(f"kind:{kind}:side:{side}:state:{state}",kind,side,states)
        for side in (0,1):
            for count in (1,5,9,10):
                for kind in (2,3):
                    states=[0,0];states[side]=1 if kind==2 else 0
                    test(f"occupied:{kind}:{side}:{count}",kind,side,states,[(side,i) for i in range(count)])
        test("inactive",3,0,[0,0],active=0)
        test("invalid-actor",3,0,[0,0],actor=4)
        test("invalid-battle",3,0,[0,0],battle_arg=1)
        test("invalid-side",3,2,[0,0])
        if entry_tail_only:
            return {"schema":"stoneage.pet.recovered25.entry_tail.r1",
                    "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
                    "prior_table_sha256":"74bba042da7bde90fc184cd72fa2f14f1b8ef0122dddfab9cb997c0cef1cdfb0",
                    "cases":probes,"case_count":len(probes),"entry_static_sha256":new_entry_static["sha256"],
                    "connection_static":connection_static,"tail_expected":tail_expected,
                    "table_seed":table_seed,"table_offset":9304,"property_seed_hex":property_seed.hex(),
                    "property_offset":8020,"work_offset":work,"stride":stride,
                    "automatic_entry_verified":False,"original_formation_verified":False,
                    "original_crt_executed":False,"official_closures":0,"npc_locked":True,
                    "scope":"Continue original NewEntry after accepted status return with three exact tail work setters; preserve explicit CRT compatibility. Connection helper statically screened only. A zero return is bounded isolated NewEntry completion, not automatic participation."}
        if entry_functable_only:
            return {"schema":"stoneage.pet.recovered25.entry_functable.r1",
                    "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
                    "prior_compat_sha256":"b7df0017c5f92795aab3e78688ccac0ee98a01561d41dfb3edc39b4bbe801700",
                    "cases":probes,"case_count":len(probes),"lookup_static":lookup_static,
                    "table_static_sha256":table_static["sha256"],"table_seed":table_seed,
                    "table_offset":9304,"property_seed_hex":property_seed.hex(),"property_offset":8020,
                    "work_offset":work,"stride":stride,"automatic_entry_verified":False,
                    "original_formation_verified":False,"original_crt_executed":False,
                    "official_closures":0,"npc_locked":True,
                    "scope":"Original table construction and name lookup on empty-name fixture after explicit CRT compatibility; only zero lookup returns and ordered actor-local writes admitted. Stop on unknown dependency or first enclosing status return. No nonempty callback or full entry claim."}
        if entry_property_compat_only:
            return {"schema":"stoneage.pet.recovered25.entry_property_compat.r1",
                    "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
                    "native_import_failure_sha256":"ce17257bd6fc43b58d61482ce8fc81a81fc5b08f1c7578eab7b0ff139bd1976f",
                    "cases":probes,"case_count":len(probes),"dependency_static":dependency_static,
                    "property_seed_hex":property_seed.hex(),"property_offset":8020,
                    "adapter_code_hex":{str(a):b.hex() for a,b in adapter_code.items()},
                    "work_offset":work,"stride":stride,"automatic_entry_verified":False,
                    "original_formation_verified":False,"original_crt_executed":False,
                    "official_closures":0,"npc_locked":True,
                    "scope":"Original import thunks and enclosing code execute with two explicit empty-string-only synthetic ABI adapters. Original external CRT not executed; no historical full-runtime claim."}
        if entry_property_copy_only:
            return {"schema":"stoneage.pet.recovered25.native_entry_property_copy.r1",
                    "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
                    "prior_property_sha256":"76477aa356e5154ffe162c0036302dd991ceacd8f8509096694914f33b2b8234",
                    "cases":probes,"case_count":len(probes),"dependency_static":dependency_static,
                    "property_seed_hex":property_seed.hex(),"property_offset":8020,
                    "work_offset":work,"stride":stride,"automatic_entry_verified":False,
                    "original_formation_verified":False,"official_closures":0,"npc_locked":True,
                    "scope":"Original empty-source length and copy-tail instructions on bounded actor cell. Function-table helper is statically screened, never executed by this mode. No assumed return of enclosing status helper."}
        if entry_property_only:
            return {"schema":"stoneage.pet.recovered25.native_entry_property.r1",
                    "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
                    "prior_dirty_sha256":"0e014859326e37835f6ca1c1bab46e0d785c0b6c1f609d007c2d97eb6fdb9afe",
                    "cases":probes,"case_count":len(probes),"copy_static":copy_static,
                    "property_seed_hex":property_seed.hex(),"property_offset":8020,
                    "work_offset":work,"stride":stride,"automatic_entry_verified":False,
                    "original_formation_verified":False,"official_closures":0,"npc_locked":True,
                    "scope":"Exact original copy call on a nonempty 32-byte actor fixture, source verified empty. Only original code executes, writes bounded to the exact cell; unadmitted dependencies stop."}
        if entry_dirty_status_only:
            return {"schema":"stoneage.pet.recovered25.native_entry_dirty_status.r1",
                    "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
                    "prior_status_sha256":"a8acefaef5d8bc6ef5f2bde8281b1654d0238d57eb27dac0475765d9381d225e",
                    "cases":probes,"case_count":len(probes),"pointer_static":pointer_static,
                    "dirty_seed":{"fields":list(dirty_fields),"value_rule":"1000+field","flag_offset":1213,"flag_byte":129},
                    "work_offset":work,"stride":stride,"automatic_entry_verified":False,
                    "original_formation_verified":False,"official_closures":0,"npc_locked":True,
                    "scope":"Nonzero fixtures for all 29 observed work fields and flag8 with adjacent bit preserved; bounded original pointer lookup; stop at unadmitted dependencies. Numeric fields only."}
        if entry_status_only:
            return {"schema":"stoneage.pet.recovered25.native_entry_status.r1",
                    "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
                    "prior_flag_sha256":"96daa726667a2220a9d97225128afd46c000c77d463d0efa13c4b5a407630b22",
                    "cases":probes,"case_count":len(probes),"status_static":status_static,
                    "work_offset":work,"stride":stride,"automatic_entry_verified":False,
                    "original_formation_verified":False,"official_closures":0,"npc_locked":True,
                    "scope":"Exact native status helper and direct work/flag calls only. All fixtures initially zero except established entry fields; no proof of all nonzero statuses cleared or completed original participation."}
        if entry_flag_only:
            return {"schema":"stoneage.pet.recovered25.native_entry_flag.r1",
                    "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
                    "prior_work_sha256":"978879b1d6070a670ceb49cc41299dda4dfcab52b0f6d650d3078b50b4960a0b",
                    "cases":probes,"case_count":len(probes),"flag_static":flag_static,
                    "work_offset":work,"stride":stride,"automatic_entry_verified":False,
                    "original_formation_verified":False,"official_closures":0,"npc_locked":True,
                    "scope":"First original direct flag setter for isolated actor, numeric field 1 value 1. One bounded actor-local bit-setting write; no inferred flag name or downstream native completion."}
        if entry_work_only:
            return {"schema":"stoneage.pet.recovered25.native_entry_work_setters.r1",
                    "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
                    "prior_entry_record_sha256":"43234a37afd02d61f7965249cbf52ac9622a45a8d14b2060c53286e020754dac",
                    "cases":probes,"case_count":len(probes),"work_offset":work,"stride":stride,
                    "automatic_entry_verified":False,"original_formation_verified":False,
                    "official_closures":0,"npc_locked":True,
                    "scope":"Admit direct original work setters only with exact isolated pet actor, offset and value; replay whole character pool. Other state helpers remain blocked."}
        return {"schema":"stoneage.pet.recovered25.native_entry_record.r1",
                "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
                "prior_create_cursor_sha256":"62a911954e0c7053d1fb728524eb0138a7559055041809c8a7841df04dae3c0b",
                "template_sha256":"ff13746a575a0401bc7cc4eacec804ddcbd0ea6852f9b1a50ff3a124cda439f9",
                "cases":probes,"case_count":len(probes),"static":new_entry_static,
                "original_formation_verified":False,"automatic_entry_verified":False,
                "native_action_code":None,"official_closures":0,"npc_locked":True,
                "scope":"Original entry on byte-exact accepted created-record template plus explicitly controlled field perturbations; stop at first state-change helper; do not treat partial placement or numeric field values as completed original participation."}

    if new_entry_probe_only:
        probes = {}
        for actor,battle_arg,position_arg in ((-1,0,0),(4,0,0),(2,-1,0),(2,0,-1),
                                             (2,0,0),(2,0,1),(2,0,19),(2,0,20),
                                             (2,1,0),(2,41,42)):
            for kind in (1,2):
                label=f"{actor}:{battle_arg}:{position_arg}:field54:{kind}"
                probes[label]=trial(0,0,True,0,probe="new-entry",new_args=(actor,battle_arg,position_arg),pet54=kind)
        return {"schema":"stoneage.pet.recovered25.native_new_entry_preflight.r1",
                "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
                "static":new_entry_static,"cases":probes,"case_count":len(probes),
                "prior_boundary_sha256":"fac52eaae1aa3b3a1af55ea45a8308fbca79816d071f758164b42e63800bf2ca",
                "original_formation_verified":False,"automatic_entry_verified":False,
                "official_closures":0,"native_action_code":None,"npc_locked":True,
                "scope":"Original three-argument call candidates and bounded execution against isolated character fixtures; no synthetic battle table, no state-change helper or unadmitted dependency execution. Argument meanings remain candidates."}

    if entry_probe_only:
        probes = {}
        for slot in range(5):
            for value in (-1,0,1):
                probes[f"entry:{slot}:field10:{value}"] = trial(slot,slot,True,0,probe="entry",field10=value)
            probes[f"entry:missing:{slot}"] = trial(slot,slot,False,0,probe="entry")
        probes["entry:clear"] = trial(-1,-1,False,0,probe="entry")
        probes["entry:distinct_ride"] = trial(4,4,True,0,probe="entry",ride_slot=0,other_slot=0)
        for slot in range(5):
            for owner54 in (0,1,2):
                # Different default and mounted identities when both are present.
                other=(slot+1)%5
                probes[f"ride:{slot}:field54:{owner54}"] = trial(slot,other,True,0,probe="ride",owner54=owner54,ride_slot=slot,other_slot=other)
            probes[f"ride:missing:{slot}"] = trial(slot,-1,False,0,probe="ride",ride_slot=slot)
        probes["ride:clear"] = trial(-1,-1,False,0,probe="ride",ride_slot=-1)
        return {"schema":"stoneage.pet.recovered25.native_entry_boundary.r1",
                "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
                "prior_screen_sha256":"9fcbd672f4b2b1ca5f7fbb7cc02ba3086cf8018c6609718033961997e40f1326",
                "cases":probes,"case_count":len(probes),
                "automatic_entry_verified":False,"original_formation_verified":False,
                "source_field_name_verified":False,"native_action_code":None,
                "official_closures":0,"npc_locked":True,
                "scope":"Isolated original entry/ride functions and admitted original helpers; explicit fixture values; downstream battle entry not executed; incomplete boundaries retained."}

    cases={}
    for slot in range(5):
        for seed in (-1,slot,(slot+1)%5):
            cases[f"owned:{slot}:{seed}"]=trial(slot,seed,True,0)
    for seed in (-1,0,4):
        cases[f"clear:{seed}"]=trial(-1,seed,False,0)
    for slot in range(5):
        cases[f"missing:{slot}"]=trial(slot,4,False,0)
    for slot in (-2,5,6):
        cases[f"invalid:{slot}"]=trial(slot,4,False,0)
    for slot in (-1,0,1,2,3,4):
        cases[f"battle:{slot}"]=trial(slot,4,slot>=0,1)
    assert len(cases)==32
    return {"schema":"stoneage.pet.recovered25.native_battle_pet_selector.r2",
            "archive_sha256":capture.ARCHIVE_SHA,"executable_sha256":capture.EXE_SHA,
            "matrix_sha256":MATRIX_SHA,"receiver":receiver,"selector":selector,"cases":cases,
            "prior_r1":{"cases":26,"normal_returns":2,"unadmitted_CHECKPETINDEX":24,"raw_sha256":"4da41e0d45089f6ba614bb772e3816f51ec4100a052ad32fd5889b96f71db67f","raw_blob":"0f2f842b53ddd04aabd01700d3443ebbc02be893","artifact_id":16249715859,"extra_flag_dimension_superseded":True},
            "case_counts":{"total":len(cases),"returned":sum(c["returned"] for c in cases.values()),
                           "field23_accessor":sum(bool(c["field23_accessor_calls"]) for c in cases.values())},
            "source_field_name_verified":False,"live_protocol_delivery":False,"official_closures":0,"npc_locked":True,
            "scope":"Exact native named selector window and original helper execution on isolated fixtures; no external calls stubbed; incomplete cases retained. Numeric field meaning requires review of actual results."}


FIELD=23

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    modes=p.add_mutually_exclusive_group()
    modes.add_argument("--entry-screen-only",action="store_true")
    modes.add_argument("--entry-probe-only",action="store_true")
    modes.add_argument("--new-entry-probe-only",action="store_true")
    modes.add_argument("--table-screen-only",action="store_true")
    modes.add_argument("--initializer-probe-only",action="store_true")
    modes.add_argument("--initializer-clear-only",action="store_true")
    modes.add_argument("--create-battle-probe-only",action="store_true")
    modes.add_argument("--battle-cursor-probe-only",action="store_true")
    modes.add_argument("--entry-record-only",action="store_true")
    modes.add_argument("--entry-work-only",action="store_true")
    modes.add_argument("--entry-flag-only",action="store_true")
    modes.add_argument("--entry-status-only",action="store_true")
    modes.add_argument("--entry-dirty-status-only",action="store_true")
    modes.add_argument("--entry-property-only",action="store_true")
    modes.add_argument("--entry-property-copy-only",action="store_true")
    modes.add_argument("--entry-property-compat-only",action="store_true")
    modes.add_argument("--entry-functable-only",action="store_true")
    modes.add_argument("--entry-tail-only",action="store_true")
    modes.add_argument("--entry-compose-only",action="store_true")
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe,entry_screen_only=a.entry_screen_only,entry_probe_only=a.entry_probe_only,new_entry_probe_only=a.new_entry_probe_only,table_screen_only=a.table_screen_only,initializer_probe_only=a.initializer_probe_only,initializer_clear_only=a.initializer_clear_only,create_battle_probe_only=a.create_battle_probe_only,battle_cursor_probe_only=a.battle_cursor_probe_only,entry_record_only=a.entry_record_only,entry_work_only=a.entry_work_only,entry_flag_only=a.entry_flag_only,entry_status_only=a.entry_status_only,entry_dirty_status_only=a.entry_dirty_status_only,entry_property_only=a.entry_property_only,entry_property_copy_only=a.entry_property_copy_only,entry_property_compat_only=a.entry_property_compat_only,entry_functable_only=a.entry_functable_only,entry_tail_only=a.entry_tail_only,entry_compose_only=a.entry_compose_only),sort_keys=True))
