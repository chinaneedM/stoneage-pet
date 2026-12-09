"""Observe native pet and roster writes around the follow-placement boundary."""

import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_wild_birth_preflight import code_symbols
from tools.pet_recovered25_wild_birth_replay import map_image


POOL, STACK = 0x2A000000, 0x2B000000
STOP = STACK+0x100
START, END = 0x469530, 0x469D10
ROSTER = 0x1CBC
OWNER, PET, ROSTER_SLOT = 1, 2, 4
OBJECTS, OBJECT_STRIDE = 0x2C000000, 296
OBJECT_CURSOR = 0x5AB240
OBJECT_ALLOCATOR = (0x416B80, 0x416CB0)


def derive(archive, executable, *, joined_map=False, post_notice=False, post_getchar=False, post_log=False, baseline=None, return_runner=False):
    assert not post_log or post_getchar and (baseline is not None or return_runner)
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
    from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EFLAGS, UC_X86_REG_EIP, UC_X86_REG_ESP

    raw = executable.read_bytes()
    capture.verify_archive(archive, json.loads(capture.REPORT.read_bytes())["source_member"], raw)
    _, take, *_ = capture.original_image(raw, capture.SYMBOLS)
    body = take(START, END-START)
    window_sha = sha256(body).hexdigest()
    assert window_sha == "31e795c18fb3916b3f923d956e6b3f86ef31f6e377b35294591be1cad88851b1"
    entries, starts = {}, defaultdict(set)
    for name, address, kind, storage, section in code_symbols(raw):
        if name != ".text":
            entries[address] = name.lstrip("_"), section
        if name.startswith("_") and (kind & 32 or storage in (2, 3)):
            starts[section].add(address)
    assert entries[START][0] == "PET_dropPetFollow"
    admitted = {"PET_dropPetFollow", "CHAR_getWorkInt", "CHAR_getCharPet", "CHAR_CHECKINDEX", "CHAR_getInt",
                "CHAR_getIntStrict", "CHAR_getDX", "CHAR_getDY", "CHAR_setWorkInt", "CHAR_setCharPet", "CHAR_setInt"}
    if post_getchar:
        assert post_notice
        admitted.add("CHAR_getChar")
        assert sha256(take(0x42dc30,0xc0)).hexdigest()=="57e2e5b4e4b4cf151a0dfb670e09da802c3baa1784f415f910c09531b7983aa1"
    windows = [(address, min(end for end in starts[section] if end > address))
               for address, (name, section) in entries.items() if name in admitted]
    cs = Cs(CS_ARCH_X86, CS_MODE_32)
    cs.detail = True
    object_start, object_end = OBJECT_ALLOCATOR
    assert entries[object_start][0] == "initObjectOne"
    from tools import pet_recovered25_native_map_link_fixture as mf
    from tools.pet_recovered25_native_map_link_entry import START as MAP_START, END as MAP_END, WINDOW_SHA as MAP_SHA
    assert sha256(take(MAP_START, MAP_END-MAP_START)).hexdigest() == MAP_SHA
    direct_calls = {(ins.operands[0].imm, ins.address+ins.size): entries[ins.operands[0].imm][0]
                    for lo, hi in ((START, END), OBJECT_ALLOCATOR, (MAP_START, MAP_END)) for ins in cs.disasm(take(lo, hi-lo), lo)
                    if ins.mnemonic == "call" and ins.operands[0].type == X86_OP_IMM}

    map_return_sites = {ret for (addr, ret), name in direct_calls.items() if name == "MAP_addNewObj" and addr == MAP_START}
    getter_return_sites={ret for (addr,ret),name in direct_calls.items() if name=="CHAR_getChar" and addr==0x42dc30}
    if post_getchar:assert len(getter_return_sites)==4
    assert map_return_sites
    stride, work = capture.CHAR_STRIDE, capture.WORK_OFFSET
    pool_bytes = 4*stride

    def trial(*, battle=0, has_pet=True, object_result=None, native_object=False, map_link=True, object_full=False, map_mode=None, notice_return=None, shared=None, shared_mode=False, initial_slot=ROSTER_SLOT, observer=None, owner_field23_seed=None, player_notice=False, pet_counter_seed=None):
        assert not player_notice or (shared_mode and shared is not None and post_log)
        assert not shared_mode or native_object and post_log and map_mode in ("empty","occupied","empty_failure","occupied_failure")
        assert owner_field23_seed is None or (shared_mode and shared is None and type(owner_field23_seed) is int and -1<=owner_field23_seed<5)
        assert pet_counter_seed is None or (shared_mode and shared is None and type(pet_counter_seed) is int and -(1<<31)<=pet_counter_seed<(1<<31))
        cpu = shared if shared is not None else Uc(UC_ARCH_X86, UC_MODE_32)
        if shared is None:
            map_image(cpu, raw)
            cpu.mem_map(POOL, (pool_bytes+4095)&~4095)
            cpu.mem_map(STACK, 0x10000)

        def put(address, *words):
            cpu.mem_write(address, struct.pack(f"<{len(words)}i", *words))

        def get(address, count=1):
            return struct.unpack(f"<{count}i", cpu.mem_read(address, count*4))

        owner, pet = POOL+OWNER*stride, POOL+PET*stride
        admitted_windows = [*windows, OBJECT_ALLOCATOR] if native_object else windows
        if native_object and shared is None:
            cpu.mem_map(OBJECTS, 4096)
            put(OBJECT_CURSOR, 1)
            put(0x5AB250, OBJECTS)
            put(0x5AB260, 4)
            for i in range(4):
                put(OBJECTS+i*OBJECT_STRIDE, int(i == 1 or object_full))
        tile = mf.TILES+4*(122*mf.WIDTH+121)
        map_returns, map_writes = [], []
        notices, next_dependencies = [], []
        getter_reads, pending_getters = [], {}
        controlled_logs=[]
        allocated_objects=[]
        if map_mode is not None:
            assert native_object
            admitted_windows.append((MAP_START, MAP_END))
            if shared is None:
                cpu.mem_map(mf.LOOKUP, 0x2000)
                cpu.mem_map(mf.TILES, mf.TILE_BYTES)
                cpu.mem_map(mf.NODES, 0x1000)
                put(mf.FLOOR_MAX, mf.FLOOR)
                put(mf.FLOOR_LOOKUP, mf.LOOKUP)
                put(mf.MAP_RECORDS, mf.RECORD)
                put(mf.LOOKUP, *([-1]*(mf.FLOOR+1)))
                if map_mode != "missing_floor":
                    put(mf.LOOKUP+mf.FLOOR*4, 0)
                put(mf.RECORD+4, mf.WIDTH, mf.HEIGHT)
                put(mf.RECORD+0x54, mf.TILES)
                if map_mode in ("duplicate", "occupied", "occupied_failure"):
                    put(tile, mf.OLD)
                    put(mf.OLD, 2 if map_mode == "duplicate" else 1, 0)
        if shared is None:
            put(0x5AB500, 4)
            put(0x6C63F0, POOL)
            put(owner, 1)
            put(pet, 1)
            put(owner+work, battle)
            put(owner+work+0x74*4, -1)
            put(owner+ROSTER, -1, -1, -1, -1, PET if has_pet else -1)
            put(owner+4+4*4, 20, 120, 121, 3)
            put(owner+4+0x57*4, -1)
            if post_getchar:
                for actor in (OWNER,PET):
                    for field in range(7):
                        cpu.mem_write(POOL+actor*stride+capture.STRINGS_OFFSET+field*64,
                                      f"actor{actor}-field{field}".encode().ljust(64,b"\0"))
                for actor,field,value in ((OWNER,2,b"account-alpha"),(OWNER,0,b"name-beta"),
                                          (PET,3,b"account-alpha"),(PET,4,b"name-beta"),
                                          (PET,6,b"123456789i240")):
                    cpu.mem_write(POOL+actor*stride+capture.STRINGS_OFFSET+field*64,value.ljust(64,b"\0"))
            if shared_mode:
                assert 0<=initial_slot<5
                put(owner+ROSTER,*[PET if i==initial_slot else -1 for i in range(5)])
                put(pet+work+0x46*4,-1)
                if pet_counter_seed is not None:
                    assert work+86*4==8396
                    put(pet+work+86*4,pet_counter_seed)
                if owner_field23_seed is not None:
                    put(owner+4+23*4,owner_field23_seed)
                put(0x5ab4e0,41);put(0x6bf390,123456789)
                put(POOL+3*stride,1);put(POOL+3*stride+4,98765)
        if shared_mode:
            roster=list(get(owner+ROSTER,5))
            assert roster.count(PET)==1
            active_slot=roster.index(PET)
            assert get(owner+work+0x74*4)[0]==-1 and get(pet+work+0x46*4)[0]==-1
        else:active_slot=ROSTER_SLOT
        before = bytes(cpu.mem_read(POOL, pool_bytes))
        initial_snapshot=observer(cpu) if observer is not None else None
        sp = STACK+0xD000
        put(sp, STOP, OWNER, active_slot, -1, -1, -1)
        cpu.reg_write(UC_X86_REG_ESP, sp)
        cpu.reg_write(UC_X86_REG_EFLAGS, 2)
        writes, interactions, boundary = [], Counter(), []
        tail_fd_calls=[];tail_ks_calls=[];field23_reads=[]
        player_formats=[];player_notices=[]

        def require_fixture_write(_machine, _access, address, size, value, _data):
            if POOL <= address and address+size <= POOL+pool_bytes:
                actor, offset = divmod(address-POOL, stride)
                assert actor in (OWNER, PET) and size == 4
                writes.append([actor, offset, get(address)[0], struct.unpack("<i", struct.pack("<I", value&0xffffffff))[0]])
            elif map_mode is not None and address in (tile, mf.OLD, mf.OLD+4, mf.NEW, mf.NEW+4):
                assert size == 4
                map_writes.append([address, get(address)[0], struct.unpack("<i", struct.pack("<I", value&0xffffffff))[0]])
            elif not (STACK <= address <= STACK+0x10000-size or native_object and address == OBJECT_CURSOR and size == 4):
                raise ValueError(f"native write outside follow fixture at {address:#x}")

        def dispatch(machine, address, size, _data):
            if owner_field23_seed is not None and entries.get(address,(None,None))[0] in ("CHAR_getInt","CHAR_getIntStrict","CHAR_setInt"):
                cur=machine.reg_read(UC_X86_REG_ESP)
                ret,source,line,actor,field=get(cur,5)
                if actor==OWNER and field==23:
                    field23_reads.append({"symbol":entries[address][0],"address":address,"return_site":ret,"raw_stack_words":list(get(cur+4,5)),"value_before":get(owner+4+23*4)[0]})
            if post_getchar and address in pending_getters:
                row=pending_getters.pop(address)
                pointer=machine.reg_read(UC_X86_REG_EAX)
                assert pointer==POOL+row["actor"]*stride+capture.STRINGS_OFFSET+64*row["field"]
                row["returned_pointer"]=pointer
                row["value_hex"]=bytes(cpu.mem_read(pointer,64)).split(b"\0",1)[0].hex()
                getter_reads.append(row)
            if post_getchar and address==0x42dc30:
                cur=machine.reg_read(UC_X86_REG_ESP)
                ret,source,line,actor,field=get(cur,5)
                assert ret in getter_return_sites and ret not in pending_getters
                assert actor in (OWNER,PET) and 0<=field<=6
                pending_getters[ret]={"return_site":ret,"source_pointer":source,"source_line":line,"actor":actor,"field":field}
            if map_mode is not None and address in map_return_sites:
                map_returns.append(struct.unpack("<i", struct.pack("<I", machine.reg_read(UC_X86_REG_EAX)))[0])
            if any(lo <= address and address+size <= hi for lo, hi in admitted_windows):
                return
            cur = machine.reg_read(UC_X86_REG_ESP)
            ret, = get(cur)
            name = direct_calls.get((address, ret))
            object_adapters = ("MAP_addNewObj", "memcpy", "getreent", "fprintf", "allocateMemory") if map_mode is not None else ("MAP_addNewObj", "memcpy", "getreent", "fprintf")
            if (name in ("MAP_walkAbleFromPoint", "MAP_getTopObj") or name == "initObjectOne" and object_result is not None
                    or native_object and name in object_adapters):
                interactions[name] += 1
                result = object_result if name == "initObjectOne" else int(name == "MAP_walkAbleFromPoint")
                if name == "MAP_addNewObj":
                    assert get(cur+4, 4) == (20, 121, 122, 2)
                    result = int(map_link)
                elif name == "allocateMemory":
                    assert map_mode is not None and get(cur+4)[0] == 8 and interactions[name] == 1
                    result = 0 if map_mode in ("empty_failure", "occupied_failure") else mf.NEW
                elif name == "memcpy":
                    dst, src, size = get(cur+4, 3)
                    if shared_mode:
                        index,offset=divmod(dst-OBJECTS,OBJECT_STRIDE)
                        assert 0<=index<4 and index!=1 and offset==0 and get(dst)[0]==0
                        allocated_objects.append(index)
                    else:assert dst == OBJECTS+2*OBJECT_STRIDE
                    assert size == OBJECT_STRIDE and STACK <= src <= STACK+0x10000-size
                    cpu.mem_write(dst, bytes(cpu.mem_read(src, size)))
                    result = dst
                elif name == "getreent":
                    result = STACK+0x200
                machine.reg_write(UC_X86_REG_EAX, result & 0xffffffff)
                machine.reg_write(UC_X86_REG_ESP, cur+4)
                machine.reg_write(UC_X86_REG_EIP, ret)
                return
            if notice_return is not None:
                assert STACK <= cur <= STACK+0x10000-24
                info = {"symbol": name, "address": address, "return_site": ret,
                        "raw_stack_words": list(get(cur+4, 5))}
                # Exact newly observed player-owner status path. Only literal
                # ASCII with one/two decimal conversions is admitted, and the
                # actual format, values and bounded output are retained.
                if player_notice and name=="snprintf" and address==5615136 and ret==4627612:
                    import re
                    dest,capacity,fmt,slot,extra=get(cur+4,5)
                    assert capacity==128 and fmt==5864330 and slot==active_slot
                    assert STACK<=dest<=STACK+0x10000-capacity and not player_formats
                    template=take(fmt,128).split(b"\0",1)[0]
                    assert re.fullmatch(rb"[A-Za-z0-9 ,:;|_+\-]*(?:%d[A-Za-z0-9 ,:;|_+\-]*){1,2}",template),template.hex()
                    values=(slot,) if template.count(b"%d")==1 else (slot,extra)
                    payload=template%values
                    clipped=payload[:capacity-1]
                    cpu.mem_write(dest,clipped+b"\0")
                    player_formats.append({"site":ret-5,"format_hex":template.hex(),"args":list(values),
                                           "capacity":capacity,"destination":dest,"payload_hex":clipped.hex()})
                    machine.reg_write(UC_X86_REG_EAX,len(payload))
                    machine.reg_write(UC_X86_REG_ESP,cur+4)
                    machine.reg_write(UC_X86_REG_EIP,ret)
                    return
                if player_notice and name=="CHAR_sendStatusString" and len(player_formats)==1 and not player_notices:
                    # direct_calls authenticated this caller edge from original
                    # placement window; require actual formatted stack payload.
                    actor,ptr=get(cur+4,2)
                    assert actor==OWNER and ptr==player_formats[0]["destination"]
                    assert bytes(cpu.mem_read(ptr,128)).split(b"\0",1)[0].hex()==player_formats[0]["payload_hex"]
                    player_notices.append({"site":ret-5,"raw_args":[actor,ptr],
                                           "payload_hex":player_formats[0]["payload_hex"],"controlled_return":notice_return})
                    machine.reg_write(UC_X86_REG_EAX,notice_return)
                    machine.reg_write(UC_X86_REG_ESP,cur+4)
                    machine.reg_write(UC_X86_REG_EIP,ret)
                    return
                if name == "CHAR_sendCToArroundCharacter" and not notices:
                    notices.append({**info, "controlled_return": notice_return})
                    machine.reg_write(UC_X86_REG_EAX, notice_return)
                    machine.reg_write(UC_X86_REG_ESP, cur+4)
                    machine.reg_write(UC_X86_REG_EIP, ret)
                    return
                # Second placement uses the first-free roster slot (0), unlike
                # the historical isolated slot-4 fixture. Qualify only the
                # actual source-derived call pair observed in failed CI.
                if shared_mode and name=="getfdFromCharaIndex" and address==4237840 and ret==4627698:
                    assert (active_slot==0 or owner_field23_seed is not None) and get(cur+4)[0]==OWNER
                    assert not tail_fd_calls
                    tail_fd_calls.append({**info, "controlled_return": 23,
                                          "scope": "synthetic descriptor; no socket or original getter"})
                    machine.reg_write(UC_X86_REG_EAX,23)
                    machine.reg_write(UC_X86_REG_ESP,cur+4)
                    machine.reg_write(UC_X86_REG_EIP,ret)
                    return
                # The actual second-run source tail loads the returned
                # descriptor, the active roster slot and a literal zero.
                # Control only that notification call; do not run sockets.
                if shared_mode and name=="lssproto_KS_send" and address==4355808 and ret==4627719:
                    assert (active_slot==0 or owner_field23_seed is not None) and len(tail_fd_calls)==1 and not tail_ks_calls
                    assert get(cur+4,3)==(tail_fd_calls[0]["controlled_return"],active_slot,0)
                    tail_ks_calls.append({**info, "controlled_return":notice_return,
                                          "scope":"synthetic notification; no original send"})
                    machine.reg_write(UC_X86_REG_EAX,notice_return)
                    machine.reg_write(UC_X86_REG_ESP,cur+4)
                    machine.reg_write(UC_X86_REG_EIP,ret)
                    return
                if post_log and name=="LogPet" and address==4293136 and ret==4627198:
                    assert not controlled_logs and len(getter_reads)==4
                    words=list(get(cur+4,12))
                    # Match the four proven string pointers and the actual
                    # original call-site stack. A log side effect is not run.
                    pointers=[getter_reads[i]["returned_pointer"] for i in (3,2,1,0)]
                    assert [words[i] for i in (0,1,2,8)]==pointers
                    controlled_logs.append({"address":address,"return_site":ret,"raw_stack_words":words,"controlled_return":notice_return})
                    machine.reg_write(UC_X86_REG_EAX,notice_return)
                    machine.reg_write(UC_X86_REG_ESP,cur+4)
                    machine.reg_write(UC_X86_REG_EIP,ret)
                    return
                next_dependencies.append(info)
                boundary.append(name or f"unknown@{address:#x}")
                machine.emu_stop()
                return
            if name not in ("initObjectOne", "CHAR_sendCToArroundCharacter"):
                raise ValueError(f"unadmitted placement dependency at {address:#x} from {ret:#x}")
            boundary.append(name)
            machine.emu_stop()

        hooks=[cpu.hook_add(UC_HOOK_CODE, dispatch),cpu.hook_add(UC_HOOK_MEM_WRITE, require_fixture_write)]
        try:cpu.emu_start(START, STOP, count=50000)
        finally:
            for hook in hooks:cpu.hook_del(hook)
        returned = cpu.reg_read(UC_X86_REG_EIP) == STOP and cpu.reg_read(UC_X86_REG_ESP) == sp+4
        assert returned or len(boundary) == 1
        changed = bytes(cpu.mem_read(POOL, pool_bytes)) != before
        result = {"native_return": cpu.reg_read(UC_X86_REG_EAX) if returned else None,
                  "stopped_before": boundary[0] if boundary else None, "writes": writes,
                  "controlled_dependencies": dict(interactions), "owner_roster": list(get(owner+ROSTER, 5)),
                  "pet_floor_and_position": list(get(pet+0x14, 3)), "character_pool_changed": changed}
        if native_object:
            result.update(object_flags=[get(OBJECTS+i*OBJECT_STRIDE)[0] for i in range(4)],
                          object_cursor=get(OBJECT_CURSOR)[0])
        if map_mode is not None:
            node, = get(tile)
            ids, seen = [], set()
            while node:
                assert node in (mf.OLD, mf.NEW) and node not in seen
                seen.add(node)
                object_id, node = get(node, 2)
                ids.append(object_id)
            result.update(native_map_returns=map_returns, map_writes=map_writes, tile_object_ids=ids)
        if notice_return is not None:
            result.update(controlled_first_notification=notices, next_dependencies=next_dependencies,
                          owner_follow_work=get(owner+work+0x74*4)[0],
                          pet_object_work=get(pet+work+0x46*4)[0])
        if post_getchar:
            assert not pending_getters
            result["native_getter_reads"]=getter_reads
            if boundary==["LogPet"]:
                # Capture the stack as observed. Do not infer the LogPet ABI
                # or execute the logging side effect.
                cur=cpu.reg_read(UC_X86_REG_ESP)
                assert STACK<=cur<=STACK+0x10000-52
                result["log_boundary_raw_words"]=list(get(cur+4,12))
        if post_log:result["controlled_logs"]=controlled_logs
        if player_notice:
            result.update(player_formats=player_formats,player_notices=player_notices)
        if shared_mode:
            result.update(allocated_objects=allocated_objects,active_roster_slot=active_slot,initial_snapshot=initial_snapshot)
            result["controlled_tail_fd_calls"]=tail_fd_calls
            result["controlled_tail_ks_calls"]=tail_ks_calls
            if owner_field23_seed is not None:
                result.update(owner_field23_seed=owner_field23_seed,owner_field23_after=get(owner+4+23*4)[0],owner_field23_accesses=field23_reads)
            result["source_tail_instructions"]=[{"address":ins.address,"mnemonic":ins.mnemonic,"operands":ins.op_str} for ins in cs.disasm(take(4627698,END-4627698),4627698)]
            return cpu,result
        return result

    if return_runner:
        assert post_log
        return trial
    if post_notice:
        cases = {f"{mode}_notice{ret}": trial(native_object=True, map_mode=mode, notice_return=ret)
                 for mode in ("empty", "occupied") for ret in (0, 1)}
        cases["duplicate_no_notification"] = trial(native_object=True, map_mode="duplicate", notice_return=0)
        cases["allocation_failure_no_notification"] = trial(native_object=True, map_mode="empty_failure", notice_return=0)
        for key in ("duplicate_no_notification", "allocation_failure_no_notification"):
            assert not cases[key]["controlled_first_notification"] and cases[key]["owner_roster"][ROSTER_SLOT] == PET
        for key in ("empty_notice0", "empty_notice1", "occupied_notice0", "occupied_notice1"):
            assert len(cases[key]["controlled_first_notification"]) == 1
        compared = {}
        for mode in ("empty", "occupied"):
            left, right = (cases[f"{mode}_notice{ret}"] for ret in (0, 1))
            keys = ("writes", "next_dependencies", "native_return", "owner_follow_work", "pet_object_work", "tile_object_ids", "owner_roster")
            compared[mode] = {key: left[key] == right[key] for key in keys}
        if post_getchar:
            prior=json.loads((Path(__file__).resolve().parents[1]/"evidence/source-screen/recovered25-native-follow-post-notice.json").read_bytes())
            assert prior["archive_sha256"]==capture.ARCHIVE_SHA and prior["executable_sha256"]==capture.EXE_SHA
            successful=("empty_notice0","empty_notice1","occupied_notice0","occupied_notice1")
            failed=("duplicate_no_notification","allocation_failure_no_notification")
            state_keys=("writes","owner_roster","owner_follow_work","pet_object_work","tile_object_ids","object_flags","pet_floor_and_position","map_writes","native_map_returns")
            gates={"four_actual_getters_then_log_boundary":all(cases[k]["stopped_before"]=="LogPet" and len(cases[k]["native_getter_reads"])==4 for k in successful),
                   "prior_state_and_map_writes_identical":all(all(cases[k][q]==prior["cases"][k][q] for q in state_keys) for k in cases),
                   "failure_never_reaches_getter":all(not cases[k]["native_getter_reads"] and cases[k]["native_return"]==0 for k in failed),
                   "notification_return_differential":all(all(v.values()) for v in compared.values())}
            if post_log:
                old_raw=baseline.read_bytes()
                assert sha256(old_raw).hexdigest()=="0a112a4bbf48ec1c2d0ccf043abd8789a4cf936152c936260d9dfa221c0a79a5"
                old=json.loads(old_raw)
                gates["four_actual_getters_then_log_boundary"]=all(
                    len(cases[k]["native_getter_reads"])==4 and len(cases[k]["controlled_logs"])==1
                    and cases[k]["controlled_logs"][0]["raw_stack_words"]==old["cases"][k]["log_boundary_raw_words"] for k in successful)
                gates["prior_getters_and_state_preserved"]=all(
                    all(cases[k][q]==v[q] for q in (*state_keys,"native_getter_reads")) for k,v in old["cases"].items())
                gates["known_post_log_boundary"]=all(
                    cases[k]["stopped_before"]=="snprintf" and cases[k]["next_dependencies"][-1]["return_site"]==4627612
                    or cases[k]["native_return"] is not None for k in successful)
                gates["failure_never_reaches_log"]=all(not cases[k]["controlled_logs"] for k in failed)
                return {"schema":"stoneage.pet.recovered25.native_follow_post_log.r1","archive_sha256":capture.ARCHIVE_SHA,
                        "executable_sha256":capture.EXE_SHA,"cases":cases,"gates":gates,"baseline_sha256":sha256(old_raw).hexdigest(),
                        "original_log_executed":False,"original_notification_executed":False,"official_closures":0,"npc_locked":True}
            return {"schema":"stoneage.pet.recovered25.native_follow_post_getchar.r1","archive_sha256":capture.ARCHIVE_SHA,
                    "executable_sha256":capture.EXE_SHA,"window_sha256":window_sha,"cases":cases,"gates":gates,
                    "notification_return_controlled":True,"original_log_executed":False,"original_notification_executed":False,
                    "log_abi_unproven":True,"live_world_map_link_created":False,"official_closures":0,"npc_locked":True}
        return {"schema": "stoneage.pet.recovered25.native_follow_post_notice.r1",
                "archive_sha256": capture.ARCHIVE_SHA, "executable_sha256": capture.EXE_SHA,
                "window_sha256": window_sha, "cases": cases, "notice_return_differential": compared,
                "original_notification_executed": False, "notification_return_controlled": True,
                "live_world_map_link_created": False, "official_closures": 0, "npc_locked": True}

    if joined_map:
        modes = ("empty", "occupied", "duplicate", "empty_failure", "occupied_failure", "missing_floor")
        joined = {mode: trial(native_object=True, map_mode=mode) for mode in modes}
        joined["object_pool_full"] = trial(native_object=True, map_mode="empty", object_full=True)
        expected = {"empty": [1], "occupied": [1], "duplicate": [0], "empty_failure": [-1], "occupied_failure": [-1], "missing_floor": [-1], "object_pool_full": []}
        assert all(joined[k]["native_map_returns"] == value for k, value in expected.items())
        assert joined["empty"]["tile_object_ids"] == [2] and joined["occupied"]["tile_object_ids"] == [1, 2]
        assert all(joined[k]["tile_object_ids"] == v for k, v in {"duplicate": [2], "empty_failure": [], "occupied_failure": [1], "missing_floor": [], "object_pool_full": []}.items())
        # Do not normalize the native caller behavior: explicitly observe whether -1 or 0 mutates ownership.
        ownership_preserved = {k: not c["character_pool_changed"] and c["owner_roster"][ROSTER_SLOT] == PET for k,c in joined.items()}
        return {"schema": "stoneage.pet.recovered25.native_follow_map_join.r1", "archive_sha256": capture.ARCHIVE_SHA,
                "executable_sha256": capture.EXE_SHA, "window_sha256": window_sha, "map_window_sha256": MAP_SHA,
                "cases": joined, "ownership_preserved": ownership_preserved,
                "native_map_and_object_and_character_bodies_joined": True,
                "map_walk_query_allocator_diagnostics_and_memcpy_controlled": True,
                "live_world_map_link_created": False, "original_notification_executed": False,
                "official_closures": 0, "npc_locked": True}

    cases = {"battle": trial(battle=1), "missing_pet": trial(has_pet=False), "before_object_creation": trial(),
             "object_failure": trial(object_result=-1), "object_success": trial(object_result=7),
             "map_link_success": trial(native_object=True), "map_link_failure": trial(native_object=True, map_link=False),
             "object_pool_full": trial(native_object=True, object_full=True)}
    for key in ("battle", "missing_pet", "object_failure", "map_link_failure", "object_pool_full"):
        case = cases[key]
        assert case["native_return"] == 0 and not case["writes"] and not case["character_pool_changed"]
    assert cases["before_object_creation"]["stopped_before"] == "initObjectOne"
    assert not cases["before_object_creation"]["writes"]
    success = cases["object_success"]
    assert success["stopped_before"] == "CHAR_sendCToArroundCharacter" and success["character_pool_changed"]
    assert success["writes"][:2] == [[PET, work+0x46*4, 0, 7], [OWNER, ROSTER+ROSTER_SLOT*4, PET, -1]]
    assert success["owner_roster"] == [-1]*5 and success["pet_floor_and_position"] == [20, 121, 122]
    linked = cases["map_link_success"]
    assert linked["object_flags"] == [0, 1, 1, 0] and linked["object_cursor"] == 3
    assert linked["writes"][:2] == [[PET, work+0x46*4, 0, 2], [OWNER, ROSTER+ROSTER_SLOT*4, PET, -1]]
    assert linked["owner_roster"] == [-1]*5 and linked["pet_floor_and_position"] == [20, 121, 122]
    assert cases["map_link_failure"]["object_flags"] == [0, 1, 0, 0] and cases["map_link_failure"]["object_cursor"] == 3
    assert cases["object_pool_full"]["object_flags"] == [1]*4 and cases["object_pool_full"]["object_cursor"] == 1
    assert "MAP_addNewObj" not in cases["object_pool_full"]["controlled_dependencies"]
    return {"schema": "stoneage.pet.recovered25.native_follow_placement.r1", "archive_sha256": capture.ARCHIVE_SHA,
            "executable_sha256": capture.EXE_SHA, "native_window": [START, END], "window_sha256": window_sha,
            "cases": cases, "native_character_record_writes_executed": True,
            "native_object_record_written_in_fixture": True, "map_query_and_link_controlled": True,
            "actual_world_map_link_created": False,
            "original_notification_executed": False, "historical_official_deployment_verified": False,
            "official_closures": 0, "npc_locked": True}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--joined-map", action="store_true")
    parser.add_argument("--post-notice", action="store_true")
    parser.add_argument("--post-getchar",action="store_true")
    parser.add_argument("--post-log",action="store_true")
    parser.add_argument("--baseline",type=Path)
    args = parser.parse_args()
    assert sum((args.joined_map,args.post_notice,args.post_getchar,args.post_log))<=1
    result=derive(args.archive,args.exe,joined_map=args.joined_map,post_notice=args.post_notice or args.post_getchar or args.post_log,post_getchar=args.post_getchar or args.post_log,post_log=args.post_log,baseline=args.baseline)
    print(json.dumps(result,sort_keys=True),flush=True)
    if args.post_getchar or args.post_log:assert all(result["gates"].values()),result["gates"]
