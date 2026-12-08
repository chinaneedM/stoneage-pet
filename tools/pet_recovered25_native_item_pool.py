"""Native item instance validity and unreferenced release in a bounded fixture.

Reuse recovered25 pool pointer/count from prior battle-item gate, discover
stride from actual access. No original item factory, source row loading,
or historical deployment claim. Export numeric memory observations only.
"""
import argparse
from collections import defaultdict
from hashlib import sha256,sha1
import json
from pathlib import Path
import struct
from tools import stoneage_capture_roster_source as cap
from tools.pet_recovered25_wild_birth_replay import map_image
from tools.pet_recovered25_wild_birth_preflight import code_symbols

ROOT=Path(__file__).resolve().parents[1]
POOL=0x22000000
SIZE=0x10000
STACK=0x21000000
TOP=STACK+0x10000
STOP=STACK+0xf000
COUNT=8
PTR_GLOBAL=0x61b640
SIZE_GLOBAL=0x61b650

def data_symbols(raw):
    pe=struct.unpack_from("<I",raw,60)[0]
    section_count=struct.unpack_from("<H",raw,pe+6)[0]
    sym,count=struct.unpack_from("<II",raw,pe+12)
    optional=struct.unpack_from("<H",raw,pe+20)[0]
    base=struct.unpack_from("<I",raw,pe+24+28)[0]
    sect=pe+24+optional;strings=sym+18*count
    out=defaultdict(set);i=0
    while i<count:
        p=sym+i*18;name=raw[p:p+8]
        if name[:4]==b"\0"*4:
            start=strings+struct.unpack_from("<I",name,4)[0]
            name=raw[start:raw.index(b"\0",start)]
        name=name.rstrip(b"\0").decode("ascii","strict").lstrip("_").split("@",1)[0]
        value,section,typ,storage,aux=struct.unpack_from("<IhHBB",raw,p+8)
        if 0<section<=section_count:
            rva=struct.unpack_from("<I",raw,sect+40*(section-1)+12)[0]
            out[name].add(base+rva+value)
        i+=1+aux
    return out

def reward_source_rows(root, source_rows):
    """Compare archived text rows without exporting original row contents."""
    by_name = {row["table"].casefold(): row for row in source_rows}
    found = {name: [] for name in by_name}
    for path in sorted(root.rglob("*")):
        name = path.name.casefold()
        if name not in by_name or not path.is_file() or path.is_symlink():
            continue
        expected = by_name[name]
        raw = path.read_bytes()
        matches = []
        for number, line in enumerate(raw.splitlines(), start=1):
            fields = line.split(b",")
            if len(fields) <= 16 or fields[16].strip() != b"19624":
                continue
            digest = sha256(line).hexdigest()
            matches.append(dict(line=number, fields=len(fields), sha256=digest,
                                exact_row=digest == expected["sha256"],
                                at_receipted_line=number == expected["source_row_1based"]))
        found[name].append(dict(path=path.relative_to(root).as_posix(),
                                sha256=sha256(raw).hexdigest(), reward_rows=matches))
    return found


def derive(archive,exe,allocation_source_root=None):
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_IMM,X86_OP_MEM
    from unicorn import Uc,UcError,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
    from unicorn.x86_const import (UC_X86_REG_EAX,UC_X86_REG_EIP,UC_X86_REG_ESP,UC_X86_REG_EBP,UC_X86_REG_EFLAGS,UC_X86_REG_FPCW)
    raw=exe.read_bytes();_,take,_,_,_=cap.original_image(raw,cap.SYMBOLS)
    cap.verify_archive(archive,json.loads(cap.REPORT.read_bytes())["source_member"],raw)
    prior=(ROOT/".shared-governance/tools/stoneage_battle_item_gate_source.py").read_bytes()
    assert sha1(b"blob "+str(len(prior)).encode()+b"\0"+prior).hexdigest()=="143725a934fdef7602055f0caf65243bc784ed58"
    assert b"put(0x61b640, ITEM_TABLE)" in prior and b"put(0x61b650, 1)" in prior
    names=defaultdict(set);labels=defaultdict(set);starts=defaultdict(set)
    for name,va,kind,storage,section in code_symbols(raw):
        key=name.lstrip("_").split("@",1)[0]
        names[key].add((va,section));labels[va].add(key)
        if name.startswith("_") and (kind&0x20 or storage in (2,3)):starts[section].add(va)
    def window(key,expected=None):
        lo,section=next(iter(names[key]));assert len(names[key])==1 and (expected is None or lo==expected)
        hi=min(x for x in starts[section] if x>lo);assert 0<hi-lo<=65536
        return lo,hi
    windows={"ITEM_CHECKINDEX":window("ITEM_CHECKINDEX",0x4f71b0),
             "ITEM_endExistItemsOne":window("ITEM_endExistItemsOne",5206688),
             "ITEM_initExistItemsOne":window("ITEM_initExistItemsOne",5208272),
             "ITEM_makeItemAndRegist":window("ITEM_makeItemAndRegist",5220304)}
    if len(names["ITEM_CHECKARRAYINDEX"])==1:windows["ITEM_CHECKARRAYINDEX"]=window("ITEM_CHECKARRAYINDEX")
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    def ins(key):
        lo,hi=windows[key]
        return list(cs.disasm(take(lo,hi-lo),lo))
    source={}
    for k,(lo,hi) in windows.items():
        source[k]=dict(window=[lo,hi],sha256=sha256(take(lo,hi-lo)).hexdigest(),
                       direct_calls=[dict(site=x.address,target=x.operands[0].imm,symbols=sorted(labels[x.operands[0].imm]))
                       for x in ins(k) if x.mnemonic=="call" and len(x.operands)==1 and x.operands[0].type==X86_OP_IMM],
                       absolute_memory_refs=sorted({o.mem.disp&0xffffffff for x in ins(k) for o in x.operands
                                                   if o.type==X86_OP_MEM and not o.mem.base and not o.mem.index}))
    symbols=data_symbols(raw)
    if allocation_source_root is not None:
        if not allocation_source_root.is_dir():
            raise ValueError("allocation source root is not a directory")
        quest_path=ROOT/".shared-governance/research/recovered/STONEAGE-QUEST29-SPIRIT-KING-EVENT69-SOURCE-R1.json"
        quest_raw=quest_path.read_bytes()
        quest_blob=sha1(b"blob "+str(len(quest_raw)).encode()+b"\0"+quest_raw).hexdigest()
        if quest_blob!="97edf42813e4457efcae3f28b58d15dead8aff03":
            raise ValueError("reward source receipt changed")
        reward,=[row for row in json.loads(quest_raw)["source_items"] if row["item_ID"]==19624]
        frontier={key:source[key] for key in ("ITEM_makeItemAndRegist","ITEM_initExistItemsOne")}
        addresses={address for contract in frontier.values() for address in contract["absolute_memory_refs"]}
        global_symbols={str(address):sorted(name for name, values in symbols.items()
                                           if address in values)
                        for address in sorted(addresses)}
        initializer=windows["ITEM_initExistItemsOne"][0]
        if not any(call["target"]==initializer for call in frontier["ITEM_makeItemAndRegist"]["direct_calls"]):
            raise ValueError("factory no longer reaches the initializer directly")
        return dict(schema="stoneage.pet.recovered25.reward_item_allocation_source.r1",
                    archive_sha256=cap.ARCHIVE_SHA, exe_sha256=cap.EXE_SHA,
                    source_quest_git_blob=quest_blob, item_id=reward["item_ID"],
                    receipted_rows=reward["source_rows"],
                    same_archive_tables=reward_source_rows(allocation_source_root,reward["source_rows"]),
                    factory_and_initializer=frontier, global_symbols=global_symbols,
                    original_factory_executed=False, original_item_source_rows_loaded=False,
                    historical_official_deployment_verified=False, official_closures=0, npc_locked=True)
    count_candidates=sorted(symbols["ITEM_UseItemnum"])
    count_global=count_candidates[0] if len(count_candidates)==1 and count_candidates[0] in source["ITEM_endExistItemsOne"]["absolute_memory_refs"] else None
    cpu=Uc(UC_ARCH_X86,UC_MODE_32);map_image(cpu,raw)
    cpu.mem_map(POOL,SIZE);cpu.mem_map(STACK,TOP-STACK)
    def put(addr,*v):cpu.mem_write(addr,struct.pack("<"+"I"*len(v),*(x&0xffffffff for x in v)))
    def get(addr):return struct.unpack("<I",cpu.mem_read(addr,4))[0]
    def reset():
        cpu.mem_write(POOL,bytes(SIZE));cpu.mem_write(STACK,bytes(TOP-STACK))
        put(PTR_GLOBAL,POOL);put(SIZE_GLOBAL,COUNT)
        if count_global is not None:put(count_global,0)
        cpu.mem_write(STACK+0x100,b"item_pool_fixture\0")
    allowed={k:v for k,v in windows.items() if k in ("ITEM_CHECKINDEX","ITEM_CHECKARRAYINDEX","ITEM_endExistItemsOne")}
    def invoke(key,args,*,release=False):
        sp=STACK+0xc000;put(sp,STOP,*args)
        for reg,v in ((UC_X86_REG_ESP,sp),(UC_X86_REG_EBP,0),(UC_X86_REG_EFLAGS,2),(UC_X86_REG_FPCW,0x037f)):cpu.reg_write(reg,v)
        before=bytes(cpu.mem_read(POOL,SIZE));before_count=get(count_global) if count_global is not None else None
        reads=[];blocked=[];trace=[]
        def hook(machine,addr,n,_):
            cur=machine.reg_read(UC_X86_REG_ESP);ret=get(cur)
            if release and addr==4384368 and ret==5206712:
                # Explicit fixture: there are no live player records referencing
                # this item. Do not generalize to stale/owned item release.
                trace.append(dict(name="controlled_zero_player_count",site=ret-5))
                machine.reg_write(UC_X86_REG_EAX,0);machine.reg_write(UC_X86_REG_ESP,cur+4);machine.reg_write(UC_X86_REG_EIP,ret);return
            if not any(lo<=addr and addr+n<=hi for lo,hi in allowed.values()):
                blocked.append(dict(address=addr,symbols=sorted(labels[addr])));machine.emu_stop()
        def read(machine,access,addr,n,value,_):
            if POOL<=addr and addr+n<=POOL+SIZE:reads.append([addr-POOL,n])
        def write(machine,access,addr,n,value,_):
            if not (STACK<=addr and addr+n<=TOP or POOL<=addr and addr+n<=POOL+SIZE or count_global is not None and addr==count_global and n==4):
                blocked.append(dict(kind="unadmitted_write",address=addr,size=n));machine.emu_stop()
        h=cpu.hook_add(UC_HOOK_CODE,hook);r=cpu.hook_add(UC_HOOK_MEM_READ,read);m=cpu.hook_add(UC_HOOK_MEM_WRITE,write)
        try:cpu.emu_start(allowed[key][0],STOP,count=10000)
        except UcError as e:blocked.append(dict(kind="cpu_fault",address=cpu.reg_read(UC_X86_REG_EIP),detail=str(e)))
        finally:
            for x in (h,r,m):cpu.hook_del(x)
        returned=cpu.reg_read(UC_X86_REG_EIP)==STOP and cpu.reg_read(UC_X86_REG_ESP)==sp+4
        after=bytes(cpu.mem_read(POOL,SIZE))
        changes=[]
        for off in range(0,SIZE,4):
            a,b=struct.unpack_from("<I",before,off)[0],struct.unpack_from("<I",after,off)[0]
            if a!=b:changes.append(dict(offset=off,before=a,after=b))
        return dict(returned=returned,result=cpu.reg_read(UC_X86_REG_EAX) if returned else None,
                    blocked=blocked,pool_reads=reads,pool_changes=changes,trace=trace,
                    count_before=before_count,count_after=get(count_global) if count_global is not None else None)
    def check(i):return invoke("ITEM_CHECKINDEX",(STACK+0x100,1,i))
    reset()
    empty=[check(i) for i in range(COUNT)]
    discovered=all(x["returned"] and x["result"]==0 and len(x["pool_reads"])==1 and not x["pool_changes"] for x in empty)
    offsets=[x["pool_reads"][0][0] for x in empty] if discovered else []
    stride=offsets[1]-offsets[0] if discovered else None
    linear=discovered and offsets[0]==0 and 0<stride<=SIZE//COUNT and offsets==[i*stride for i in range(COUNT)]
    out=dict(schema="stoneage.pet.recovered25.native_item_pool.r1",exe_sha256=cap.EXE_SHA,archive_sha256=cap.ARCHIVE_SHA,
             source_contract=source,prior_item_gate_blob="143725a934fdef7602055f0caf65243bc784ed58",
             pool_pointer_global=PTR_GLOBAL,pool_size_global=SIZE_GLOBAL,observed_count_symbol_candidates=count_candidates,
             verified_count_global=count_global,empty_checks=empty,linear_pool_stride_verified=bool(linear),observed_stride=stride,
             native_use_flag_verified=False,native_unreferenced_release_verified=False,
             original_factory_executed=False,original_item_source_rows_loaded=False,
             original_item_owner_mutation_verified=False,full_quest_execution_verified=False,
             historical_official_deployment_verified=False,official_closures=0,npc_locked=True)
    if not linear:return out
    for i,off in enumerate(offsets):
        if i%2:put(POOL+off,1)
    occupancy=[check(i) for i in range(COUNT)]
    valid=all(x["returned"] and x["result"]==i%2 and not x["pool_changes"] for i,x in enumerate(occupancy))
    out.update(occupancy_checks=occupancy,native_use_flag_verified=valid)
    if not valid or count_global is None:return out
    reset();idx=3;record=POOL+idx*stride
    put(record,1);put(count_global,1)
    result=invoke("ITEM_endExistItemsOne",(idx,STACK+0x100,1),release=True)
    check_after=check(idx)
    # Permit the native owner field reset as an observed change, not a guessed offset.
    released=result["returned"] and not result["blocked"] and result["count_after"]==0 and get(record)==0 and check_after["result"]==0
    released=released and all(idx*stride<=x["offset"]<(idx+1)*stride for x in result["pool_changes"])
    out.update(release_case=result,release_check_after=check_after,native_unreferenced_release_verified=bool(released))
    return out

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True);p.add_argument("--exe",type=Path,required=True)
    p.add_argument("--allocation-source-root",type=Path)
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe,a.allocation_source_root),sort_keys=True))
