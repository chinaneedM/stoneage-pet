"""Bounded recovered25 event flag replay for the helper718 quest only.

Actual native setters run against controlled character records. An unadmitted
side-effect is a stop, not a synthetic return. Locate predicate token references
separately; static references do not establish predicate truth or quest access.
"""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import struct

from tools import stoneage_capture_roster_source as cap
from tools.pet_recovered25_wild_birth_replay import map_image
from tools.pet_recovered25_wild_birth_preflight import code_symbols
from tools.stoneage_recovered25_enemy_exp_binary_preflight import sections

ROOT=Path(__file__).resolve().parents[1]
POOL=0x20000000
STACK=0x21000000
STOP=STACK+0x7000
ACTOR=1
N=5
NOW_SET=0x48fcc0
NOW_CLEAR=0x48fd40
END_SET=0x4900d0
FLAGS=(4,69,70)
SETTERS={"NPC_NowEventSetFlg":NOW_SET,"NPC_NowEventSetFlgCls":NOW_CLEAR,
         "NPC_EventSetFlg":END_SET}
GRAPH_SHA="090f70515cac855945fc9c23195870ac11196d3dc9776878bbd0584a9ac1f411"
INITIAL_DIAGNOSTIC_RAW_SHA="b35033c174f589bbd7f2b76a52e6833eed066dd137628a69249ac3d8a4ca7690"
EXPECTED_TARGET_MASKS={4:(296,16),69:(304,32),70:(304,64)}


def derive(archive,exe):
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_REG_EBP
    from unicorn import Uc,UcError,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
    from unicorn.x86_const import (UC_X86_REG_EAX,UC_X86_REG_EIP,UC_X86_REG_ESP,
        UC_X86_REG_EBP,UC_X86_REG_EFLAGS,UC_X86_REG_FPCW)
    raw=exe.read_bytes()
    _,take,_,_,_=cap.original_image(raw,cap.SYMBOLS)
    cap.verify_archive(archive,json.loads(cap.REPORT.read_bytes())["source_member"],raw)
    graph_bytes=(ROOT/"evidence/source-screen/recovered25-helper718-event-prerequisites.json").read_bytes()
    assert sha256(graph_bytes).hexdigest()==GRAPH_SHA
    graph=json.loads(graph_bytes)
    assert graph["reward_template"]==718 and graph["reward_instance"]==1479
    assert {(x["kind"],x["flag"]) for x in graph["gate_terms"]}=={("ENDEV",4),("ENDEV",69),("NOWEV",70)}
    starts=defaultdict(set)
    names=defaultdict(set)
    labels=defaultdict(set)
    for name,va,kind,storage,section in code_symbols(raw):
        key=name.lstrip("_").split("@",1)[0]
        names[key].add((va,section))
        labels[va].add(key)
        if name.startswith("_") and (kind&0x20 or storage in (2,3)):
            starts[section].add(va)

    def window(name,expected=None):
        entries=names[name]
        assert len(entries)==1,(name,entries)
        lo,section=next(iter(entries))
        if expected is not None: assert lo==expected
        hi=min(v for v in starts[section] if v>lo)
        assert 0<hi-lo<=65536
        return lo,hi

    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    setter_windows={name:window(name,va) for name,va in SETTERS.items()}
    windows=tuple(setter_windows.values())+((0x42d960,0x42d998),
        (0x42db90,0x42dbac),(0x42dc30,0x42deda))
    facts={}
    for name,(lo,hi) in setter_windows.items():
        ins=list(cs.disasm(take(lo,hi-lo),lo))
        calls=[dict(site=x.address,target=x.operands[0].imm,
                    symbols=sorted(labels[x.operands[0].imm]))
               for x in ins if x.mnemonic=="call" and len(x.operands)==1
               and x.operands[0].type==X86_OP_IMM]
        stack_offsets=sorted({op.mem.disp for x in ins for op in x.operands
                  if op.type==X86_OP_MEM and op.mem.base==X86_REG_EBP and op.mem.disp>=8})
        facts[name]=dict(window=[lo,hi],window_sha256=sha256(take(lo,hi-lo)).hexdigest(),
                         positive_ebp_offsets=stack_offsets,direct_calls=calls)

    cpu=Uc(UC_ARCH_X86,UC_MODE_32);map_image(cpu,raw)
    pool_size=(N*cap.CHAR_STRIDE+4095)&~4095
    cpu.mem_map(POOL,pool_size);cpu.mem_map(STACK,0x8000)
    def put(addr,*v):
        cpu.mem_write(addr,struct.pack("<"+"I"*len(v),*(x&0xffffffff for x in v)))
    def rec(i):return POOL+i*cap.CHAR_STRIDE
    def reset():
        cpu.mem_write(POOL,bytes(pool_size));cpu.mem_write(STACK,bytes(0x8000))
        put(0x5ab500,N);put(0x6c63f0,POOL)
        for i in range(N):
            put(rec(i),1);put(rec(i)+4+54*4,1);put(rec(i)+4+8*4,1)
    def replay(name,flag,actor=ACTOR):
        entry=SETTERS[name]
        before=bytes(cpu.mem_read(POOL,N*cap.CHAR_STRIDE))
        sp=STACK+0x4000
        # Controlled calling convention hypothesis: first argument actor,
        # second flag. Verify actual actor/bit changes rather than assume.
        put(sp,STOP,actor,flag,0,0)
        for reg,val in ((UC_X86_REG_ESP,sp),(UC_X86_REG_EBP,0),
                        (UC_X86_REG_EFLAGS,2),(UC_X86_REG_FPCW,0x037f)):
            cpu.reg_write(reg,val)
        blocked=[];visited=set();native_io=[];pending_getters={}
        def code_hook(machine,addr,n,_):
            if addr in pending_getters:
                event=pending_getters.pop(addr)
                event["returned_eax"]=machine.reg_read(UC_X86_REG_EAX)
                native_io.append(event)
            if addr in (0x42db90,0x42dcf0):
                current_sp=machine.reg_read(UC_X86_REG_ESP)
                call_return,=struct.unpack("<I",machine.mem_read(current_sp,4))
                if addr==0x42db90:
                    args=struct.unpack("<II",machine.mem_read(current_sp+4,8))
                    pending_getters[call_return]=dict(kind="getInt",call_return=call_return,first_two_stack_words=list(args))
                else:
                    args=struct.unpack("<IIIII",machine.mem_read(current_sp+4,20))
                    native_io.append(dict(kind="setInt",call_return=call_return,stack_words_3_to_5=list(args[2:])))
            if not any(lo<=addr and addr+n<=hi for lo,hi in windows):
                blocked.append(dict(kind="unadmitted_dependency",address=addr,
                                    symbols=sorted(labels[addr])))
                machine.emu_stop()
            elif addr in SETTERS.values() or addr in (0x42db90,0x42dcf0):
                visited.add(addr)
        def write_hook(machine,access,addr,size,value,_):
            if not (POOL<=addr and addr+size<=POOL+N*cap.CHAR_STRIDE or
                    STACK<=addr and addr+size<=STACK+0x8000):
                blocked.append(dict(kind="unadmitted_write",address=addr,size=size))
                machine.emu_stop()
        h=cpu.hook_add(UC_HOOK_CODE,code_hook);m=cpu.hook_add(UC_HOOK_MEM_WRITE,write_hook)
        try:
            cpu.emu_start(entry,STOP,count=5000)
        except UcError as exc:
            blocked.append(dict(kind="cpu_fault",address=cpu.reg_read(UC_X86_REG_EIP),detail=str(exc)))
        finally:
            cpu.hook_del(h);cpu.hook_del(m)
        returned=cpu.reg_read(UC_X86_REG_EIP)==STOP and cpu.reg_read(UC_X86_REG_ESP)==sp+4
        if not returned and not blocked:
            blocked.append(dict(kind="instruction_budget",address=cpu.reg_read(UC_X86_REG_EIP)))
        after=bytes(cpu.mem_read(POOL,N*cap.CHAR_STRIDE))
        changes=[]
        for i in range(N):
            a=before[i*cap.CHAR_STRIDE:(i+1)*cap.CHAR_STRIDE]
            b=after[i*cap.CHAR_STRIDE:(i+1)*cap.CHAR_STRIDE]
            for k in range(0,len(a)-3,4):
                old,new=struct.unpack_from("<I",a,k)[0],struct.unpack_from("<I",b,k)[0]
                if old!=new:
                    changes.append(dict(actor=i,offset=k,before=old,after=new,xor=old^new))
        return dict(function=name,actor=actor,flag=flag,returned=returned,
                    blocked=blocked,changed_words=changes,executed_entries=sorted(visited),
                    native_integer_access_trace=native_io)

    cases=[];now_checks=[]
    for flag in FLAGS:
        reset()
        a=replay("NPC_NowEventSetFlg",flag)
        b=replay("NPC_NowEventSetFlg",flag)
        c=replay("NPC_NowEventSetFlgCls",flag)
        d=replay("NPC_NowEventSetFlgCls",flag)
        e=replay("NPC_NowEventSetFlgCls",flag)
        cases.extend([a,b,c,d,e])
        offset,mask=EXPECTED_TARGET_MASKS[flag]
        def expected(before,after,actor=ACTOR):
            return [dict(actor=actor,offset=offset,before=before,after=after,xor=before^after)]
        ok=(all(z["returned"] and not z["blocked"] for z in (a,b,c,d,e))
            and a["changed_words"]==expected(0,mask)
            and not b["changed_words"]
            and c["changed_words"]==expected(mask,0)
            and d["changed_words"]==expected(0,mask)
            and e["changed_words"]==expected(mask,0))
        assert ok, ("initial actual toggle counterexample not reproduced", flag, a,b,c,d,e)
        now_checks.append(dict(flag=flag,setting_idempotent=True,named_clear_toggles_bit=True,
                               offset=offset,mask=mask))
    reset()
    # Set adjacent bits in a common word and one in a different word; toggle
    # only 69, leave the other two untouched, then exercise actor isolation.
    coexist=[]
    for function,flag,actor,offset,before,after in (
        ("NPC_NowEventSetFlg",4,1,296,0,16),
        ("NPC_NowEventSetFlg",69,1,304,0,32),
        ("NPC_NowEventSetFlg",70,1,304,32,96),
        ("NPC_NowEventSetFlgCls",69,1,304,96,64),
        ("NPC_NowEventSetFlg",69,2,304,0,32),
        ("NPC_NowEventSetFlgCls",70,1,304,64,0),
        ("NPC_NowEventSetFlgCls",69,2,304,32,0),
    ):
        result=replay(function,flag,actor)
        assert result["returned"] and not result["blocked"]
        assert result["changed_words"]==[dict(actor=actor,offset=offset,before=before,after=after,xor=before^after)]
        coexist.append(result)
    end_cases=[]
    for flag in FLAGS:
        reset()
        result=replay("NPC_EventSetFlg",flag)
        end_cases.append(result)
        # The exact original AddFMAdv is not executed/stubbed. Retain the
        # source getter trace and the record snapshot at the stop boundary.
        assert not result["returned"] and result["blocked"], result
    cases.extend(end_cases)
    # Predicate references: locate token literals in actual mapped sections,
    # then decode only named relevant NPC routines. No original strings or
    # instruction bytes are included in the report.
    base,section_rows=sections(raw)
    tokens={}
    for _,rva,size,offset,_ in section_rows:
        payload=raw[offset:offset+size]
        for token in (b"ENDEV",b"NOWEV"):
            pos=payload.find(token)
            while pos>=0:
                suffix=payload[pos+len(token):pos+len(token)+1]
                if suffix in (b"\0",b"=",b":"):
                    tokens[base+rva+pos]=token.decode("ascii")
                pos=payload.find(token,pos+1)
    candidates=sorted(name for name in names if name.startswith("NPC_")
                      and any(k in name.lower() for k in ("event","flg","check","msgdisp"))
                      and len(names[name])==1)
    assert len(candidates)<=256
    references=[];scanned=0
    for name in candidates:
        try:lo,hi=window(name)
        except (AssertionError,ValueError):continue
        scanned+=1
        for x in cs.disasm(take(lo,hi-lo),lo):
            for op in x.operands:
                value=op.imm if op.type==X86_OP_IMM else None
                if value in tokens:
                    references.append(dict(function=name,entry=lo,reference_va=x.address,
                                           token=tokens[value]))
    return dict(schema="stoneage.pet.recovered25.helper718_native_flags.r2",
        source_exe_sha256=cap.EXE_SHA,archive_sha256=cap.ARCHIVE_SHA,
        prior_graph_sha256=GRAPH_SHA,flags=list(FLAGS),setter_source_facts=facts,
        controlled_argument_order=["actor","flag"],native_cases=cases,
        now_flag_checks=now_checks,initial_diagnostic_raw_sha256=INITIAL_DIAGNOSTIC_RAW_SHA,
        all_target_now_flag_set_idempotent_verified=True,
        all_target_named_clear_toggles_verified=True,
        named_clear_is_idempotent=False,coexistence_and_actor_isolation_cases=coexist,
        coexistence_and_actor_isolation_verified=True,
        end_flag_setter_boundary_cases=end_cases,
        predicate_token_addresses=[dict(address=k,token=v) for k,v in sorted(tokens.items())],
        predicate_candidate_functions_scanned=scanned,predicate_token_references=references,
        predicate_truth_verified=False,end_flag_semantics_verified=False,
        natural_quest_prerequisites_verified=False,full_quest_execution_verified=False,
        historical_official_deployment_verified=False,full_original_process_started=False,
        original_assets_published=False,official_closures=0,npc_locked=True)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe),sort_keys=True))
