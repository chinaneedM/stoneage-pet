"""Bounded native outer NPC_MsgDisp reward completion probe.

Selected original source block supplied via controlled argument loader. Actual
outer native instructions run, with only exact direct-call controlled returns.
No real allocation, flag mutation, network or original NPC conversation.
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
from tools.pet_recovered25_helper_npc_source_audit import QUEST_SHA, FIELD

ROOT=Path(__file__).resolve().parents[1]
ENTRY=4907408
STACK=0x21000000
STACK_SIZE=0x40000
STOP=STACK+0x3f000
NPC,ACTOR=2,1
GATE=b"ENDEV=4&ENDEV=69&NOWEV=70"
KNOWN={
    4908209:4917600,4913917:4917600,4916067:4917600,
    4908320:4784336,4909698:4784336,4914025:4784336,4916259:4784336,
    4908288:4783424,4909666:4783424,4911344:4783424,4913990:4783424,4916227:4783424,
}

def source_block(path):
    raw=path.read_bytes();assert sha256(raw).hexdigest()==QUEST_SHA
    lines=raw.splitlines()
    starts=[i for i,l in enumerate(lines) if l.startswith(b"TYPE:")]
    assert len(starts)==16 and starts[12]==111
    # Locate actual EventNo and EventEnd rather than guess a fixed line range.
    def fields(line):
        m=FIELD.fullmatch(line)
        return (m[1].lower(),m[2].strip()) if m else (None,None)
    start=next(i for i in range(starts[12],starts[11],-1) if fields(lines[i])[0]==b"eventno")
    end=next(i for i in range(starts[12]+1,starts[13]) if lines[i].strip()==b"EventEnd")
    rows=[(i,*fields(lines[i])) for i in range(start,end) if fields(lines[i])[0] is not None]
    table={k:v for i,k,v in rows}
    assert table[b"type"]==b"ACCEPT" and table[b"eventno"]==b"-1" and table[b"event"]==GATE
    assert table[b"getpet"]==b"1479" and table[b"getitem"]==b"19624" and table[b"endsetflg"]==b"70"
    # No original dialogue bytes appear in the report. They remain only in
    # the ephemeral in-memory fixture used by native code.
    block=b"\n".join(lines[start:end])+b"\n"
    return block,table,dict(start_line=start+1,end_line=end+1,source_sha256=QUEST_SHA,
        fields=[dict(line=i+1,key=k.decode("ascii"),value_bytes=len(v),value_sha256=sha256(v).hexdigest()) for i,k,v in rows],
        thanksmsg_nonempty=bool(table.get(b"thanksmsg")))

def derive(archive,exe,quest_file):
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    from unicorn import Uc,UcError,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
    from unicorn.x86_const import (UC_X86_REG_EAX,UC_X86_REG_EIP,UC_X86_REG_ESP,
        UC_X86_REG_EBP,UC_X86_REG_EFLAGS,UC_X86_REG_FPCW)
    raw=exe.read_bytes();_,take,_,_,_=cap.original_image(raw,cap.SYMBOLS)
    cap.verify_archive(archive,json.loads(cap.REPORT.read_bytes())["source_member"],raw)
    block,table,witness=source_block(quest_file)
    labels=defaultdict(set);starts=defaultdict(set);names=defaultdict(set)
    for name,va,kind,storage,section in code_symbols(raw):
        key=name.lstrip("_").split("@",1)[0]
        labels[va].add(key);names[key].add((va,section))
        if name.startswith("_") and (kind&0x20 or storage in (2,3)):starts[section].add(va)
    def window(name,expected):
        lo,section=next(iter(names[name]));assert len(names[name])==1 and lo==expected
        hi=min(x for x in starts[section] if x>lo);assert 0<hi-lo<=65536
        return lo,hi
    lo,hi=window("NPC_MsgDisp",ENTRY)
    stack_window=window("chkstk",5614944)
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    calls={(x.address,x.operands[0].imm) for x in cs.disasm(take(lo,hi-lo),lo)
        if x.mnemonic=="call" and len(x.operands)==1 and x.operands[0].type==X86_OP_IMM}
    assert all((k,v) in calls for k,v in KNOWN.items())
    allowed={"getfdFromCharaIndex","NPC_Util_GetArgStr","getStringFromIndexWithDelim_body",
             "NPC_Util_GetStrFromStrWithDelim","strstr","atoi","CHAR_setWorkInt",
             "NPC_EventCheckFlg","NPC_ExChangeManEventCheck","strcpysafe","NPC_AcceptDel",
             "NPC_EventSetFlg","NPC_NowEventSetFlgCls","strlen","strcmp","strchr"}
    adapters={(site+5,dest):name for site,dest in calls for name in labels[dest] if name in allowed}
    def execute(num,accept_ok):
        cpu=Uc(UC_ARCH_X86,UC_MODE_32);map_image(cpu,raw);cpu.mem_map(STACK,STACK_SIZE)
        def put(addr,*v):cpu.mem_write(addr,struct.pack("<"+"I"*len(v),*(x&0xffffffff for x in v)))
        def get(addr,n=1):return struct.unpack("<"+"I"*n,cpu.mem_read(addr,n*4))
        def cstr(addr):
            out=bytearray()
            for i in range(16384):
                b=bytes(cpu.mem_read(addr+i,1))
                if b==b"\0":return bytes(out)
                out+=b
            raise ValueError("unbounded string")
        def write(addr,value,capacity):
            assert STACK<=addr and len(value)+1<=capacity<=STACK+STACK_SIZE-addr
            cpu.mem_write(addr,value+b"\0")
        sp=STACK+0x30000;put(sp,STOP,NPC,ACTOR,num)
        for reg,v in ((UC_X86_REG_ESP,sp),(UC_X86_REG_EBP,0),(UC_X86_REG_EFLAGS,2),(UC_X86_REG_FPCW,0x037f)):cpu.reg_write(reg,v)
        trace=[];blocked=[]
        def hook(machine,addr,n,_):
            current=machine.reg_read(UC_X86_REG_ESP);ret,=get(current)
            name=adapters.get((ret,addr))
            if name:
                a,b,c,d,e=get(current+4,5);event=dict(name=name,site=ret-5);v=0
                if name=="getfdFromCharaIndex":
                    assert a==ACTOR;v=7
                elif name=="NPC_Util_GetArgStr":
                    assert a==NPC
                    write(b,block+b"EventEnd\n",c);v=b
                elif name=="getStringFromIndexWithDelim_body":
                    source,delimiter=cstr(a),cstr(b)
                    parts=source.split(delimiter)
                    valid=1<=c<=len(parts) and bool(parts[c-1].strip())
                    write(d,parts[c-1] if valid else b"",e);v=int(valid)
                    event.update(index=c,delimiter_sha256=sha256(delimiter).hexdigest(),found=valid)
                elif name=="NPC_Util_GetStrFromStrWithDelim":
                    # Query field names only; never emit values or dialogue.
                    key=cstr(b).lower()
                    assert key.isascii() and len(key)<=80
                    source=cstr(a)
                    assert source==block or source.strip()==block.strip()
                    val=table.get(key)
                    if val is not None:write(c,val,d);v=c
                    event.update(key=key.decode("ascii"),found=val is not None,nonempty=bool(val))
                elif name=="strstr":
                    i=cstr(a).find(cstr(b));v=a+i if i>=0 else 0
                elif name=="strchr":
                    i=(cstr(a)+b"\0").find(bytes([b&255]));v=a+i if i>=0 else 0
                elif name=="strlen":v=len(cstr(a))
                elif name=="strcmp":
                    aa,bb=cstr(a),cstr(b);v=(aa>bb)-(aa<bb)
                elif name=="atoi":
                    import re
                    m=re.match(rb"\s*[+-]?\d+",cstr(a));v=int(m[0]) if m else 0
                elif name=="strcpysafe":
                    value=cstr(c)[:max(0,b-1)]
                    write(a,value,b);v=len(value)
                elif name=="CHAR_setWorkInt":
                    assert c==ACTOR and addr==4382256
                    event.update(field=d,value=e)
                elif name=="NPC_EventCheckFlg":
                    assert a==ACTOR and b==0xffffffff
                    v=0
                elif name=="NPC_ExChangeManEventCheck":
                    assert (a,b)==(NPC,ACTOR);v=1
                elif name=="NPC_AcceptDel":
                    assert (a,b)==(NPC,ACTOR)
                    v=int(accept_ok);event.update(mode=c,controlled_success=accept_ok)
                else:
                    assert a==ACTOR
                    event.update(flag=b)
                trace.append(event)
                machine.reg_write(UC_X86_REG_EAX,v&0xffffffff)
                machine.reg_write(UC_X86_REG_ESP,current+4);machine.reg_write(UC_X86_REG_EIP,ret)
                return
            if not (lo<=addr and addr+n<=hi or stack_window[0]<=addr and addr+n<=stack_window[1]):
                blocked.append(dict(kind="unadmitted_dependency",address=addr,symbols=sorted(labels[addr])));machine.emu_stop()
        def write_hook(machine,access,addr,n,value,_):
            if not STACK<=addr or addr+n>STACK+STACK_SIZE:
                blocked.append(dict(kind="unadmitted_write",address=addr,size=n));machine.emu_stop()
        h=cpu.hook_add(UC_HOOK_CODE,hook);m=cpu.hook_add(UC_HOOK_MEM_WRITE,write_hook)
        try:cpu.emu_start(ENTRY,STOP,count=100000)
        except UcError as ex:blocked.append(dict(kind="cpu_fault",address=cpu.reg_read(UC_X86_REG_EIP),detail=str(ex)))
        finally:cpu.hook_del(h);cpu.hook_del(m)
        returned=cpu.reg_read(UC_X86_REG_EIP)==STOP and cpu.reg_read(UC_X86_REG_ESP)==sp+4
        if not returned and not blocked:blocked.append(dict(kind="instruction_budget",address=cpu.reg_read(UC_X86_REG_EIP)))
        return dict(num=num,accept_fixture=accept_ok,returned=returned,blocked=blocked,trace=trace,
                    accept_calls=[x for x in trace if x["name"]=="NPC_AcceptDel"],
                    end_calls=[x for x in trace if x["name"]=="NPC_EventSetFlg"],
                    now_clear_calls=[x for x in trace if x["name"]=="NPC_NowEventSetFlgCls"])
    cases=[execute(num,ok) for num in (8,2) for ok in (False,True)]
    return dict(schema="stoneage.pet.recovered25.helper718_native_outer_completion.r1",
        exe_sha256=cap.EXE_SHA,archive_sha256=cap.ARCHIVE_SHA,source_witness=witness,
        native_window=[lo,hi],native_window_sha256=sha256(take(lo,hi-lo)).hexdigest(),
        accepted_static_edges_verified=len(KNOWN),cases=cases,
        selected_source_block_controlled=True,accept_and_flag_setters_controlled=True,
        actual_item_allocation_executed=False,actual_flag_mutation_executed=False,
        native_npc_conversation_verified=False,full_quest_execution_verified=False,
        historical_official_deployment_verified=False,official_closures=0,npc_locked=True)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True);p.add_argument("--exe",type=Path,required=True)
    p.add_argument("--quest-file",type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe,a.quest_file),sort_keys=True))
