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
    block=b"|".join(lines[start:end])+b"|"
    return block,table,dict(start_line=start+1,end_line=end+1,source_sha256=QUEST_SHA,
        fields=[dict(line=i+1,key=k.decode("ascii"),value_bytes=len(v),value_sha256=sha256(v).hexdigest()) for i,k,v in rows],
        thanksmsg_nonempty=bool(table.get(b"thanksmsg")))

def derive(archive,exe,quest_file,*,native_flags=False):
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
    reader=window("NPC_Util_GetStrFromStrWithDelim",4780992)
    reader_calls={(x.address,x.operands[0].imm) for x in cs.disasm(take(reader[0],reader[1]-reader[0]),reader[0])
                  if x.mnemonic=="call" and len(x.operands)==1 and x.operands[0].type==X86_OP_IMM}
    allowed={"getfdFromCharaIndex","NPC_Util_GetArgStr","getStringFromIndexWithDelim_body",
             "strstr","atoi","CHAR_setWorkInt","CHAR_getWorkInt",
             "NPC_EventCheckFlg","NPC_ExChangeManEventCheck","strcpysafe","NPC_AcceptDel",
             "NPC_EventSetFlg","NPC_NowEventSetFlgCls","strlen","strcmp","strchr",
             "strncmp","strcpy","strncpy","memcpy","memset"}
    adapters={(site+5,dest):name for site,dest in calls|reader_calls for name in labels[dest] if name in allowed}
    reader_sites={site+5 for site,dest in calls if dest==reader[0]}
    flag_windows=()
    if native_flags:
        from tools.pet_recovered25_helper718_native_predicates import END_FIELDS,NOW_FIELDS
        flag_windows=(window("NPC_EventSetFlg",4784336),(0x42d960,0x42d998),
                      (0x42db90,0x42dbac),(0x42dc30,0x42deda))
        prior=(ROOT/"evidence/source-screen/recovered25-helper718-native-outer-completion.json").read_bytes()
        assert sha256(prior).hexdigest()=="160ea80d10e354cb9ae921bb11e5148e13896841afaddbf60c102dfb886067f1"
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
        if native_flags:
            pool=0x20000000;n=5;size=(n*cap.CHAR_STRIDE+4095)&~4095
            cpu.mem_map(pool,size)
            put(0x5ab500,n);put(0x6c63f0,pool)
            for i in range(n):
                rec=pool+i*cap.CHAR_STRIDE
                put(rec,1);put(rec+4+54*4,1);put(rec+4+8*4,1)
                for flags,fields in (({4,69},END_FIELDS),({70},NOW_FIELDS)):
                    for flag in flags:
                        field,mask=fields[flag];address=rec+4+4*field
                        put(address,get(address)[0]|mask)
            before=bytes(cpu.mem_read(pool,n*cap.CHAR_STRIDE))
        sp=STACK+0x30000;put(sp,STOP,NPC,ACTOR,num)
        for reg,v in ((UC_X86_REG_ESP,sp),(UC_X86_REG_EBP,0),(UC_X86_REG_EFLAGS,2),(UC_X86_REG_FPCW,0x037f)):cpu.reg_write(reg,v)
        trace=[];blocked=[];pending_readers={};work={}
        def hook(machine,addr,n,_):
            if addr in pending_readers:
                key,dest=pending_readers.pop(addr)
                found=machine.reg_read(UC_X86_REG_EAX)!=0
                value=cstr(dest) if found else b""
                trace.append(dict(name="native_field_lookup_return",site=addr-5,key=key.decode("ascii"),found=found,
                                  value_sha256=sha256(value).hexdigest() if found else None,value_bytes=len(value)))
            current=machine.reg_read(UC_X86_REG_ESP);ret,=get(current)
            if addr==reader[0] and ret in reader_sites:
                a,b,c,d=get(current+4,4);key=cstr(b)
                assert key.isascii() and len(key)<=80 and cstr(a)==block
                pending_readers[ret]=(key,c)
            name=adapters.get((ret,addr))
            if native_flags and name=="NPC_EventSetFlg":
                a,b=get(current+4,2);assert (a,b)==(ACTOR,70)
                trace.append(dict(name=name,site=ret-5,flag=b,native_execution=True))
                name=None
            if native_flags and addr==4783952:
                assert ret==4784486
                trace.append(dict(name="controlled_AddFMAdv_return",site=ret-5))
                machine.reg_write(UC_X86_REG_EAX,0)
                machine.reg_write(UC_X86_REG_ESP,current+4);machine.reg_write(UC_X86_REG_EIP,ret)
                return
            if name:
                a,b,c,d,e=get(current+4,5);event=dict(name=name,site=ret-5);v=0
                if name=="getfdFromCharaIndex":
                    assert a==ACTOR;v=7
                elif name=="NPC_Util_GetArgStr":
                    assert a==NPC
                    write(b,block+b"EventEnd|",c);v=b
                elif name=="getStringFromIndexWithDelim_body":
                    source,delimiter=cstr(a),cstr(b)
                    parts=source.split(delimiter)
                    valid=1<=c<=len(parts) and bool(parts[c-1].strip())
                    write(d,parts[c-1] if valid else b"",e);v=int(valid)
                    event.update(index=c,delimiter_sha256=sha256(delimiter).hexdigest(),found=valid)
                elif name=="strstr":
                    i=cstr(a).find(cstr(b));v=a+i if i>=0 else 0
                elif name=="strchr":
                    i=(cstr(a)+b"\0").find(bytes([b&255]));v=a+i if i>=0 else 0
                elif name=="strlen":v=len(cstr(a))
                elif name in ("strcmp","strncmp"):
                    aa,bb=cstr(a),cstr(b)
                    if name=="strncmp":aa,bb=aa[:c],bb[:c]
                    v=(aa>bb)-(aa<bb)
                elif name in ("strcpy","strncpy","memcpy","memset"):
                    assert STACK<=a<STACK+STACK_SIZE
                    if name=="strcpy":payload=cstr(b)+b"\0"
                    else:
                        assert c<=STACK+STACK_SIZE-a
                        if name=="strncpy":payload=cstr(b)[:c].ljust(c,b"\0")
                        elif name=="memcpy":payload=bytes(cpu.mem_read(b,c))
                        else:payload=bytes([b&255])*c
                    assert a+len(payload)<=STACK+STACK_SIZE
                    cpu.mem_write(a,payload);v=a
                elif name=="atoi":
                    import re
                    m=re.match(rb"\s*[+-]?\d+",cstr(a));v=int(m[0]) if m else 0
                elif name=="strcpysafe":
                    value=cstr(c)[:max(0,b-1)]
                    write(a,value,b);v=len(value)
                elif name=="CHAR_setWorkInt":
                    assert c==ACTOR and addr==4382256
                    work[(c,d)]=e;event.update(field=d,value=e)
                elif name=="CHAR_getWorkInt":
                    assert c in (NPC,ACTOR) and addr==4382144
                    v=work.get((c,d),0);event.update(actor=c,field=d,value=v)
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
            if not (lo<=addr and addr+n<=hi or stack_window[0]<=addr and addr+n<=stack_window[1] or reader[0]<=addr and addr+n<=reader[1] or any(a<=addr and addr+n<=b for a,b in flag_windows)):
                blocked.append(dict(kind="unadmitted_dependency",address=addr,symbols=sorted(labels[addr])));machine.emu_stop()
        def write_hook(machine,access,addr,n,value,_):
            if not (STACK<=addr and addr+n<=STACK+STACK_SIZE or native_flags and pool<=addr and addr+n<=pool+5*cap.CHAR_STRIDE):
                blocked.append(dict(kind="unadmitted_write",address=addr,size=n));machine.emu_stop()
        h=cpu.hook_add(UC_HOOK_CODE,hook);m=cpu.hook_add(UC_HOOK_MEM_WRITE,write_hook)
        try:cpu.emu_start(ENTRY,STOP,count=100000)
        except UcError as ex:blocked.append(dict(kind="cpu_fault",address=cpu.reg_read(UC_X86_REG_EIP),detail=str(ex)))
        finally:cpu.hook_del(h);cpu.hook_del(m)
        returned=cpu.reg_read(UC_X86_REG_EIP)==STOP and cpu.reg_read(UC_X86_REG_ESP)==sp+4
        if not returned and not blocked:blocked.append(dict(kind="instruction_budget",address=cpu.reg_read(UC_X86_REG_EIP)))
        result=dict(num=num,accept_fixture=accept_ok,returned=returned,blocked=blocked,trace=trace,
                    accept_calls=[x for x in trace if x["name"]=="NPC_AcceptDel"],
                    end_calls=[x for x in trace if x["name"]=="NPC_EventSetFlg"],
                    now_clear_calls=[x for x in trace if x["name"]=="NPC_NowEventSetFlgCls"])
        if native_flags:
            after=bytes(cpu.mem_read(pool,5*cap.CHAR_STRIDE))
            rec=pool+ACTOR*cap.CHAR_STRIDE
            changes=[]
            for i in range(5):
                a=i*cap.CHAR_STRIDE
                for off in range(0,cap.CHAR_STRIDE-3,4):
                    old,new=struct.unpack_from("<I",before,a+off)[0],struct.unpack_from("<I",after,a+off)[0]
                    if old!=new:changes.append(dict(actor=i,offset=off,before=old,after=new))
            result.update(record_changes=changes,actor_end69_word=get(rec+4+4*69)[0],
                          actor_now70_word=get(rec+4+4*75)[0],
                          other_actor_records_unchanged=all(before[i*cap.CHAR_STRIDE:(i+1)*cap.CHAR_STRIDE]==after[i*cap.CHAR_STRIDE:(i+1)*cap.CHAR_STRIDE] for i in range(5) if i!=ACTOR))
        return result
    cases=[execute(num,ok) for num in ((8,88) if native_flags else (8,88,2)) for ok in (False,True)]
    if native_flags:
        for x in cases:
            expected=[dict(actor=ACTOR,offset=280,before=32,after=96)] if x["accept_fixture"] else []
            assert x["record_changes"]==expected,x
            assert x["actor_end69_word"]==(96 if x["accept_fixture"] else 32) and x["actor_now70_word"]==64
            assert x["other_actor_records_unchanged"] and not x["now_clear_calls"]
            assert len(x["end_calls"])==int(x["accept_fixture"])
            assert x["returned"] or x["num"]==88 and x["accept_fixture"] and x["blocked"]==[dict(kind="unadmitted_dependency",address=4356592,symbols=["lssproto_WN_send"])]
        return dict(schema="stoneage.pet.recovered25.helper718_native_completion_flags.r1",exe_sha256=cap.EXE_SHA,archive_sha256=cap.ARCHIVE_SHA,
            source_witness=witness,cases=cases,native_outer_and_end_setter_executed=True,
            controlled_accept_return=True,controlled_AddFMAdv_return=True,original_network_notification_executed=False,
            real_native_flag_record_mutation_verified=True,actual_item_allocation_executed=False,
            full_quest_execution_verified=False,historical_official_deployment_verified=False,official_closures=0,npc_locked=True)
    return dict(schema="stoneage.pet.recovered25.helper718_native_outer_completion.r2",
        prior_exact_key_diagnostic_sha256="0ebdd4d9de1ecf3589968a5b7dbdd00ded4d9403b3ac4b07f90cd783a908b547",
        native_field_lookup_window=list(reader),native_field_lookup_actual_instructions=True,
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
    p.add_argument("--native-flags",action="store_true")
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe,a.quest_file,native_flags=a.native_flags),sort_keys=True))
