"""Verify source-native round reset and action readiness boundaries.

Original AllCharaCWaitSet executes on isolated observed battle layout. No
original battle process or command-loop execution claim. Original CommandWait,
Command and Battling windows are statically screened; descendant source is
a hypothesis, not used as an executable substitute.
"""
import argparse,json,struct
from collections import defaultdict,Counter
from hashlib import sha256
from pathlib import Path
from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_wild_birth_preflight import code_symbols
from tools.pet_recovered25_wild_birth_replay import map_image

def derive(archive,exe):
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
    from unicorn.x86_const import UC_X86_REG_EAX,UC_X86_REG_EIP,UC_X86_REG_ESP,UC_X86_REG_EFLAGS
    raw=exe.read_bytes()
    capture.verify_archive(archive,json.loads(capture.REPORT.read_bytes())["source_member"],raw)
    _,take,*_=capture.original_image(raw,capture.SYMBOLS)
    names=defaultdict(set);starts=defaultdict(set);sections={}
    for n,a,k,st,s in code_symbols(raw):
        if n==".text":continue
        names[a].add(n.lstrip("_"));sections[a]=s
        if n.startswith("_") and (k&32 or st in (2,3)):starts[s].add(a)
    def entry(n):
        a,=[a for a,v in names.items() if n in v]
        return a
    def window(n):
        a=entry(n);b=min(v for v in starts[sections[a]] if v>a)
        assert 0<b-a<=262144
        return a,b
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    screens={};call_sites={}
    for n in ("BATTLE_AllCharaCWaitSet","BATTLE_CommandWait","BATTLE_Command","BATTLE_Battling"):
        try:lo,hi=window(n)
        except (ValueError,AssertionError) as e:
            screens[n]={"unresolved":str(e)};continue
        body=take(lo,hi-lo);ins=list(cs.disasm(body,lo))
        assert ins and ins[-1].address+ins[-1].size==hi
        calls=[];hits=[]
        def row(i):return {"site":i.address,"op":i.mnemonic,"operands":i.op_str}
        for p,i in enumerate(ins):
            if i.mnemonic!="call" or i.operands[0].type!=X86_OP_IMM:continue
            dest=i.operands[0].imm;labels=sorted(names[dest])
            calls.append({"site":i.address,"return":i.address+i.size,"labels":labels,"target":dest})
            if any(x in labels for x in ("CHAR_getWorkInt","CHAR_setWorkInt","CHAR_CHECKINDEX",
                                        "BATTLE_IsCharge","BATTLE_CommandWait","BATTLE_ai_all",
                                        "BATTLE_Battling","BATTLE_PreCommandSeq")):
                hits.append({"site":i.address,"labels":labels,"before":[row(x) for x in ins[max(0,p-10):p]],
                             "after":[row(x) for x in ins[p+1:p+8]]})
        screens[n]={"start":lo,"end":hi,"sha256":sha256(body).hexdigest(),
                    "calls":calls,"relevant_call_windows":hits}
        call_sites[n]={v["return"]:v for v in calls}
    report={"schema":"stoneage.pet.recovered25.native_battle_readiness.r1","exe_sha256":sha256(raw).hexdigest(),
            "static":screens,"reset_execution_verified":False,"original_battling_executed":False,
            "production_skill_gate_relaxed":False,"official_closures":0,"npc_locked":True}
    if "start" not in screens["BATTLE_AllCharaCWaitSet"]:return report
    lo,hi=window("BATTLE_AllCharaCWaitSet")
    FIX=0x26000000;SP=FIX+0xf000;STOP=FIX+0x100;BATTLE=FIX+0x6000
    cases={};matches={}
    for prior_command in (0,1,2,4,1004,1005,1006,1008,1009,1010,1011):
        charge=prior_command in (1005,1009,1010)
        for initial in (0,1,2,3,4):
            c=Uc(UC_ARCH_X86,UC_MODE_32);map_image(c,raw);c.mem_map(FIX,0x10000)
            c.mem_write(33752080,struct.pack("<I",1));c.mem_write(33757840,struct.pack("<I",BATTLE))
            # Two active actors and eighteen absent entries.
            for s in (0,1):
                for slot in range(10):
                    a=s+1 if slot==0 else -1
                    c.mem_write(BATTLE+s*372+172+36*slot,struct.pack("<i8I",a,*([0]*8)))
            work={1:{0:initial,3:prior_command,4:7},2:{0:initial,3:prior_command,4:9}}
            original={a:dict(v) for a,v in work.items()}
            writes=[];calls=[];boundary=[]
            c.mem_write(SP,struct.pack("<2I",STOP,0));c.reg_write(UC_X86_REG_ESP,SP);c.reg_write(UC_X86_REG_EFLAGS,2)
            def hook(m,a,size,_):
                if a==STOP:m.emu_stop();return
                if lo<=a and a+size<=hi:return
                sp=m.reg_read(UC_X86_REG_ESP)
                ret,*args=struct.unpack("<7I",bytes(m.mem_read(sp,28)))
                call=call_sites["BATTLE_AllCharaCWaitSet"].get(ret)
                try:
                    if not call or call["target"]!=a:raise ValueError("unexpected call site")
                    labels=call["labels"]
                    if "CHAR_CHECKINDEX" in labels:
                        actor=struct.unpack("<i",struct.pack("<I",args[2]))[0]
                        if actor not in (-1,1,2):raise ValueError("unexpected actor")
                        value=int(actor in work)
                    elif "CHAR_getWorkInt" in labels:
                        if ret!=5336857 or args[2] not in work or args[3]!=3:
                            raise ValueError("unexpected reset command getter")
                        value=work[args[2]][3]
                    elif "CHAR_setWorkInt" in labels:
                        actor,field,val=args[2:5]
                        if actor not in work or field not in (0,3):raise ValueError("unexpected reset setter")
                        writes.append([actor,field,val]);work[actor][field]=val;value=1
                    else:raise ValueError("unadmitted call")
                    calls.append({"site":ret,"labels":labels,"args":args[:5],"result":value})
                    m.reg_write(UC_X86_REG_EAX,value&0xffffffff);m.reg_write(UC_X86_REG_ESP,sp+4);m.reg_write(UC_X86_REG_EIP,ret)
                except Exception as e:
                    boundary.append({"address":a,"site":ret,"args":args,"error":str(e)});m.emu_stop()
            def write(m,access,a,size,val,_):
                if not FIX<=a or a+size>FIX+0x10000:
                    boundary.append({"outside_fixture_write":a});raise RuntimeError("outside fixture")
            c.hook_add(UC_HOOK_CODE,hook);c.hook_add(UC_HOOK_MEM_WRITE,write)
            err=None
            try:c.emu_start(lo,STOP,count=100000)
            except Exception as e:err=type(e).__name__+": "+str(e)
            returned=c.reg_read(UC_X86_REG_EIP)==STOP and not boundary and err is None
            # Descendant hypothesis: command NONE=0 when not charging;
            # both actors reset to C_WAIT=2, target is not touched.
            expected={a:{**v,0:2,3:v[3] if charge else 0} for a,v in original.items()}
            wanted=[[a,k,value] for a in (1,2) for k,value in ([(0,2)] if charge else [(3,0),(0,2)])]
            key=f"{prior_command}:{initial}"
            ok=returned and work==expected and writes==wanted
            cases[key]={"returned":returned,"initial":original,"final":work,"writes":writes,
                       "expected":expected,"expected_writes":wanted,"boundary":boundary,"error":err,
                       "call_counts":dict(Counter(n for c in calls for n in c["labels"]))}
            if not ok:cases[key]["calls"]=calls
            matches[key]=ok
    report.update(reset_cases=cases,reset_matches=matches,reset_matching_count=sum(matches.values()),
                  preserved_command_ids=[1005,1009,1010],
                  reset_execution_verified=all(matches.values()))
    return report
if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--archive",type=Path,required=True);p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe),sort_keys=True))
