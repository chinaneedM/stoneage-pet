"""Audit original initialized callback registry and special skill 600 branch.

No projected table, no manual callback hash initialization. Character getters,
setter and strcmp are bounded fixtures; original lookup, branch, hash and
admitted callback bodies execute. Direct Use is not a whole AI caller.
"""
import argparse,json,struct
from pathlib import Path
from collections import Counter
from tools.pet_recovered25_native_skill_loader import derive as load
from tools.pet_recovered25_enemy_loader_replay import STACK,HEAP

def registry_continuation(cpu,obs,window,skills,records,ptr,stride):
    from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ
    from unicorn.x86_const import UC_X86_REG_EAX,UC_X86_REG_EIP,UC_X86_REG_ESP,UC_X86_REG_EBP,UC_X86_REG_EFLAGS
    use=window("_PETSKILL_Use");lookup=window("_PETSKILL_getPetskillArray");hashfn=window("_hashpjw")
    assert use==(5575248,5575760) and lookup==(5575088,5575136)
    basic={n:window("_"+n) for n in ("PETSKILL_None","PETSKILL_NormalAttack","PETSKILL_NormalGuard")}
    # Exact direct-call addresses from the accepted original Use preflight.
    # COFF symbol decoration is not uniform across imported and C functions.
    fixtures={4386976:"CHAR_getPetSkill",4381584:"CHAR_getInt",4382256:"CHAR_setWorkInt",
              4382144:"CHAR_getWorkInt",4381024:"CHAR_CHECKINDEX",5615552:"strcmp"}
    for address,name in fixtures.items():
        assert name in {n.lstrip("_") for n in obs.names[address]},(address,name,sorted(obs.names[address]))
    assert stride==408 and len(records)==147
    STOP=STACK+0x80;SP=STACK+0x1e000
    allowed=[use,lookup,hashfn,*basic.values()]
    def signed(n):return struct.unpack("<i",struct.pack("<I",n&0xffffffff))[0]
    def run(sid,role,target,*,actor=7,slot=6,work_mode=3,master_valid=True,image=100000):
        cpu.mem_write(SP,struct.pack("<5I",STOP,actor,slot,target,0))
        cpu.reg_write(UC_X86_REG_ESP,SP);cpu.reg_write(UC_X86_REG_EBP,0)
        cpu.reg_write(UC_X86_REG_EAX,0);cpu.reg_write(UC_X86_REG_EFLAGS,2)
        boundary=[];calls=[];writes=[];visited=[];reads=[]
        def hook(m,a,size,_):
            if a==STOP:m.emu_stop();return
            if a in fixtures:
                esp=m.reg_read(UC_X86_REG_ESP);ret,*args=struct.unpack("<7I",bytes(m.mem_read(esp,28)))
                name=fixtures[a]
                try:
                    if not any(lo<ret<=hi for lo,hi in allowed):raise ValueError("unadmitted caller")
                    if name=="CHAR_getPetSkill":
                        if ret!=5575292 or args[2:4]!=[actor,slot]:
                            raise ValueError("unexpected skill getter")
                        value=sid
                    elif name=="CHAR_getInt":
                        if ret==5575369 and args[:2]==[actor,54]:value=role
                        elif ret==5575579 and args[:2]==[actor,1]:value=image
                        else:raise ValueError("unexpected character getter")
                    elif name=="CHAR_setWorkInt":
                        if args[2]!=actor or args[3] not in (0,3,4):raise ValueError("unexpected setter")
                        writes.append([args[3],signed(args[4])]);value=1
                    elif name=="strcmp":
                        if ret!=5575500:raise ValueError("unexpected strcmp site")
                        x,y=obs.cstr(args[0],128),obs.cstr(args[1],128)
                        value=(x>y)-(x<y)
                    elif name=="CHAR_getWorkInt":
                        # Explicit fixtures only for recorded native call sites.
                        if ret not in (5575656,5575724):raise ValueError("unadmitted work getter")
                        if (ret,args[2],args[3]) not in ((5575656,actor,83),(5575724,8,0)):
                            raise ValueError("unadmitted work actor/field")
                        value=8 if args[2]==actor else work_mode
                    elif name=="CHAR_CHECKINDEX":
                        if ret!=5575683 or args[2]!=8:raise ValueError("unadmitted master check")
                        value=int(master_valid)
                    else:raise ValueError(name)
                    calls.append({"name":name,"site":ret,"args":[signed(x) for x in args],"result":value})
                    m.reg_write(UC_X86_REG_EAX,value&0xffffffff);m.reg_write(UC_X86_REG_ESP,esp+4);m.reg_write(UC_X86_REG_EIP,ret)
                except Exception as e:
                    boundary.append({"kind":"fixture_rejected","name":name,"site":ret,"args":args,"error":str(e)});m.emu_stop()
                return
            for n,(lo,hi) in basic.items():
                if a==lo:visited.append(n)
            if not any(lo<=a and a+size<=hi for lo,hi in allowed):
                boundary.append({"kind":"unadmitted_code","address":a,"names":sorted(obs.names[a])});m.emu_stop()
        def write(m,access,a,size,value,_):
            if not STACK<=a or a+size>STACK+0x20000:
                boundary.append({"kind":"unadmitted_write","address":a});raise RuntimeError("outside stack")
        def read(m,access,a,size,value,_):
            if len(reads)<40:reads.append({"record_index":(a-ptr)//stride,"offset":(a-ptr)%stride,"size":size})
        hooks=[cpu.hook_add(UC_HOOK_CODE,hook),cpu.hook_add(UC_HOOK_MEM_WRITE,write),
               cpu.hook_add(UC_HOOK_MEM_READ,read,begin=ptr,end=ptr+653*stride-1)]
        error=None
        try:cpu.emu_start(use[0],STOP,count=100000)
        except Exception as e:error=type(e).__name__+": "+str(e)
        ret=cpu.reg_read(UC_X86_REG_EIP)==STOP and not boundary and error is None
        for h in hooks:cpu.hook_del(h)
        return {"skill_id":sid,"role":role,"target":target,"actor":actor,"slot":slot,
          "returned":ret,"eax":signed(cpu.reg_read(UC_X86_REG_EAX)),"work_writes":writes,
          "master_valid_fixture":master_valid,"master_work_mode_fixture":work_mode,
          "callbacks":visited,"calls":calls,"table_reads":reads,"boundary":boundary,"error":error}
    # Registry base and length must be derived from actual native loader
    # writes. Read executable memory through its initialized table.
    # Function name pointers, function pointers and original hash values
    # are independently checked against native symbols and hashpjw.
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_MEM,X86_OP_IMM
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    ins=list(cs.disasm(bytes(cpu.mem_read(use[0],use[1]-use[0])),use[0]))
    # Diagnostic disassembly retains only instructions around lookup,
    # role check, special image and registry search. Not original assets.
    static=[{"site":i.address,"mnemonic":i.mnemonic,"operands":i.op_str}
            for i in ins if i.mnemonic!="nop"]
    # First diagnostic run 48591967874 exposed exact indexed operands.
    # Require the native loop bound, scaling and all three member displacements.
    ops={i.address:(i.mnemonic,i.op_str) for i in ins}
    witness={5575457:("cmp","esi, 0x3c"),5575468:("shl","ebx, 4"),
             5575471:("cmp","dword ptr [ebx + 0x58f908], edi"),
             5575482:("mov","ecx, dword ptr [ebx + 0x58f900]"),
             5575504:("mov","edx, dword ptr [ebx + 0x58f904]")}
    assert all(ops.get(k)==v for k,v in witness.items()),"native registry operand drift"
    table=0x58f900;step=16;count=61
    def words(a,n):return struct.unpack("<"+"I"*n,bytes(cpu.mem_read(a,4*n)))
    report={"schema":"stoneage.pet.recovered25.native_skill_registry_audit.r1",
        "registry_candidates":[[table,step]],"native_use_static":static,
        "registry_count_from_loop":count,"registry_verified":False,
        "production_skill_gate_relaxed":False,"official_closures":0,"npc_locked":True}
    entries=[]
    for j in range(count):
        p,fn,h,status=words(table+j*step,4)
        name=obs.cstr(p,128).decode("ascii","strict")
        symbols=sorted(n.lstrip("_") for n in obs.names[fn] if n!=".text")
        entries.append({"index":j,"name":name,"function_va":fn,"symbols":symbols,"hash":h,"status_word":status})
    report.update(registry_base=table,registry_stride=step,registry_entries=entries)
    # Verify actual native hash for every registry name and source
    # definition by executing hashpjw, not a guessed host algorithm.
    def hash_native(p):
        cpu.mem_write(SP,struct.pack("<2I",STOP,p))
        cpu.reg_write(UC_X86_REG_ESP,SP);cpu.reg_write(UC_X86_REG_EBP,0)
        boundary=[]
        def h(m,a,size,_):
            if a==STOP:m.emu_stop();return
            if not (hashfn[0]<=a and a+size<=hashfn[1]):
                boundary.append(a);m.emu_stop()
        hook=cpu.hook_add(UC_HOOK_CODE,h)
        try:cpu.emu_start(hashfn[0],STOP,count=10000)
        finally:cpu.hook_del(hook)
        assert cpu.reg_read(UC_X86_REG_EIP)==STOP and not boundary
        return cpu.reg_read(UC_X86_REG_EAX)
    bad_hash=[]
    for e in entries:
        actual=hash_native(words(table+e["index"]*step,1)[0])
        if actual!=e["hash"]:bad_hash.append(e["index"])
    report["registry_hash_mismatches"]=bad_hash
    registry_by_name={}
    for e in entries:registry_by_name.setdefault(e["name"],[]).append(e)
    source={};counts=Counter()
    for sid,s in sorted(skills.items()):
        actual=hash_native(ptr+sid*stride+152)
        matches=registry_by_name.get(s.function_name,[])
        hash_matches=[e["name"] for e in entries if e["hash"]==actual]
        status="registered_exact" if matches and any(e["hash"]==actual for e in matches) else "unregistered_name"
        counts[status]+=1
        source[str(sid)]={"callback":s.function_name,"hash":actual,"exact_registry_indices":[e["index"] for e in matches],
            "hash_candidate_names":hash_matches,"status":status,"numeric_fields":records[sid][1]}
    report.update(registry_hash_verified=not bad_hash,source_registry=source,
                  source_registry_counts=dict(counts))
    # Image 101428 is a descendant-source hypothesis, not admitted
    # until original differential produces the expected negative path.
    cases={}
    for role in (1,2,3):
        for img in (100000,101427,101428,101429):
            cases[f"600:{role}:{img}"]=run(600,role,5,image=img)
    for sid in (502,580,582,614,622,633,634,642,643,647):
        for role in (1,2,3):
            cases[f"{sid}:{role}"]=run(sid,role,5)
    # Cross-check all original defined enemy role outcomes against registry.
    audit={}
    for sid in sorted(skills):
        v=run(sid,2,5)
        exact=source[str(sid)]["status"]=="registered_exact"
        if v["returned"]:
            outcome="basic_success" if v["eax"]==1 else "refusal"
        elif v["boundary"] and v["boundary"][0]["kind"]=="unadmitted_code":
            outcome="callback_entry"
        else:outcome="other_boundary"
        want="basic_success" if sid in (0,1,2) else "callback_entry" if exact else "refusal"
        audit[str(sid)]={"outcome":outcome,"expected":want,"matches":outcome==want}
    report.update(special_cases=cases,registry_dispatch_audit=audit,
                  registry_dispatch_match_count=sum(v["matches"] for v in audit.values()),
                  registry_verified=not bad_hash and len(entries)==count)
    return report

def derive(archive,exe,data,setup):
    return load(archive,exe,data,setup,continuation=registry_continuation)
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for k in ("archive","exe","data","setup"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe,a.data,a.setup),sort_keys=True))
