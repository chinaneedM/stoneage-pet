"""Execute original PETSKILL_Use on the original loader's actual memory.

No projected table, no manual callback hash initialization. Character getters,
setter and strcmp are bounded fixtures; original lookup, branch, hash and
admitted callback bodies execute. Direct Use is not a whole AI caller.
"""
import argparse,json,struct
from pathlib import Path
from collections import Counter
from tools.pet_recovered25_native_skill_loader import derive as load
from tools.pet_recovered25_enemy_loader_replay import STACK,HEAP

def continuation(cpu,obs,window,skills,records,ptr,stride):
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
    def run(sid,role,target,*,actor=7,slot=6,work_mode=3,master_valid=True):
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
                        if ret!=5575369 or args[:2]!=[actor,54]:raise ValueError("unexpected role getter")
                        value=role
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
    missing=next(i for i in range(3,653) if i not in skills)
    cases={}
    for sid in (-1,0,1,2,missing,653,301):
        for role in (1,2,3):
            for target in (0,5):
                cases[f"{sid}:{role}:{target}"]=run(sid,role,target)
    # Original results independently predicted from the existing fixed-source
    # role and command contracts; preserve mismatches rather than relabel them.
    def is_basic(v,sid,target):
        return (v["returned"] and v["eax"]==1 and
          v["callbacks"]==[skills[sid].function_name] and
          v["work_writes"]==[[3,sid],[4,target],[0,3]])
    def is_refused(v):
        return v["returned"] and v["eax"]==0 and not v["callbacks"] and not v["work_writes"]
    def entered(v,expected):
        return (not v["returned"] and v["error"] is None and len(v["boundary"])==1 and
                v["boundary"][0]["kind"]=="unadmitted_code" and
                expected in {n.lstrip("_") for n in v["boundary"][0]["names"]})
    matrix={}
    for name,v in cases.items():
        sid=v["skill_id"]
        matrix[name]=(is_basic(v,sid,v["target"]) if sid in (0,1,2) else
                      entered(v,skills[sid].function_name) if sid==301 else is_refused(v))
    owner_cases={};owner_matches={}
    for sid in (0,1,2,301):
        for label,valid,mode in (("invalid_master",False,3),("master_none",True,0),
                                 ("master_mode1",True,1),("master_mode2",True,2)):
            v=run(sid,3,5,master_valid=valid,work_mode=mode)
            key=f"{sid}:{label}";owner_cases[key]=v
            owner_matches[key]=is_refused(v) if not valid or mode==0 else (
                entered(v,skills[sid].function_name) if sid==301 else is_basic(v,sid,5))
    # One per original definition for the enemy actor type. This proves
    # callback identity at the boundary, not arbitrary callback-body execution.
    catalogue={};catalogue_matches={}
    for sid,s in sorted(skills.items()):
        v=run(sid,2,5)
        catalogue[str(sid)]=v
        catalogue_matches[str(sid)]=(is_basic(v,sid,5) if sid in (0,1,2) else
            entered(v,s.function_name))
    # Six integer columns: compare extra value to original source terminal
    # field, without publishing the original row text.
    source=obs.content
    terminal=Counter();prefix=Counter();mismatches=[]
    for line in source.splitlines():
        line=line.strip()
        if not line or line.startswith(b"#"):continue
        fields=line.split(b",");sid=int(fields[6])
        val=records[sid][1][5]
        token=fields[-1].strip()
        terminal[(str(val),"decimal" if token.isdigit() else "text")]+=1
        prefix[(str(val),"E" if line.startswith(b"E") else "other")]+=1
        if (val==1)!=line.startswith(b"E"):mismatches.append(sid)
    return {"schema":"stoneage.pet.recovered25.native_loaded_skill_use.r1",
      "actual_loaded_table":True,"actual_native_callback_hash_initialization":True,
      "case_count":len(cases),"returned_count":sum(v["returned"] for v in cases.values()),
      "success_count":sum(v["returned"] and v["eax"]==1 for v in cases.values()),
      "refusal_count":sum(v["returned"] and v["eax"]==0 for v in cases.values()),
      "cases":cases,"matrix_matches":matrix,"matrix_matching_count":sum(matrix.values()),
      "owner_cases":owner_cases,"owner_matches":owner_matches,"owner_matching_count":sum(owner_matches.values()),
      "catalogue_cases":catalogue,"catalogue_matches":catalogue_matches,
      "catalogue_matching_count":sum(catalogue_matches.values()),
      "sixth_int_source_prefix_comparison":{"/".join(k):v for k,v in prefix.items()},
      "sixth_int_terminal_token_type":{"/".join(k):v for k,v in terminal.items()},
      "sixth_int_prefix_mismatch_ids":mismatches,
      "full_original_ai_caller_verified":False,"production_skill_gate_relaxed":False}

def derive(archive,exe,data,setup):
    return load(archive,exe,data,setup,continuation=continuation)
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for k in ("archive","exe","data","setup"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe,a.data,a.setup),sort_keys=True))
