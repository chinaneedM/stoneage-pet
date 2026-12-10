"""Original skill lookup and Use dispatch with bounded reconstructed table.

Execute original PE functions; character accessors and strcmp are explicit
fixtures. The source skill table is projected into a candidate in-memory
layout, not loaded by the historical process. Native function table hashes
are initialized for verified entries using the original hash routine.
No full AI caller, live character state or production gate claim.
"""
import argparse,json,struct
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_wild_birth_preflight import code_symbols
from tools.pet_recovered25_wild_birth_replay import map_image
from tools.stoneage_recovered25_enemy_exp_binary_preflight import sections
from tools.stoneage_recovered25_petskill_runtime import load_recovered25_petskill_runtime,_active_petskill_path
from tools.pet_recovered25_zero_skill_native import EXPECTED

def derive(archive,exe,data,setup):
    from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
    from unicorn.x86_const import UC_X86_REG_EIP,UC_X86_REG_ESP,UC_X86_REG_EAX,UC_X86_REG_EBP,UC_X86_REG_EFLAGS
    raw=exe.read_bytes()
    capture.verify_archive(archive,json.loads(capture.REPORT.read_bytes())["source_member"],raw)
    path=_active_petskill_path(data,setup)
    assert sha256(path.read_bytes()).hexdigest()==EXPECTED["skill"]
    skills=load_recovered25_petskill_runtime(data_dir=data,setup=setup).skills
    assert len(skills)==147 and max(skills)==652
    assert skills[0].function_name=="PETSKILL_None" and skills[1].function_name=="PETSKILL_NormalAttack"
    names=defaultdict(set);starts=defaultdict(set);sec={}
    for n,a,k,st,s in code_symbols(raw):
        names[a].add(n.lstrip("_"));sec[a]=s
        if n.startswith("_") and (k&32 or st in (2,3)):starts[s].add(a)
    def entry(name):
        found=[a for a,v in names.items() if name in v]
        assert len(found)==1,(name,found)
        return found[0]
    def window(name):
        a=entry(name);b=min(v for v in starts[sec[a]] if v>a)
        assert 0<b-a<=65536
        return a,b
    lookup=window("PETSKILL_getPetskillArray");use=window("PETSKILL_Use")
    assert lookup==(5575088,5575136) and use==(5575248,5575760)
    callback_names=("PETSKILL_None","PETSKILL_NormalAttack","PETSKILL_NormalGuard")
    allowed_callbacks={n:window(n) for n in callback_names}
    hash_window=window("hashpjw")
    # Global address identities from the previous exact PE preflight.
    COUNT=6408448;PTR=6408432
    SCRATCH=0x26000000;SIZE=0x100000;TABLE=SCRATCH+0x10000;SP=SCRATCH+0xf000;STOP=SCRATCH+0x100
    def new():
        c=Uc(UC_ARCH_X86,UC_MODE_32);map_image(c,raw);c.mem_map(SCRATCH,SIZE)
        return c
    def put(c,a,*v):c.mem_write(a,struct.pack("<"+"I"*len(v),*(x&0xffffffff for x in v)))
    def sint(v):return struct.unpack("<i",struct.pack("<I",v&0xffffffff))[0]
    def words(c,a,n):return struct.unpack("<"+"I"*n,bytes(c.mem_read(a,4*n)))
    def cstr(c,a):
        out=bytearray()
        for j in range(128):
            v=bytes(c.mem_read(a+j,1))[0]
            if not v:return bytes(out)
            out.append(v)
        raise ValueError("unterminated bounded string")
    def run(c,fn,args,ranges,*,fixtures=None,watch=False):
        put(c,SP,STOP,*args)
        c.reg_write(UC_X86_REG_ESP,SP);c.reg_write(UC_X86_REG_EBP,0)
        c.reg_write(UC_X86_REG_EAX,0);c.reg_write(UC_X86_REG_EFLAGS,2)
        boundary=[];calls=[];reads=[];visited=set();handles=[]
        def hook(m,a,size,_):
            if a==STOP:m.emu_stop();return
            if fixtures and a in fixtures:
                esp=m.reg_read(UC_X86_REG_ESP);ret,*argv=words(m,esp,7)
                if not any(lo<=ret<hi for lo,hi in ranges):
                    boundary.append({"kind":"unadmitted_return","address":a,"return":ret});m.emu_stop();return
                try:
                    label,result=fixtures[a](m,ret,argv)
                    calls.append({"name":label,"return_site":ret,"arguments":[sint(x) for x in argv],"result":result})
                    m.reg_write(UC_X86_REG_EAX,result&0xffffffff);m.reg_write(UC_X86_REG_ESP,esp+4);m.reg_write(UC_X86_REG_EIP,ret)
                except Exception as e:
                    boundary.append({"kind":"fixture_refusal","address":a,"error":str(e),"arguments":argv});m.emu_stop()
                return
            if a in names:visited.update(names[a])
            if not any(lo<=a and a+size<=hi for lo,hi in ranges):
                boundary.append({"kind":"unadmitted_code","address":a,"names":sorted(names[a])});m.emu_stop()
        def write(m,acc,a,size,val,_):
            if not SCRATCH<=a or a+size>SCRATCH+SIZE:
                boundary.append({"kind":"unadmitted_write","address":a});raise RuntimeError("outside scratch")
        def read(m,acc,a,size,val,_):
            if len(reads)<32:reads.append({"offset":a-TABLE,"size":size})
        handles.append(c.hook_add(UC_HOOK_CODE,hook));handles.append(c.hook_add(UC_HOOK_MEM_WRITE,write))
        if watch:handles.append(c.hook_add(UC_HOOK_MEM_READ,read,begin=TABLE,end=SCRATCH+SIZE-1))
        error=None
        try:c.emu_start(fn,STOP,count=100000)
        except Exception as e:error=type(e).__name__+": "+str(e)
        returned=c.reg_read(UC_X86_REG_EIP)==STOP and not boundary and error is None
        for h in handles:c.hook_del(h)
        return {"returned":returned,"eax":sint(c.reg_read(UC_X86_REG_EAX)),"boundary":boundary,
                "error":error,"calls":calls,"table_reads":reads,"executed_entries":sorted(visited)}
    # Observe actual lookup addresses before projecting any table schema.
    c=new();put(c,COUNT,3);put(c,PTR,TABLE);c.mem_write(TABLE,b"\xff"*4096)
    layout={str(i):run(c,lookup[0],(i,),[lookup],watch=True) for i in (-1,0,1,2,3)}
    offsets=[layout[str(i)]["table_reads"][0]["offset"] if layout[str(i)]["table_reads"] else None for i in (0,1,2)]
    stride=offsets[1] if offsets[0]==0 and offsets[1] and offsets[2]==2*offsets[1] else None
    report={"schema":"stoneage.pet.recovered25.native_skill_lookup_use.r1",
        "source_skill_sha256":EXPECTED["skill"],"exe_sha256":sha256(raw).hexdigest(),
        "source_skill_rows":len(skills),"layout_probes":layout,"observed_stride":stride,
        "source_table_projection":False,"original_loader_executed":False,
        "lookup_matrix_verified":False,"full_native_use_dispatch_verified":False,
        "production_skill_gate_relaxed":False,"official_closures":0,"npc_locked":True}
    # Six STRING64 fields + five signed integer fields is a source-derived
    # candidate, not a conclusion from the file width alone.
    if stride!=404:
        report["stop"]="original lookup does not establish projected 404-byte direct-index layout"
        return report
    def project(c):
        count=max(skills)+1
        put(c,COUNT,count);put(c,PTR,TABLE)
        c.mem_write(TABLE,bytes(count*stride))
        for i in range(count):put(c,TABLE+i*stride,*([-1]*5))
        for i,s in skills.items():
            at=TABLE+i*stride
            put(c,at,s.skill_id,s.field,s.target,s.cost,s.illegal)
            cb=s.function_name.encode("ascii")
            assert len(cb)<64
            c.mem_write(at+20+2*64,cb+b"\0")
    c=new();project(c)
    results={};bad=[]
    for i in range(-2,max(skills)+3):
        got=run(c,lookup[0],(i,),[lookup])
        want=i if i in skills else -1
        if not got["returned"] or got["eax"]!=want:bad.append({"id":i,"expected":want,"actual":got})
        results[str(i)]=got["eax"] if got["returned"] else None
    report.update(source_table_projection=True,lookup_results=results,lookup_mismatches=bad,
        lookup_matrix_cases=len(results),lookup_matrix_verified=not bad)
    if bad:
        report["stop"]="native lookup mismatch; dispatch not attempted";return report
    # Locate actual compiled callback table by verified pointer identities,
    # not guessed addresses. Require the first three names and code pointers.
    c=new();base,rows=sections(raw)
    hits=[]
    needle=struct.pack("<I",allowed_callbacks[callback_names[0]][0])
    for _,rva,size,off,flags in rows:
        if not size:continue
        block=raw[off:off+size];pos=block.find(needle)
        while pos>=0:
            a=base+rva+pos-4
            for step in (12,16):
                try:
                    ok=all(words(c,a+j*step,2)[1]==allowed_callbacks[n][0] and
                           cstr(c,words(c,a+j*step,1)[0])==n.encode("ascii")
                           for j,n in enumerate(callback_names))
                except Exception:ok=False
                if ok:hits.append((a,step))
            pos=block.find(needle,pos+1)
    hits=sorted(set(hits));report["callback_table_candidates"]=hits
    if len(hits)!=1:
        report["stop"]="compiled callback pointer table unresolved";return report
    table,step=hits[0];hashes={}
    for j,n in enumerate(callback_names):
        ptr,fn,old=words(c,table+j*step,3)
        result=run(c,hash_window[0],(ptr,),[hash_window])
        if not result["returned"]:
            report["stop"]="native hash initializer incomplete";report["hash_failure"]=result;return report
        hashes[n]={"pointer":ptr,"callback":fn,"old_hash":sint(old),"native_hash":result["eax"]}
    report["callback_hashes"]=hashes
    setters=entry("CHAR_setWorkInt");getskill=entry("CHAR_getPetSkill");getint=entry("CHAR_getInt")
    strcmp=entry("strcmp")
    cases={}
    missing=next(i for i in range(3,652) if i not in skills)
    for sid in (-1,0,1,2,missing,653):
        for role in (1,2,3):
            for target in (0,5):
                c=new();project(c)
                for j,n in enumerate(callback_names):put(c,table+j*step+8,hashes[n]["native_hash"])
                actor=7;slot=6;written=[]
                def gs(m,ret,a):
                    if ret!=5575292 or not (a[:2]==[actor,slot] or a[2:4]==[actor,slot]):
                        raise ValueError("unexpected skill getter caller/arguments")
                    return "CHAR_getPetSkill",sid
                def gi(m,ret,a):
                    if ret not in (5575369,5575579) or a[0]!=actor:
                        raise ValueError("unexpected character int getter")
                    return "CHAR_getInt",role
                def setwork(m,ret,a):
                    if a[2]!=actor or a[3] not in (0,3,4):
                        raise ValueError("unexpected work setter actor/field")
                    written.append([a[3],sint(a[4])])
                    return "CHAR_setWorkInt",1
                def compare(m,ret,a):
                    if ret!=5575500:raise ValueError("unexpected strcmp caller")
                    x,y=cstr(m,a[0]),cstr(m,a[1])
                    return "strcmp",(x>y)-(x<y)
                fixtures={getskill:gs,getint:gi,setters:setwork,strcmp:compare}
                result=run(c,use[0],(actor,slot,target,0),[use,lookup,hash_window,*allowed_callbacks.values()],
                           fixtures=fixtures,watch=True)
                result.update(skill_id=sid,character_type_fixture=role,target=target,work_writes=written)
                cases[f"{sid}:{role}:{target}"]=result
    report["dispatch_cases"]=cases
    report["dispatch_case_count"]=len(cases)
    report["dispatch_returns"]=sum(v["returned"] for v in cases.values())
    report["dispatch_success_returns"]=sum(v["returned"] and v["eax"]==1 for v in cases.values())
    report["dispatch_refusals"]=sum(v["returned"] and v["eax"]==0 for v in cases.values())
    # No full native Use claim without checking character and loader
    # provenance and original caller. Preserve diagnostic outcomes.
    return report

if __name__=="__main__":
    p=argparse.ArgumentParser()
    for k in ("archive","exe","data","setup"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe,a.data,a.setup),sort_keys=True))
