"""Execute the authenticated original PETSKILL_initPetskill on exact file bytes.

Reuse the accepted read-only native master loader harness. Record only
numeric projections, hashes and callback identities, never original text.
No projected record layout or initialized function table substituted.
"""
import argparse,json,struct
from collections import Counter,defaultdict
from hashlib import sha256
from pathlib import Path
from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_enemy_loader_replay import (
    BUILTINS,PARSER_HELPERS,STACK,HEAP,HEAP_SIZE,LoaderObservation,code_boundaries,
)
from tools.pet_recovered25_wild_birth_preflight import code_symbols
from tools.pet_recovered25_wild_birth_replay import map_image
from tools.stoneage_recovered25_petskill_runtime import load_recovered25_petskill_runtime,_active_petskill_path
from tools.pet_recovered25_zero_skill_native import EXPECTED

def derive(archive,exe,data,setup,*,continuation=None):
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_BLOCK
    from unicorn.x86_const import UC_X86_REG_EIP,UC_X86_REG_ESP,UC_X86_REG_EAX
    raw=exe.read_bytes()
    capture.verify_archive(archive,json.loads(capture.REPORT.read_bytes())["source_member"],raw)
    _,take,*_=capture.original_image(raw,capture.SYMBOLS)
    path=_active_petskill_path(data,setup);data=path.read_bytes()
    assert sha256(data).hexdigest()==EXPECTED["skill"]
    skills=load_recovered25_petskill_runtime(data_dir=path.parent,setup=setup).skills
    assert len(skills)==147
    byname=defaultdict(set);names=defaultdict(set);starts=defaultdict(set);secs={}
    for n,a,k,st,s in code_symbols(raw):
        byname[n].add(a);names[a].add(n);secs[a]=s
        if n.startswith("_") and (k&32 or st in (2,3)):starts[s].add(a)
    def window(n):
        a,=byname[n];b=min(x for x in starts[secs[a]] if x>a)
        assert 0<b-a<=65536
        return a,b
    lo,hi=window("_PETSKILL_initPetskill")
    body=take(lo,hi-lo)
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    ins=list(cs.disasm(body,lo))
    assert ins and ins[-1].address+ins[-1].size==hi
    calls=[]
    for i in ins:
        if i.mnemonic=="call":
            op=i.operands[0];t=op.imm if op.type==X86_OP_IMM else None
            calls.append({"site":i.address,"target":t,"names":sorted(names[t])})
    report={"schema":"stoneage.pet.recovered25.native_skill_loader.r1","source_skill_sha256":EXPECTED["skill"],
        "source_skill_rows":len(skills),"exe_sha256":sha256(raw).hexdigest(),
        "loader":{"start":lo,"end":hi,"sha256":sha256(body).hexdigest(),"calls":calls},
        "original_loader_returned":False,"lookup_matrix_verified":False,
        "production_skill_gate_relaxed":False,"official_closures":0,"npc_locked":True}
    helpers=PARSER_HELPERS|{"_PETSKILL_setInt","_PETSKILL_setChar","_PETSKILL_CHECKINDEX",
                            "_hashpjw","_chomp","_getStringFromIndexWithDelim"}
    builtins={**BUILTINS,"_printf":("log",0),"_fwrite":("log",0),
              "_memset":("memset",3),"_memcpy":("memcpy",3),"_strncpy":("strncpy",3)}
    class Observation(LoaderObservation):
        def memset(self,dst,value,size):
            if size<0 or size>1048576:raise ValueError("memset bound")
            self.cpu.mem_write(dst,bytes([value&255])*size);return dst
        def memcpy(self,dst,src,size):
            if size<0 or size>1048576:raise ValueError("memcpy bound")
            self.cpu.mem_write(dst,bytes(self.cpu.mem_read(src,size)));return dst
        def strncpy(self,dst,src,size):
            if size<0 or size>4096:raise ValueError("strncpy bound")
            s=bytearray()
            for j in range(size):
                b=bytes(self.cpu.mem_read(src+j,1))[0]
                if not b:break
                s.append(b)
            self.cpu.mem_write(dst,bytes(s).ljust(size,b"\0"));return dst
    allowed,adapters,allnames=code_boundaries(raw,
        windows={"skill":(lo,hi,report["loader"]["sha256"])},helpers=helpers,builtins=builtins)
    cpu=Uc(UC_ARCH_X86,UC_MODE_32);map_image(cpu,raw)
    cpu.mem_map(STACK,0x20000);cpu.mem_map(HEAP,HEAP_SIZE)
    obs=Observation(cpu,allowed,adapters,allnames)
    hook=cpu.hook_add(UC_HOOK_BLOCK,obs.hook)
    try:
        observation=obs.run_loader("PETSKILL_initPetskill",lo,"petskill.txt",data,
                                   expected_allocations=1,instruction_limit=100000000)
    except Exception as e:
        report["loader_stop"]={"error":type(e).__name__+": "+str(e),"pc":cpu.reg_read(UC_X86_REG_EIP),
            "adapters":dict(obs.calls),"allocations":obs.allocations,"bytes_read":obs.bytes_read}
        return report
    finally:cpu.hook_del(hook)
    report["original_loader_returned"]=True;report["observation"]=observation
    ptr=obs.ints(6408432)[0];count=obs.ints(6408448)[0]
    size=obs.allocations.get(ptr,0)
    report.update(pointer=ptr,loaded_count=count,allocated_bytes=size)
    if not 0<count<=10000 or not size or size%count:
        report["projection_stop"]="unexpected allocation/count relationship";return report
    stride=size//count;report["stride"]=stride
    if stride!=408:
        report["projection_stop"]="actual stride differs from lookup preflight";return report
    records={};duplicate=[];gaps=0
    for j in range(count):
        vals=obs.ints(ptr+j*stride,6)
        sid=vals[0]
        if sid==-1:gaps+=1;continue
        if sid in records:duplicate.append(sid)
        records[sid]=(j,vals)
    report.update(loaded_defined_count=len(records),gap_count=gaps,duplicate_ids=duplicate,
        missing_ids=sorted(set(skills)-set(records)),extra_ids=sorted(set(records)-set(skills)),
        direct_index_count=sum(sid==j for sid,(j,_) in records.items()))
    # Determine numeric column binding and callback offset empirically for
    # all intersecting definitions. Record no source names or options.
    field_matches=defaultdict(Counter);callback_matches=Counter();sixth_values=Counter()
    for sid,s in skills.items():
        if sid not in records:continue
        j,values=records[sid]
        for field,want in (("id",sid),("field",s.field),("target",s.target),("cost",s.cost),("illegal",s.illegal)):
            for k,v in enumerate(values):
                if want==v:field_matches[field][str(k)]+=1
        for off in (20+128,24+128):
            try:
                if obs.cstr(ptr+j*stride+off,64)==s.function_name.encode("ascii"):callback_matches[str(off)]+=1
            except ValueError:pass
        sixth_values[str(values[5])]+=1
    report["numeric_column_matches"]={k:dict(v) for k,v in field_matches.items()}
    report["callback_offset_matches"]=dict(callback_matches)
    report["sixth_int_value_counts"]=dict(sixth_values)
    report["sample_numeric_records"]={str(sid):{"record_index":records[sid][0],"ints":records[sid][1],
        "source":[skills[sid].skill_id,skills[sid].field,skills[sid].target,skills[sid].cost,skills[sid].illegal]}
        for sid in (0,1,2,301,652) if sid in records and sid in skills}
    lookup=window("_PETSKILL_getPetskillArray");assert lookup==(5575088,5575136)
    stop=STACK+0x80;sp=STACK+0x1e000
    mismatches=[];results={}
    for sid in range(-2,max(skills)+3):
        cpu.mem_write(sp,struct.pack("<Ii",stop,sid));cpu.reg_write(UC_X86_REG_ESP,sp)
        cpu.emu_start(lookup[0],stop,count=1000)
        ret=struct.unpack("<i",struct.pack("<I",cpu.reg_read(UC_X86_REG_EAX)))[0]
        returned=cpu.reg_read(UC_X86_REG_EIP)==stop
        want=sid if sid in skills else -1
        results[str(sid)]=ret if returned else None
        if not returned or ret!=want:mismatches.append({"id":sid,"expected":want,"actual":results[str(sid)]})
    report.update(lookup_matrix_cases=len(results),lookup_results=results,lookup_mismatches=mismatches,
                  lookup_matrix_verified=not mismatches)
    if continuation is not None and report["lookup_matrix_verified"]:
        report["continuation"]=continuation(cpu,obs,window,skills,records,ptr,stride)
    return report

if __name__=="__main__":
    p=argparse.ArgumentParser()
    for k in ("archive","exe","data","setup"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe,a.data,a.setup),sort_keys=True))
