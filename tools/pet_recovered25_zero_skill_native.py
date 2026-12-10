"""Separate source skill ID zero from negative empty slots, and execute native None callback.

No original binary or raw skill text published. The direct callback replay is
not proof of PETSKILL_Use dispatch, live character accessor ABI, or turn-loop
handling. All unresolved native boundaries remain closed.
"""
import argparse
from collections import Counter,defaultdict
from hashlib import sha256
import json,struct
from pathlib import Path
from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_wild_birth_preflight import code_symbols
from tools.pet_recovered25_wild_birth_replay import map_image
from tools.stoneage_encount_chain_probe import configured_file,setup_values,parse_enemy,parse_group
from tools.stoneage_recovered25_enemybase_runtime import load_recovered25_enemybase_runtime,_active_enemybase_path
from tools.stoneage_recovered25_petskill_runtime import load_recovered25_petskill_runtime,_active_petskill_path
from tools.stoneage_enemy_ai_model import parse_normal_enemy_ai_options

EXPECTED={"enemy":"cc7418d3b6726f1c458fef9e44a24696d05f076b67c62a56ed2293e26ae63bb6",
          "enemybase":"1be7d5226798f7abaabe1f1e74aa1533fcd10e3eaf43f6497d63afa91df3e8b7",
          "group":"4a02f2a3fa3d2dcf5589d8a2a560313c35d5a0a7e5e0589cc8df5f7df159ea8f",
          "skill":"f9cefefda40e3a5de9b8cdcb9f8d5c75cd768257bb9b12f7591e86d61fe2f6d4"}
def digest(p):return sha256(p.read_bytes()).hexdigest()

def derive(archive,exe,data,setup):
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_IMM,X86_OP_MEM
    from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
    from unicorn.x86_const import UC_X86_REG_EIP,UC_X86_REG_ESP,UC_X86_REG_EAX,UC_X86_REG_EFLAGS
    config=setup_values(setup)
    paths={"enemy":configured_file(data,config,"enemyfile",["enemy*.txt"]),
           "group":configured_file(data,config,"groupfile",["group*.txt"]),
           "enemybase":_active_enemybase_path(data,setup),"skill":_active_petskill_path(data,setup)}
    assert {k:digest(v) for k,v in paths.items()}==EXPECTED
    _,rows,bad,_,_=parse_enemy(paths["enemy"]);_,groups,gbad,_=parse_group(paths["group"])
    assert not bad and not gbad
    master=load_recovered25_enemybase_runtime(data_dir=data,setup=setup)
    skills=load_recovered25_petskill_runtime(data_dir=data,setup=setup)
    assert len(skills.skills)==147 and 0 in skills.skills and -1 not in skills.skills
    active={};gs={}
    for row in rows:active.setdefault(row["id"],row)
    for row in groups:gs.setdefault(row["id"],row)
    refs={eid for row in gs.values() for eid,w in zip(row["enemyids"],row["enemyprobs"]) if eid>=0 and w>0}
    counts=Counter();byrow=defaultdict(set);examples=defaultdict(list);rncounts=Counter();rnrows=defaultdict(set)
    for eid,row in active.items():
        if row["tactics"]!=1:continue
        opt=parse_normal_enemy_ai_options(row["tactics_option"])
        template=master.templates.get(row["tempno"])
        if template is None:continue
        for slot,weight in enumerate(opt.skill_weights):
            if weight<=0:continue
            sid=template.skill_slot_ids[slot]
            category=("zero_defined" if sid==0 and sid in skills.skills else
                      "negative_absent" if sid<0 and sid not in skills.skills else
                      "other_unresolved" if sid not in skills.skills else "positive_defined")
            counts[category]+=1;byrow[category].add(eid)
            if opt.enemy_attack_ai_random_override is not None:
                rncounts[category]+=1;rnrows[category].add(eid)
            if len(examples[category])<8:
                examples[category].append({"enemy":eid,"template":row["tempno"],"slot":slot,"id":sid,"weight":weight})
    raw=exe.read_bytes()
    capture.verify_archive(archive,json.loads(capture.REPORT.read_bytes())["source_member"],raw)
    _,take,*_=capture.original_image(raw,capture.SYMBOLS)
    syms=code_symbols(raw);names=defaultdict(set);starts=defaultdict(set);sections={}
    for name,address,kind,storage,section in syms:
        if name==".text":continue
        names[address].add(name.lstrip("_"));sections[address]=section
        if name.startswith("_") and (kind&32 or storage in (2,3)):starts[section].add(address)
    def window(name):
        found=[a for a,v in names.items() if name in v]
        assert len(found)==1,(name,found)
        lo=found[0];hi=min(a for a in starts[sections[lo]] if a>lo)
        assert 0<hi-lo<=65536
        return lo,hi
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    screens={}
    for name in ("PETSKILL_Use","PETSKILL_getPetskillArray","PETSKILL_None"):
        lo,hi=window(name);body=take(lo,hi-lo);ins=list(cs.disasm(body,lo))
        assert ins and ins[-1].address+ins[-1].size==hi
        calls=[];absolute=[]
        for i in ins:
            if i.mnemonic=="call":
                op=i.operands[0]
                calls.append({"site":i.address,"target":op.imm if op.type==X86_OP_IMM else None,
                              "names":sorted(names[op.imm]) if op.type==X86_OP_IMM else [],
                              "indirect":op.type!=X86_OP_IMM})
            for op in i.operands:
                if op.type==X86_OP_MEM and not op.mem.base and not op.mem.index:
                    absolute.append({"site":i.address,"address":op.mem.disp&0xffffffff,"width":op.size})
        screens[name]={"start":lo,"end":hi,"sha256":sha256(body).hexdigest(),"direct_and_indirect_calls":calls,
                       "absolute_memory_operands":absolute,"return_sites":[i.address for i in ins if i.mnemonic.startswith("ret")]}
    assert screens["PETSKILL_Use"]["start"]==5575248
    # Direct None callback. Setter calls are recorded with raw stack words;
    # no guessed work-field name or fake completed caller is asserted.
    s=screens["PETSKILL_None"];lo,hi=s["start"],s["end"]
    setters={x["target"] for x in s["direct_and_indirect_calls"] if "CHAR_setWorkInt" in x["names"]}
    probes={}
    for actor,target in ((1,0),(1,5),(2,9)):
        cpu=Uc(UC_ARCH_X86,UC_MODE_32);map_image(cpu,raw)
        scratch=0x26000000;stop=scratch+0x100;sp=scratch+0xf000
        cpu.mem_map(scratch,0x10000)
        cpu.mem_write(sp,struct.pack("<5I",stop,actor,target,0,0))
        cpu.reg_write(UC_X86_REG_ESP,sp);cpu.reg_write(UC_X86_REG_EFLAGS,2)
        calls=[];boundary=[]
        def hook(machine,address,size,_):
            if address==stop:machine.emu_stop();return
            if address in setters:
                esp=machine.reg_read(UC_X86_REG_ESP)
                ret,*args=struct.unpack("<7I",bytes(machine.mem_read(esp,28)))
                if not lo<ret<hi:
                    boundary.append({"kind":"setter_return_outside","site":ret});machine.emu_stop();return
                calls.append({"return_site":ret,"raw_stack_arguments":args})
                machine.reg_write(UC_X86_REG_EAX,1);machine.reg_write(UC_X86_REG_ESP,esp+4)
                machine.reg_write(UC_X86_REG_EIP,ret);return
            if not lo<=address<hi:
                boundary.append({"kind":"unadmitted_code","address":address,"names":sorted(names[address])});machine.emu_stop()
        def write(machine,access,address,size,value,_):
            if not scratch<=address or address+size>scratch+0x10000:
                boundary.append({"kind":"unadmitted_write","address":address,"size":size})
                raise RuntimeError("write outside isolated callback stack")
        cpu.hook_add(UC_HOOK_CODE,hook);cpu.hook_add(UC_HOOK_MEM_WRITE,write)
        error=None
        try:cpu.emu_start(lo,stop,count=10000)
        except Exception as exc:error=type(exc).__name__+": "+str(exc)
        probes[f"{actor}:{target}"]={"actor":actor,"target":target,"setter_calls":calls,
              "returned":cpu.reg_read(UC_X86_REG_EIP)==stop and not boundary and error is None,
              "eax":cpu.reg_read(UC_X86_REG_EAX),"boundary":boundary,"error":error}
    zero=skills.skills[0]
    return {"schema":"stoneage.pet.recovered25.zero_skill_native_preflight.r1",
        "source_sha256":EXPECTED,"source_enemy_rows":len(active),"source_skill_rows":len(skills.skills),
        "skill_id_zero":{"callback":zero.function_name,"field":zero.field,"target":zero.target,"cost":zero.cost,"illegal":zero.illegal},
        "negative_one_defined":False,"weighted_slot_counts":dict(counts),
        "weighted_variant_counts_nonadditive":{k:len(v) for k,v in byrow.items()},
        "positive_group_referenced_counts_nonadditive":{k:len(v&refs) for k,v in byrow.items()},
        "rn_weighted_slot_counts":dict(rncounts),"rn_variant_counts_nonadditive":{k:len(v) for k,v in rnrows.items()},
        "examples":dict(examples),"native_static":screens,"direct_none_callback_cases":probes,
        "direct_callback_return_count":sum(v["returned"] and v["eax"]==1 for v in probes.values()),
        "full_native_use_dispatch_verified":False,"production_skill_gate_relaxed":False,
        "official_closures":0,"npc_locked":True}

if __name__=="__main__":
    p=argparse.ArgumentParser()
    for k in ("archive","exe","data","setup"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe,a.data,a.setup),sort_keys=True))
