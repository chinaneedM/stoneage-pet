"""Exact recovered25 EXP accumulation and level table accessor.
Independent bounded calls on the same original executable. Do not infer
level-up, natural payout, or full loader behavior from these helper tests.
"""
import argparse,hashlib,json,struct,re
from collections import defaultdict
from pathlib import Path
from tools.pet_recovered25_exact_member_recovery import acquire
from tools.pet_recovered25_wild_birth_preflight import code_symbols
from tools.pet_recovered25_wild_birth_replay import map_image

def derive(work):
    from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ
    from unicorn.x86_const import UC_X86_REG_EAX,UC_X86_REG_EIP,UC_X86_REG_ESP,UC_X86_REG_EBP,UC_X86_REG_EFLAGS,UC_X86_REG_FPCW
    exe,source=acquire(work);raw=exe.read_bytes()
    assert hashlib.sha256(raw).hexdigest()=="d5b08dbcbf9e8736ba8598e38e5901f123d2bff544a9cae53a9ff88ce1971e00"
    prior_raw=Path("evidence/source-screen/recovered25-native-getexpgold-entry-r5.json").read_bytes()
    assert hashlib.sha256(prior_raw).hexdigest()=="df88bf18425dc556fc6c9b7a20ddb3fd34915a335b56203110b2c8a69446ed09"
    prior=json.loads(prior_raw)
    contracts={k:prior["field_helper_contracts"][k] for k in ("CHAR_AddMaxExp","CHAR_GetLevelExp")}
    names=defaultdict(set);starts=defaultdict(set)
    for n,a,k,st,sec in code_symbols(raw):
        names[n.lstrip("_")].add((a,sec))
        if n.startswith("_") and (k&32 or st in (2,3)):starts[sec].add(a)
    reader=Uc(UC_ARCH_X86,UC_MODE_32);map_image(reader,raw)
    for k,c in contracts.items():
        (lo,sec),=names[k];hi=min(v for v in starts[sec] if v>lo)
        assert (lo,hi)==(c["start"],c["end"])
        assert hashlib.sha256(bytes(reader.mem_read(lo,hi-lo))).hexdigest()==c["body_sha256"]
    assert contracts["CHAR_AddMaxExp"]["start"]==4404896
    assert contracts["CHAR_GetLevelExp"]["start"]==4497184
    probe=Path(".shared-governance/research/recovered/STONEAGE-25-EXP-PROBE-R1.txt").read_bytes()
    assert hashlib.sha1(b"blob "+str(len(probe)).encode()+b"\0"+probe).hexdigest()=="81198c2c52e8eeb0cc4ff48337bb646ff124227c"
    assert b"EXP_SHA256|567569dce769ef6a2ae282297890bb5619cbb418acf2987a8b00062e0e137240" in probe
    samples={int(a):int(b) for a,b in re.findall(rb"LEVEL_SAMPLE\|(\d+)\|need=(\d+)\|",probe)}
    assert samples[1]==0 and len(samples)>15 and max(samples)==199
    POOL=0x20000000;STACK=0x21000000;TOP=STACK+0x40000;STOP=STACK+0x3f000
    STRIDE=0x24a4;N=10;SIZE=(N*STRIDE+4095)&~4095;EXP_OFF=4+58*4
    CAP=0x48f73300;TABLE=0x56ff00
    def fresh():
        cpu=Uc(UC_ARCH_X86,UC_MODE_32);map_image(cpu,raw)
        cpu.mem_map(POOL,SIZE);cpu.mem_map(STACK,TOP-STACK)
        def put(a,*v):cpu.mem_write(a,struct.pack("<"+"I"*len(v),*(i&0xffffffff for i in v)))
        def read(a):return struct.unpack("<i",bytes(cpu.mem_read(a,4)))[0]
        put(0x5ab500,N);put(0x6c63f0,POOL)
        for i in range(N):
            rec=POOL+i*STRIDE;put(rec,1);put(rec+4+54*4,3);put(rec+4+8*4,20);put(rec+EXP_OFF,111+i)
        return cpu,put,read
    def invoke(cpu,put,read,key,args,allowed_write=None):
        lo,hi=contracts[key]["start"],contracts[key]["end"]
        sp=STACK+0x30000;put(sp,STOP,*args)
        for reg,v in ((UC_X86_REG_ESP,sp),(UC_X86_REG_EBP,0),(UC_X86_REG_EFLAGS,2),(UC_X86_REG_FPCW,0x037f)):cpu.reg_write(reg,v)
        boundary=[];writes=[];table_reads=[];trace=[];error=None
        def hook(m,a,n,_):
            if not (lo<=a and a+n<=hi):
                boundary.append({"kind":"unqualified_code","address":a});m.emu_stop();return
            trace.append(a)
        def write(m,access,a,n,v,_):
            if STACK<=a and a+n<=TOP:return
            if allowed_write is not None and a==allowed_write and n==4:
                writes.append({"offset":EXP_OFF,"before":read(a),"after":v&0xffffffff});return
            boundary.append({"kind":"unqualified_write","address":a,"size":n});m.emu_stop()
        def rd(m,access,a,n,v,_):
            if TABLE<=a and a+n<=TABLE+200*4:table_reads.append((a-TABLE)//4)
        hs=[cpu.hook_add(UC_HOOK_CODE,hook),cpu.hook_add(UC_HOOK_MEM_WRITE,write),cpu.hook_add(UC_HOOK_MEM_READ,rd)]
        try:cpu.emu_start(lo,STOP,count=10000)
        except Exception as exc:error=type(exc).__name__+": "+str(exc)
        finally:
            for h in hs:cpu.hook_del(h)
        returned=cpu.reg_read(UC_X86_REG_EIP)==STOP and cpu.reg_read(UC_X86_REG_ESP)==sp+4
        eax=struct.unpack("<i",struct.pack("<I",cpu.reg_read(UC_X86_REG_EAX)&0xffffffff))[0]
        return {"returned":returned,"eax":eax if returned else None,"boundary":boundary,"error":error,
                "writes":writes,"table_reads":table_reads,"executed_count":len(trace)}
    add=[]
    # All nonnegative, no signed overflow in addition. Above-cap initial
    # values are explicit synthetic controls, not legal saved-state claims.
    for actor in (1,4,7):
        for before,award in ((0,0),(321,17),(98765,0),(CAP-1,1),(CAP-1,2),(CAP,100),(CAP+1,0)):
            cpu,put,read=fresh();addr=POOL+actor*STRIDE+EXP_OFF;put(addr,before)
            snapshot=bytes(cpu.mem_read(POOL,N*STRIDE));expected=min(CAP,before+award)
            v=invoke(cpu,put,read,"CHAR_AddMaxExp",(actor,award),addr)
            oracle=bytearray(snapshot);struct.pack_into("<I",oracle,actor*STRIDE+EXP_OFF,expected)
            v.update({"actor":actor,"before":before,"award":award,"expected":expected,"after":read(addr),
                      "other_bytes_unchanged":bytes(cpu.mem_read(POOL,N*STRIDE))==oracle})
            v["matched"]=v["returned"] and not v["boundary"] and not v["error"] and v["after"]==expected and v["other_bytes_unchanged"] and len(v["writes"])==1 and v["writes"][0]["after"]==expected
            add.append(v)
    table=[]
    # First use unique synthetic sentinel values at every legal raw index.
    # Then use only source sample rows already published in the accepted
    # derived report; this is a binding control, not execution of LoadEXP.
    for mode in ("sentinel","accepted_report_samples"):
        values=[900000+i*37 for i in range(200)]
        if mode=="accepted_report_samples":
            for i,value in samples.items():values[i]=value
            indices=sorted(samples)
        else:indices=[-1,0,1,2,20,21,139,140,159,160,198,199,200]
        for idx in indices:
            cpu,put,read=fresh()
            put(TABLE,*values);before=bytes(cpu.mem_read(TABLE,800));actor_before=bytes(cpu.mem_read(POOL,N*STRIDE))
            v=invoke(cpu,put,read,"CHAR_GetLevelExp",(7,idx))
            expected=values[idx] if 0<=idx<200 else -1
            reads=[idx] if 0<=idx<200 else []
            v.update({"mode":mode,"raw_index":idx,"current_level_if_index_is_level_plus_one":idx-1 if 1<=idx<200 else None,
                      "expected":expected,"table_unchanged":bytes(cpu.mem_read(TABLE,800))==before,
                      "actor_pool_unchanged":bytes(cpu.mem_read(POOL,N*STRIDE))==actor_before})
            v["matched"]=v["returned"] and not v["boundary"] and not v["error"] and v["eax"]==expected and v["table_reads"]==reads and not v["writes"] and v["table_unchanged"] and v["actor_pool_unchanged"]
            table.append(v)
    return {"schema":"stoneage.pet.recovered25.native_exp_helpers.r1","source":source,
            "contracts":{k:{x:v[x] for x in ("start","end","body_sha256")} for k,v in contracts.items()},
            "exp_field":58,"exp_record_offset":EXP_OFF,"cap":CAP,"table_address":TABLE,"raw_index_max":199,
            "source_probe_git_blob":"81198c2c52e8eeb0cc4ff48337bb646ff124227c","source_table_sha256":"567569dce769ef6a2ae282297890bb5619cbb418acf2987a8b00062e0e137240",
            "addition_cases":add,"table_cases":table,"addition_matches":sum(v["matched"] for v in add),"table_matches":sum(v["matched"] for v in table),
            "source_loader_executed":False,"scope":"Actual AddMaxExp and GetLevelExp bodies; bounded nonnegative additions without signed overflow, synthetic table sentinels plus accepted report sample rows. No full source table, LoadEXP, natural EXP payout, level-up, compliance or official deployment.",
            "official_closures":0,"npc_locked":True}
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--work",required=True);a=p.parse_args()
    print(json.dumps(derive(a.work),sort_keys=True))
