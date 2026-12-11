"""Exact read-only Recovered25 bag lookup on already verified raw character ABI."""
import argparse,hashlib,json,struct
from collections import defaultdict
from pathlib import Path
from tools.pet_recovered25_exact_member_recovery import acquire
from tools.pet_recovered25_wild_birth_preflight import code_symbols
from tools.pet_recovered25_wild_birth_replay import map_image

def derive(work):
    from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
    from unicorn.x86_const import UC_X86_REG_EAX,UC_X86_REG_EIP,UC_X86_REG_ESP,UC_X86_REG_EBP,UC_X86_REG_EFLAGS,UC_X86_REG_FPCW
    exe,source=acquire(work);raw=exe.read_bytes();sha=hashlib.sha256(raw).hexdigest()
    assert sha=="d5b08dbcbf9e8736ba8598e38e5901f123d2bff544a9cae53a9ff88ce1971e00"
    prior_raw=Path("evidence/source-screen/recovered25-native-inventory-record.json").read_bytes()
    assert hashlib.sha256(prior_raw).hexdigest()=="6811d8b92247031bc333ad8b69fc91b312b8139f1577155043bcacb1ef1cf582"
    prior=json.loads(prior_raw);offsets=prior["slot_offsets"]
    assert offsets==list(range(1216,1296,4))
    assert prior["native_slot_readback_verified"] and prior["native_attachment_record_verified"]
    names=defaultdict(set);starts=defaultdict(set);labels=defaultdict(set)
    for n,a,k,st,sec in code_symbols(raw):
        label=n.lstrip("_").split("@",1)[0];names[label].add((a,sec));labels[a].add(label)
        if n.startswith("_") and (k&32 or st in (2,3)):starts[sec].add(a)
    def window(key):
        (lo,sec),=names[key];hi=min(a for a in starts[sec] if a>lo)
        assert 0<hi-lo<=65536
        return lo,hi
    allowed={k:window(k) for k in ("CHAR_findEmptyItemBox","CHAR_getItemIndex")}
    for k in ("CHAR_CHECKINDEX","CHAR_CHECKITEMINDEX","CHAR_findEmptyItemBoxFromChar","CHAR_getCharPointer"):
        if len(names[k])==1:allowed[k]=window(k)
    allowed["prior_verified_char_check_window"]=(0x42d960,0x42d998)
    start,end=allowed["CHAR_findEmptyItemBox"];assert start==4668352
    reader=Uc(UC_ARCH_X86,UC_MODE_32);map_image(reader,raw)
    body_sha=hashlib.sha256(bytes(reader.mem_read(start,end-start))).hexdigest()
    assert body_sha==prior["call_contract"]["CHAR_findEmptyItemBox"]["sha256"]
    POOL=0x20000000;STACK=0x21000000;TOP=STACK+0x40000;STOP=STACK+0x3f000
    STRIDE=0x24a4;N=5;ACTOR=1;SIZE=(N*STRIDE+4095)&~4095
    cases=[("all_empty",list(range(20)),5),("all_full",[],-1),
           ("equipment_holes_only",list(range(5)),-1),("first_bag_slot",[5],5),
           ("middle_bag_slot",[8],8),("last_bag_slot",[19],19),
           ("equipment_and_bag_holes",[0,4,7,14],7)]
    rows=[]
    for key,holes,expected in cases:
        cpu=Uc(UC_ARCH_X86,UC_MODE_32);map_image(cpu,raw)
        cpu.mem_map(POOL,SIZE);cpu.mem_map(STACK,TOP-STACK)
        def put(a,*v):cpu.mem_write(a,struct.pack("<"+"I"*len(v),*(i&0xffffffff for i in v)))
        def signed(v):return struct.unpack("<i",struct.pack("<I",v&0xffffffff))[0]
        put(0x5ab500,N);put(0x6c63f0,POOL)
        rec=POOL+ACTOR*STRIDE
        put(rec,1);put(rec+4+54*4,1);put(rec+4+8*4,20)
        for i,off in enumerate(offsets):put(rec+off,-1 if i in holes else 200+i)
        sp=STACK+0x30000;put(sp,STOP,ACTOR)
        for reg,v in ((UC_X86_REG_ESP,sp),(UC_X86_REG_EBP,0),(UC_X86_REG_EFLAGS,2),(UC_X86_REG_FPCW,0x037f)):cpu.reg_write(reg,v)
        before=bytes(cpu.mem_read(POOL,N*STRIDE));reads=[];trace=[];blocked=[];error=None
        def hook(m,a,n,_):
            if not any(lo<=a and a+n<=hi for lo,hi in allowed.values()):
                blocked.append({"address":a,"symbols":sorted(labels[a])});m.emu_stop();return
            trace.append(a)
        def read(m,access,a,n,v,_):
            if rec<=a and a+n<=rec+STRIDE and n==4:reads.append(a-rec)
        def write(m,access,a,n,v,_):
            if not (STACK<=a and a+n<=TOP):
                blocked.append({"kind":"nonstack_write","address":a,"size":n});m.emu_stop()
        hs=[cpu.hook_add(UC_HOOK_CODE,hook),cpu.hook_add(UC_HOOK_MEM_READ,read),cpu.hook_add(UC_HOOK_MEM_WRITE,write)]
        try:cpu.emu_start(start,STOP,count=30000)
        except Exception as exc:error=type(exc).__name__+": "+str(exc)
        finally:
            for h in hs:cpu.hook_del(h)
        returned=cpu.reg_read(UC_X86_REG_EIP)==STOP and cpu.reg_read(UC_X86_REG_ESP)==sp+4
        result=signed(cpu.reg_read(UC_X86_REG_EAX)) if returned else None
        after=bytes(cpu.mem_read(POOL,N*STRIDE))
        slot_reads=[offsets.index(off) for off in reads if off in offsets]
        rows.append({"key":key,"holes":holes,"expected":expected,"returned":returned,
                     "result":result,"slot_reads":slot_reads,"record_unchanged":before==after,
                     "blocked":blocked,"error":error,"executed_count":len(trace),
                     "matched":returned and result==expected and before==after and not blocked and not error})
    return {"schema":"stoneage.pet.recovered25.native_bag_lookup.r1","source":source,"exe_sha256":sha,
            "function":{"start":start,"end":end,"body_sha256":body_sha},
            "prior_inventory_sha256":hashlib.sha256(prior_raw).hexdigest(),"cases":rows,
            "matches":sum(v["matched"] for v in rows),
            "scope":"Original CHAR_findEmptyItemBox and native character getters on synthetic actual records; no attachment, owner, EXP, payout or official deployment claim.",
            "official_closures":0,"npc_locked":True}
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--work",required=True);a=p.parse_args()
    print(json.dumps(derive(a.work),sort_keys=True))
