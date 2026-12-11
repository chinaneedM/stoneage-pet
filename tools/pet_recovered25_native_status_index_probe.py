"""Read original status index tables and candidate label associations.

No original tick execution, status naming or admission based on table proximity.
"""
import argparse,hashlib,json,struct
from pathlib import Path
from tools.pet_recovered25_native_skill_loader import derive as load

def continuation(cpu,obs,window,skills,records,ptr,stride):
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_MEM,X86_OP_IMM
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    # Exact address referenced by native StatusAttackCheck/BadStatusAllClr.
    table=0x58ee20
    selected=("_BATTLE_StatusAttackCheck","_BATTLE_BadStatusAllClr",
              "_BATTLE_StatusSeq","_BATTLE_BadStatusString",
              "_BATTLE_MagicStatusSeq","_BATTLE_MultiStatusChange",
              "_BATTLE_MultiStatusRecovery")
    refs={};tables={}
    for label in selected:
        lo,hi=window(label)
        raw=bytes(cpu.mem_read(lo,hi-lo));seq=list(cs.disasm(raw,lo))
        indexed=[];immediate=[];bounds=[]
        for i,ins in enumerate(seq):
            for op in ins.operands:
                if op.type==X86_OP_MEM and op.mem.base==0 and op.mem.disp>=0x580000 and op.mem.disp<0x600000 and op.mem.index:
                    address=op.mem.disp
                    indexed.append({"site":ins.address,"address":address,"scale":op.mem.scale,
                       "context":[[q.address,q.mnemonic,q.op_str] for q in seq[max(0,i-3):i+4]]})
                    if address not in tables and len(tables)<48:
                        # Fixed bounded observation only; never infer array size.
                        try:
                            v=bytes(cpu.mem_read(address,64));words=struct.unpack("<16I",v)
                            entry={"words":list(words),"sha256":hashlib.sha256(v).hexdigest()}
                            strings=[]
                            for j,a in enumerate(words):
                                if 0x580000<=a<0x600000:
                                    try:
                                        text=obs.cstr(a,64)
                                        if text and all(t>=32 for t in text):
                                            strings.append({"offset":j,"pointer":a,"hex":text.hex()})
                                    except Exception:pass
                            entry["candidate_strings"]=strings;tables[address]=entry
                        except Exception:pass
                elif op.type==X86_OP_IMM and 0x580000<=op.imm<0x600000:
                    immediate.append({"site":ins.address,"address":op.imm,"mnemonic":ins.mnemonic})
            if ins.mnemonic=="cmp" and any(o.type==X86_OP_IMM and 0<=o.imm<=64 for o in ins.operands):
                bounds.append([ins.address,ins.op_str])
        refs[label]={"start":lo,"end":hi,"sha256":hashlib.sha256(raw).hexdigest(),
                     "indexed_refs":indexed,"immediate_refs":immediate,"small_compares":bounds}
    assert table in tables and all(any(r["address"]==table for r in refs[n]["indexed_refs"]) for n in selected[:2])
    return {"schema":"stoneage.pet.recovered25.native_status_index_probe.r1",
        "status_field_table_address":table,"status_field_table_prefix":tables[table]["words"],
        "table_observations":{str(k):v for k,v in sorted(tables.items())},
        "routine_references":refs,"native_field_status_mapping_verified":False,
        "native_status_tick_verified":False,"active_status_ai_continuation_verified":False,
        "new_admissions":0,"official_closures":0,"npc_locked":True}
def derive(archive,exe,data,setup):
    return load(archive,exe,data,setup,continuation=continuation)
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for k in ("archive","exe","data","setup"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe,a.data,a.setup),sort_keys=True))
