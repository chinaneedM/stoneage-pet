"""Bounded original status token table discovery.

Record references in actual parser instructions and candidate short strings
from referenced arrays. Names become authoritative only after parser index
semantics are independently established.
"""
import argparse,hashlib,json,struct
from pathlib import Path
from tools.pet_recovered25_native_skill_loader import derive as load

def continuation(cpu,obs,window,skills,records,ptr,stride):
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_IMM,X86_OP_MEM
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    lo,hi=window("_PETSKILL_StatusChange")
    raw=bytes(cpu.mem_read(lo,hi-lo))
    assert (lo,hi)==(5578928,5579920)
    assert hashlib.sha256(raw).hexdigest()=="4cc26a7e047f1f61302459f1abca0bd844d7a10f2a2fd8ac5ae6714de1f8ce3d"
    seq=list(cs.disasm(raw,lo)); refs={};candidates={}
    def observe(address):
        if address in candidates or not 0x580000<=address<0x600000:return
        try:v=bytes(cpu.mem_read(address,48))
        except Exception:return
        words=struct.unpack("<12I",v)
        values=[]
        for i,a in enumerate(words):
            if not 0x580000<=a<0x600000:continue
            try:b=obs.cstr(a,64)
            except Exception:continue
            if len(b)<=32:values.append({"index":i,"pointer":a,"hex":b.hex()})
        candidates[address]={"sha256":hashlib.sha256(v).hexdigest(),"pointer_strings":values,
            "inline_two_byte_prefixes":[v[i:i+2].hex() for i in range(0,24,2)],
            "inline_four_byte_prefixes":[v[i:i+2].hex() for i in range(0,48,4)]}
    for i,ins in enumerate(seq):
        for op in ins.operands:
            a=op.imm if op.type==X86_OP_IMM else op.mem.disp if op.type==X86_OP_MEM and op.mem.base==0 else None
            if a is not None and 0x580000<=a<0x600000:
                observe(a);refs.setdefault(a,[]).append({"site":ins.address,"op":ins.op_str,
                    "context":[[q.address,q.mnemonic,q.op_str] for q in seq[max(0,i-3):i+4]]})
    symbols=[]
    for address,names in obs.names.items():
        for name in names:
            if "aszstatus" in name.lower() or "statustbl" in name.lower():
                symbols.append({"name":name,"address":address})
                observe(address)
    # Restrict emitted data to directly referenced short tables. No raw
    # executable sections or broad text scans.
    window_rows=[[q.address,q.mnemonic,q.op_str] for q in seq if 5579110<=q.address<=5579255]
    # Exact parser reference and branch structure, not a table guessed
    # from nearby strings. Match the original token bytes before naming.
    field_table=struct.unpack("<12i",bytes(cpu.mem_read(0x58ee20,48)))
    assert field_table==(-1,41,42,43,44,45,46,47,48,49,50,189)
    token_table=candidates[0x58eea0]["pointer_strings"]
    expected=("全","毒","麻","眠","石","醉","亂","虛","劇","障","默","煞")
    assert len(token_table)==12
    assert [(v["index"],bytes.fromhex(v["hex"]).decode("cp950")) for v in token_table]==list(enumerate(expected))
    assert candidates[0x58eea0]["sha256"]=="d08d4dd303485968b0b94f3b4ad912671f54059875abd0a3774d1b84789f31d8"
    assert any(r["site"]==5579187 for r in refs[0x58eea0])
    instructions={q.address:(q.mnemonic,q.op_str) for q in seq}
    for address,pair in {5579173:("mov","esi, 1"),5579187:("mov","eax, dword ptr [esi*4 + 0x58eea0]"),
        5579194:("mov","edx, 2"),5579207:("call","0x55b300"),
        5579220:("inc","esi"),5579221:("cmp","esi, 0xb"),5579224:("jle","0x5521b0")}.items():
        assert instructions[address]==pair
    joined=[{"index":i,"field":field,"token":token,"token_hex":token_table[i]["hex"]}
        for i,(field,token) in enumerate(zip(field_table,expected))]
    return {"schema":"stoneage.pet.recovered25.native_status_token_table.r2",
        "native_token_index_join_verified":True,"native_token_field_join":joined,
        "parser_valid_token_indices":[1,11],
        "barrier_token_field_verified":joined[9]["field"]==49 and joined[9]["token"]=="障",
        "parser_sha256":hashlib.sha256(raw).hexdigest(),"symbol_candidates":symbols,
        "parser_references":{str(k):v for k,v in sorted(refs.items())},
        "candidate_tables":{str(k):v for k,v in sorted(candidates.items())},
        "parser_scan_window":window_rows,
        "native_field_status_mapping_verified":False,"native_status_tick_verified":False,
        "active_status_ai_continuation_verified":False,"new_admissions":0,"official_closures":0,"npc_locked":True}
def derive(archive,exe,data,setup):
    return load(archive,exe,data,setup,continuation=continuation)
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for k in ("archive","exe","data","setup"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe,a.data,a.setup),sort_keys=True))
