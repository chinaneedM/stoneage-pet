"""Locate actual recovered25 round readiness guards before native StatusSeq.

Static call-site evidence only, not a full original round or readiness proof.
"""
import argparse,hashlib,json
from pathlib import Path
from tools.pet_recovered25_native_skill_loader import derive as load

def continuation(cpu,obs,window,skills,records,ptr,stride):
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    target,end=window("_BATTLE_StatusSeq")
    assert (target,end)==(5386240,5394368)
    assert hashlib.sha256(bytes(cpu.mem_read(target,end-target))).hexdigest()=="27e9fb2c0f4c4dec9d0677c67fd2840f386cb90ea19874ebcef93501b9ce7c5d"
    symbols=sorted({n for names in obs.names.values() for n in names if n.startswith("_BATTLE_")})
    assert 0<len(symbols)<2000
    visited=set();callers=[];skipped=[];total_bytes=0
    for label in symbols:
        try:lo,hi=window(label)
        except (KeyError,ValueError,AssertionError):
            skipped.append(label);continue
        if (lo,hi) in visited:continue
        visited.add((lo,hi))
        raw=bytes(cpu.mem_read(lo,hi-lo));total_bytes+=len(raw)
        assert total_bytes<8*1024*1024
        # A bounded linear disassembly; record coverage, do not claim
        # completeness for indirect or inlined calls.
        seq=list(cs.disasm(raw,lo))
        for i,ins in enumerate(seq):
            if ins.mnemonic!="call" or ins.operands[0].type!=X86_OP_IMM or ins.operands[0].imm!=target:continue
            context=[]
            for q in seq[max(0,i-95):i+35]:
                row={"address":q.address,"mnemonic":q.mnemonic,"operands":q.op_str}
                if q.mnemonic=="call" and q.operands[0].type==X86_OP_IMM:
                    row["called_names"]=sorted(obs.names.get(q.operands[0].imm,()))
                context.append(row)
            callers.append({"label":label,"start":lo,"end":hi,"body_sha256":hashlib.sha256(raw).hexdigest(),
                "call_site":ins.address,"return_site":ins.address+ins.size,
                "decoded_end":seq[-1].address+seq[-1].size,"context":context})
    assert callers and len(callers)<=16
    return {"schema":"stoneage.pet.recovered25.native_round_readiness_probe.r1",
        "status_seq_address":target,"scanned_function_windows":len(visited),"scanned_bytes":total_bytes,
        "unresolved_symbols":skipped,"direct_callers":callers,"direct_caller_count":len(callers),
        "native_round_readiness_verified":False,"active_status_ai_continuation_verified":False,
        "new_admissions":0,"official_closures":0,"npc_locked":True}
def derive(archive,exe,data,setup):
    return load(archive,exe,data,setup,continuation=continuation)
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for k in ("archive","exe","data","setup"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe,a.data,a.setup),sort_keys=True))
