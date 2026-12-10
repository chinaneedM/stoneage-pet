"""Original BATTLE_ai_all / BATTLE_ai_one command-commit preflight.

No assumption that descendant source equals the saved executable. Record
exact outer function boundaries, direct/indirect calls, selector-return
branch and static operand identities for a bounded native follow-up.
"""
import argparse,json
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_wild_birth_preflight import code_symbols

def derive(archive,exe):
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_IMM,X86_OP_MEM
    raw=exe.read_bytes()
    capture.verify_archive(archive,json.loads(capture.REPORT.read_bytes())["source_member"],raw)
    _,take,*_=capture.original_image(raw,capture.SYMBOLS)
    names=defaultdict(set);starts=defaultdict(set);sections={}
    for n,a,k,st,s in code_symbols(raw):
        if n==".text":continue
        names[a].add(n);sections[a]=s
        if n.startswith("_") and (k&32 or st in (2,3)):starts[s].add(a)
    def symbol(n):
        a,=[a for a,v in names.items() if n in {x.lstrip("_") for x in v}]
        return a
    def window(n):
        a=symbol(n);b=min(v for v in starts[sections[a]] if v>a)
        assert 0<b-a<=65536
        return a,b
    cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
    reports={}
    for name in ("BATTLE_ai_all","BATTLE_ai_one"):
        lo,hi=window(name);raw_window=take(lo,hi-lo)
        ins=list(cs.disasm(raw_window,lo))
        assert ins and ins[-1].address+ins[-1].size==hi
        def row(i):
            return {"site":i.address,"operation":i.mnemonic,"operands":i.op_str}
        calls=[]
        refs=[]
        for pos,i in enumerate(ins):
            if i.mnemonic=="call":
                op=i.operands[0];t=op.imm if op.type==X86_OP_IMM else None
                calls.append({"site":i.address,"return_site":i.address+i.size,"target":t,
                              "names":sorted(names[t]) if t is not None else [],
                              "indirect":t is None,"operands":i.op_str,
                              "following":[row(j) for j in ins[pos+1:pos+8]]})
            for op in i.operands:
                if op.type==X86_OP_MEM and not op.mem.base and op.mem.disp>=0x400000:
                    refs.append({"site":i.address,"address":op.mem.disp,"index":i.reg_name(op.mem.index),
                                 "scale":op.mem.scale,"width":op.size,"symbols":sorted(names[op.mem.disp])})
                elif op.type==X86_OP_IMM and op.imm in names and not i.mnemonic.startswith(("j","call")):
                    refs.append({"site":i.address,"address":op.imm,"symbols":sorted(names[op.imm])})
        reports[name]={"start":lo,"end":hi,"sha256":sha256(raw_window).hexdigest(),
             "calls":calls,"absolute_and_indexed_references":refs,
             "instruction_witness":[row(i) for i in ins if i.mnemonic not in ("nop","lea") or "eax" in i.op_str],
             "instruction_count":len(ins)}
    data_symbols={str(a):sorted(v) for a,v in names.items() if any(
      "BattleArray" in n or "functbl" in n or n.lstrip("_") in ("BATTLE_CHECKINDEX","BATTLE_CHECKSIDE","BATTLE_CanMoveCheck","BATTLE_IsCharge") for n in v)}
    return {"schema":"stoneage.pet.recovered25.native_ai_command_commit_preflight.r1",
        "exe_sha256":sha256(raw).hexdigest(),"normal_ai_entry":symbol("BATTLE_ai_normal"),
        "functions":reports,"candidate_data_symbols":data_symbols,
        "native_outer_execution":False,"full_original_round_verified":False,
        "production_skill_gate_relaxed":False,"official_closures":0,"npc_locked":True}

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--archive",type=Path,required=True);p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe),sort_keys=True))
