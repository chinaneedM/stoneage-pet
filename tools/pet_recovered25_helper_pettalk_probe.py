"""Bounded native consumer screen for the two helper pet-talk configurations.

No raw dialogue, executable bytes, full disassembly, grant inference or
original event execution. Compare config identities with native field xrefs.
"""
import argparse
from collections import defaultdict, Counter
from hashlib import sha256
import json
from pathlib import Path

from tools.pet_recovered25_native_pickup_boundary import setup, context_rows
from tools.pet_recovered25_native_follow_callers import decoded_edges
from tools.pet_recovered25_rebirth_binary_screen import EXE_SHA, ARCHIVE_SHA
from tools.pet_recovered25_helper_npc_source_audit import FIELD
from tools.stoneage_recovered25_enemy_exp_binary_preflight import sections

ROOT=Path(__file__).resolve().parents[1]
CONFIGS={
    718:("pettalk/ptalk01.arg","2f832739408ff58d77a5c3d4642002e4811b6370e91c1826d4e1d23d218462a0"),
    401:("pettalk/ptalk06.arg","eb5d8c907717b87fc02919f289f8ad665c0655a883bac783668e4747248195c9"),
}
TOKENS=("PetTempNo","EnemyPetNo","PetTalk","AddItem","LimitLevel","GetPet","EventRun","TalkRun")

def derive(archive,exe):
    from capstone.x86_const import X86_OP_IMM, X86_OP_MEM
    raw,take,names,starts,cs=setup(archive,exe)
    assert sha256(raw).hexdigest()==EXE_SHA
    base,regions=sections(raw)
    configs=[]
    for tid,(relative,digest) in sorted(CONFIGS.items()):
        data=(exe.parent/"data/npc"/relative).read_bytes()
        assert sha256(data).hexdigest()==digest
        fields=[(i,m[1].decode("ascii").lower(),m[2].strip()) for i,l in enumerate(data.splitlines(),1)
                if (m:=FIELD.fullmatch(l))]
        assert [int(v) for _,k,v in fields if k=="pettempno"]==[tid]
        configs.append({"template":tid,"path":relative,"sha256":digest,
            "field_counts":dict(Counter(k for _,k,_ in fields)),
            "numeric_fields":[{"line":i,"key":k,"value":int(v)} for i,k,v in fields
                              if k in ("pettempno","limitlevel","floor") and v.isdigit()],
            "grant_literal_field_count":sum(k=="getpet" for _,k,_ in fields)})
    string_refs=defaultdict(set)
    for token in TOKENS:
        needle=token.lower().encode()
        for _,rva,size,ptr,flags in regions:
            if flags & 0x20000000: continue
            data=raw[ptr:ptr+size].lower()
            cursor=0
            while (i:=data.find(needle,cursor))>=0:
                cursor=i+1
                # Exact NUL-terminated token or token followed by delimiter/digit.
                tail=data[i+len(needle):i+len(needle)+1]
                if tail in (b"\0",b":",b"=",b"%") or (tail and tail.isdigit()):
                    string_refs[base+rva+i].add(token)
    windows=[]
    unresolved=[]
    for section,addrs in sorted(starts.items()):
        ordered=sorted(addrs)
        for a,b in zip(ordered,ordered[1:]):
            aliases=sorted(names[a])
            if not any("pettalk" in n.lower() for n in aliases): continue
            if not 0<b-a<=65536:
                unresolved.append({"aliases":aliases,"reason":"window_size"});continue
            try: body=take(a,b-a)
            except ValueError:
                unresolved.append({"aliases":aliases,"reason":"raw_window_unavailable"});continue
            ops,end,edges=decoded_edges(cs,body,a,set(names))
            calls=[{**e,"symbols":sorted(names[e["target"]])} for e in edges]
            refs=[]
            for ins in ops:
                for op in ins.operands:
                    va=op.imm if op.type==X86_OP_IMM else (op.mem.disp if op.type==X86_OP_MEM and not op.mem.base and not op.mem.index else None)
                    if va in string_refs:
                        refs.append({"site":ins.address,"address":va,"tokens":sorted(string_refs[va])})
            sites={r["site"] for r in refs if "PetTempNo" in r["tokens"]}
            windows.append({"aliases":aliases,"start":a,"end":b,"decoded_end":end,
                "sha256":sha256(body).hexdigest(),"field_refs":refs,
                "direct_calls":calls,"pettempno_context":context_rows(ops,sites,before=4,after=10)})
    assert windows and any("PetTalk_CheckPetEvent" in x["aliases"] for x in windows)
    grant_names={"ENEMY_createPetFromEnemyIndex","NPC_EventAddPet","NPC_ActionAddPet",
                 "NPC_TransmigrationAddPet","CHAR_setCharPet","pet_make","CHECK_ReplacePET"}
    direct=[{"caller":w["aliases"],"site":c["site"],"symbols":c["symbols"]}
            for w in windows for c in w["direct_calls"] if grant_names.intersection(c["symbols"])]
    return {"schema":"stoneage.pet.recovered25.helper_pettalk_probe.r1",
        "archive_sha256":ARCHIVE_SHA,"exe_sha256":EXE_SHA,"configs":configs,
        "string_token_counts":{k:sum(k in v for v in string_refs.values()) for k in TOKENS},
        "native_windows":windows,"unresolved_windows":unresolved,
        "direct_grant_candidate_edges":direct,"native_execution":False,
        "helper401_acquisition_verified":False,"absence_of_direct_call_not_exhaustive":True,
        "official_closures":0,"npc_locked":True}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe),sort_keys=True))
