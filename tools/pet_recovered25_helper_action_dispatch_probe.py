"""Resolve direct event/action parameter witnesses in the two pinned helper configs.

No dialogue or executable payload exported. Numeric occurrences and token
references are candidates, not an executed grant or exhaustive reachability.
"""
import argparse
from collections import defaultdict, Counter
from hashlib import sha256
import json
from pathlib import Path
import re

from tools.pet_recovered25_helper_pettalk_probe import CONFIGS
from tools.pet_recovered25_native_pickup_boundary import setup, context_rows
from tools.pet_recovered25_native_follow_callers import decoded_edges
from tools.pet_recovered25_helper_npc_source_audit import FIELD
from tools.pet_recovered25_rebirth_binary_screen import EXE_SHA, ARCHIVE_SHA
from tools.stoneage_recovered25_enemy_exp_binary_preflight import sections

ROOT=Path(__file__).resolve().parents[1]
IDS={401,718,1479,2547}
SYMBOLS={"PetTalk_RunEvent","Action_RunDoEventAction","NPC_ActionAddPet"}
TOKEN=re.compile(rb"[A-Za-z][A-Za-z0-9_]{1,63}")
NUM=re.compile(rb"(?<![0-9A-Za-z_])-?[0-9]+(?![0-9A-Za-z_])")
SAFE={"getpet","addpet","delpet","pettempno","enemypetno","pet","petno",
      "additem","delitem","eventrun","talkrun","event","setevent","endsetflg","nowsetflg",
      "limitlevel","floor","action","replacepet","transmigration","trans"}

def derive(archive,exe):
    from capstone.x86_const import X86_OP_IMM, X86_OP_MEM
    raw,take,names,starts,cs=setup(archive,exe)
    assert sha256(raw).hexdigest()==EXE_SHA
    base,regions=sections(raw)
    def literal(va):
        for _,rva,size,ptr,flags in regions:
            if flags&0x20000000 or not base+rva<=va<base+rva+size: continue
            off=ptr+va-base-rva
            end=raw.find(b"\0",off,min(off+128,ptr+size))
            if end<0: return None
            data=raw[off:end]
            if not data or not all(32<=v<127 for v in data): return None
            return data
        return None
    windows=[]
    native_keys=set()
    for section,addrs in sorted(starts.items()):
        ordered=sorted(addrs)
        for a,b in zip(ordered,ordered[1:]):
            aliases=set(names[a])
            if not aliases&SYMBOLS: continue
            assert 0<b-a<=65536
            body=take(a,b-a)
            ops,end,edges=decoded_edges(cs,body,a,set(names))
            refs=[]
            for ins in ops:
                for op in ins.operands:
                    va=op.imm if op.type==X86_OP_IMM else (op.mem.disp if op.type==X86_OP_MEM and not op.mem.base and not op.mem.index else None)
                    if va is None: continue
                    s=literal(va)
                    if s is None: continue
                    # Export only safe command-shaped identifiers (not text).
                    token=s.decode("ascii").lower()
                    if TOKEN.fullmatch(s):
                        native_keys.add(token)
                    refs.append({"site":ins.address,"address":va,"sha256":sha256(s).hexdigest(),"length":len(s),
                                 "known_key":token if token in SAFE else None,
                                 "identifier_shape":bool(TOKEN.fullmatch(s))})
            selected=[{**e,"symbols":sorted(names[e["target"]])} for e in edges]
            sites={e["site"] for e in selected if set(e["symbols"])&SYMBOLS}
            windows.append({"aliases":sorted(aliases),"start":a,"end":b,"decoded_end":end,
                 "sha256":sha256(body).hexdigest(),"refs":refs,"direct_calls":selected,
                 "dispatch_context":context_rows(ops,sites,before=12,after=3)})
    assert {s for w in windows for s in w["aliases"] if s in SYMBOLS}==SYMBOLS
    assert any("Action_RunDoEventAction" in e["symbols"] for w in windows if "PetTalk_RunEvent" in w["aliases"] for e in w["direct_calls"])
    assert any("NPC_ActionAddPet" in e["symbols"] for w in windows if "Action_RunDoEventAction" in w["aliases"] for e in w["direct_calls"])
    configs=[]
    for tid,(rel,digest) in sorted(CONFIGS.items()):
        raw_config=(exe.parent/"data/npc"/rel).read_bytes()
        assert sha256(raw_config).hexdigest()==digest
        entries=[]
        for i,line in enumerate(raw_config.splitlines(),1):
            m=FIELD.fullmatch(line)
            if not m: continue
            key=m[1].decode("ascii").lower()
            if not key.startswith(("eventrun","talkrun","both","free","other")): continue
            val=m[2].strip()
            tokens={t.decode("ascii").lower() for t in TOKEN.findall(val)}
            nums=[int(n) for n in NUM.findall(val)]
            matches=tokens&native_keys
            entries.append({"line":i,"key":key,"value_sha256":sha256(val).hexdigest(),
                            "value_length":len(val),"numeric_tokens":nums,"helper_numbers":[n for n in nums if n in IDS],
                            "known_command_tokens":sorted(tokens&SAFE),
                            "native_identifier_matches":[{"token_sha256":sha256(t.encode()).hexdigest(),"length":len(t),"known_key":t if t in SAFE else None} for t in sorted(matches)],
                            "delimiter_counts":{chr(c):val.count(bytes([c])) for c in (44,58,59,61,124,38)}})
        assert entries
        configs.append({"template":tid,"path":rel,"sha256":digest,"action_entries":entries,
                        "helper_number_entry_count":sum(bool(x["helper_numbers"]) for x in entries),
                        "native_identifier_match_entry_count":sum(bool(x["native_identifier_matches"]) for x in entries)})
    return {"schema":"stoneage.pet.recovered25.helper_action_dispatch_probe.r1",
            "archive_sha256":ARCHIVE_SHA,"exe_sha256":EXE_SHA,"native_windows":windows,"configs":configs,
            "native_execution":False,"helper401_acquisition_verified":False,"official_closures":0,"npc_locked":True}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe),sort_keys=True))
