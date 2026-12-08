"""Resolve alternate acquisition leads without conflating numeric namespaces.

Reopen the same preserved NPC tree, identify the paths/values of ambiguous
enemyPetNo and petTempNo hits, and inspect bounded native caller operands
of action/transmigration/replacement pet grant functions. Static evidence
only; actual grant and task eligibility remain separate.
"""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re

from tools import stoneage_capture_roster_source as cap
from tools.pet_recovered25_rebirth_binary_screen import EXE_SHA, ARCHIVE_SHA
from tools.pet_recovered25_helper_npc_source_audit import FIELD, source_hits, file_sha, HELPERS
from tools.pet_recovered25_wild_birth_preflight import code_symbols, describe_operand
from tools.stoneage_recovered25_enemybase_runtime import load_recovered25_enemybase_runtime
from tools.stoneage_encount_chain_probe import parse_enemy

ROOT = Path(__file__).resolve().parents[1]
TARGETS = frozenset((*HELPERS, *HELPERS.values()))
SCREEN_SHA = "bbbb247cc211710294db684797ad22450192dfc155135a39f2ab9c8cd9f8cfb0"
EXTRA_CALLEES = {"NPC_TransmigrationAddPet", "NPC_ActionAddPet",
                 "NPC_EventAddEgg", "CHECK_ReplacePET", "pet_make"}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def native_operands(raw, take, screen):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    starts, named = defaultdict(set), defaultdict(set)
    for name, addr, kind, storage, section in code_symbols(raw):
        named[name.lstrip("_").split("@",1)[0]].add((addr, section))
        if name.startswith("_") and (kind & 0x20 or storage in (2,3)):
            starts[section].add(addr)
    cs = Cs(CS_ARCH_X86,CS_MODE_32)
    cs.detail = True
    edges = [e for e in screen["ordinary_grant_callers"] if e["caller"] in EXTRA_CALLEES]
    for f in screen["candidate_functions"]:
        if f["symbol"] in EXTRA_CALLEES:
            edges.extend(f["incoming"])
    edges = {(e["caller_va"],e["call_va"]):e for e in edges}
    results = []
    for e in sorted(edges.values(),key=lambda x:x["call_va"]):
        matches = [(addr,section) for addr,section in named[e["caller"]] if addr==e["caller_va"]]
        if len(matches)!=1:
            raise ValueError("native caller symbol drift")
        start,section=matches[0]
        end=min(a for a in starts[section] if a>start)
        if not 0<end-start<=65536:
            raise ValueError("unexpected native caller size")
        payload=take(start,end-start)
        ins=list(cs.disasm(payload,start))
        at=[i for i,x in enumerate(ins) if x.address==e["call_va"]]
        if len(at)!=1:
            raise ValueError("pinned call not decoded")
        i=at[0]; call=ins[i]
        assert call.mnemonic=="call" and len(call.operands)==1
        assert call.operands[0].type==X86_OP_IMM and call.operands[0].imm==e["callee_va"]
        # No full disassembly: retain only bounded argument-related operand
        # shapes and immediate-number hits for later control-flow review.
        nearby=[dict(offset=x.address-start,mnemonic=x.mnemonic,
                     operands=[describe_operand(op,x) for op in x.operands])
                for x in ins[max(0,i-14):i] if x.mnemonic in ("push","mov","lea","add","sub","imul","shl")]
        literal_hits=[dict(offset=x.address-start,mnemonic=x.mnemonic,
                           matching_immediates=[op.imm for op in x.operands
                               if op.type==X86_OP_IMM and op.imm in TARGETS])
                      for x in ins if any(op.type==X86_OP_IMM and op.imm in TARGETS for op in x.operands)]
        results.append(dict(edge=e,caller_window_sha256=sha(payload),
                            nearby_argument_operand_shapes=nearby,
                            numeric_immediate_hits=literal_hits,
                            immediate_hit_is_not_proven_grant_argument=True))
    assert results
    return results


def derive(archive, exe):
    raw=exe.read_bytes()
    if file_sha(archive)!=ARCHIVE_SHA or sha(raw)!=EXE_SHA:
        raise ValueError("archive/executable fingerprint drift")
    _,take,_,_,_=cap.original_image(raw,cap.SYMBOLS)
    cap.verify_archive(archive,json.loads(cap.REPORT.read_bytes())["source_member"],raw)
    screen_raw=(ROOT/"evidence/source-screen/recovered25-getpet-handler-screen.json").read_bytes()
    if sha(screen_raw)!=SCREEN_SHA:
        raise ValueError("accepted static receipt drift")
    screen=json.loads(screen_raw)
    data=exe.parent/"data";npc=data/"npc";setup=exe.parent/"setup.cf"
    if file_sha(data/"enemy.txt")!="cc7418d3b6726f1c458fef9e44a24696d05f076b67c62a56ed2293e26ae63bb6":
        raise ValueError("enemy fingerprint drift")
    if file_sha(data/"enemybase.txt")!="1be7d5226798f7abaabe1f1e74aa1533fcd10e3eaf43f6497d63afa91df3e8b7":
        raise ValueError("enemybase fingerprint drift")
    base=load_recovered25_enemybase_runtime(data_dir=data,setup=setup)
    _,rows,bad,_,_=parse_enemy(data/"enemy.txt")
    assert not bad
    instances={}
    for row in rows:
        instances.setdefault(row["id"],row["tempno"])
    assert all(instances.get(k)==v for k,v in HELPERS.items())
    templates=[dict(template=t,name=base.templates[t].name,graphic_id=base.templates[t].graphic_id,
                    instance=i,skill_ids=list(base.templates[t].skill_ids))
               for i,t in sorted(HELPERS.items())]
    files=sorted(p for p in npc.rglob("*") if p.is_file())
    assert len(files)==2205
    hits=[]
    for p in files:
        rel=p.relative_to(npc).as_posix()
        raw_file=p.read_bytes()
        relevant=[h for h in source_hits(rel,raw_file) if h["field"] in ("enemypetno","pettempno")]
        if not relevant:
            continue
        # Keep all field names in this source file for context, never dialogue
        # or script contents. A numeric hit alone cannot determine the role.
        keys=Counter(m[1].decode("ascii").lower() for line in raw_file.splitlines()
                     if (m:=FIELD.fullmatch(line)))
        for h in relevant:
            hits.append({**h,"file_sha256":sha(raw_file),"file_field_keys":sorted(keys),
                         "template_namespace_candidates":[n for n in h["matched_numbers"] if n in HELPERS.values()],
                         "instance_namespace_candidates":[n for n in h["matched_numbers"] if n in HELPERS]})
    assert Counter(h["field"] for h in hits)=={"enemypetno":100,"pettempno":2}
    # Group repeated NPC configurations without dropping the original path/line.
    counts=Counter((h["field"],n) for h in hits for n in h["matched_numbers"])
    return dict(schema="stoneage.pet.recovered25.helper_alternate_acquisition.r1",
                archive_sha256=ARCHIVE_SHA,exe_sha256=EXE_SHA,
                accepted_getpet_screen_sha256=SCREEN_SHA,helpers=templates,
                source_field_hits=hits,source_field_counts=[
                    dict(field=k[0],number=k[1],count=n) for k,n in sorted(counts.items())],
                native_caller_operand_witnesses=native_operands(raw,take,screen),
                direct_grant_from_ambiguous_fields_verified=False,
                helper401_acquisition_verified=False,full_quest_execution_verified=False,
                historical_official_deployment_verified=False,original_assets_published=False,
                official_closures=0,npc_locked=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe),sort_keys=True))
