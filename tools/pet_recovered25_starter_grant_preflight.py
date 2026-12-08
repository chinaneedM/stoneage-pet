"""Source-bound ordinary starter-pet grant preflight.

Join the four hometown instance IDs from the pinned descendant baseline to
the actual configured recovered25 master records. Independently locate the
compiled creation/grant functions and direct call edges. This does NOT
equate a static call edge with observed grant, prove the hometown expression,
or merge later configurable starter behavior into the historical baseline.
No raw original files, disassembly listings, or saves emitted.
"""
import argparse
from collections import defaultdict
import json
from pathlib import Path

from tools import stoneage_capture_roster_source as capture
from tools.pet_recovered25_enemy_loader_preflight import FILES
from tools.pet_recovered25_wild_birth_preflight import code_symbols, sha, describe_operand
from tools.stoneage_encount_chain_probe import parse_enemy
from tools.stoneage_enemy_instance_probe import setup_value
from tools.stoneage_recovered25_enemybase_runtime import load_recovered25_enemybase_runtime
from tools.stoneage_recovered25_exp_runtime import load_recovered25_exp_runtime
from tools.stoneage_player_birth_model import birth_state

NAMES = (
    "_CHAR_createNewChar", "_ENEMY_getEnemyArrayFromId",
    "_ENEMY_createPetFromEnemyIndex", "_PET_createPetFromCharaIndex",
    "_CHAR_setCharPet", "_CHAR_setMaxExpFromLevel", "_CHAR_charSaveFromConnectAndChar",
)
FOCUS = set(NAMES) | {"__CHAR_setChar","__CHAR_setWorkInt","_ENEMY_createEnemy",
    "_CHAR_getCharPetElement","_CHAR_getCharPet","_CHAR_setPetUniCode"}


def static_edges(raw, take):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    symbols = code_symbols(raw)
    names = defaultdict(set)
    starts = defaultdict(set)
    for name, address, kind, storage, section in symbols:
        names[address].add(name)
        if name.startswith("_") and (kind & 0x20 or storage in (2,3)):
            starts[section].add(address)
    cs = Cs(CS_ARCH_X86,CS_MODE_32)
    cs.detail = True
    windows = {}
    for name in NAMES[:3]:
        matches = [(addr,section) for n,addr,_,_,section in symbols if n==name]
        if len(matches)!=1:
            windows[name] = {"status":"MISSING_OR_AMBIGUOUS","matches":len(matches)}
            continue
        start,sec=matches[0]
        ends=sorted(x for x in starts[sec] if x>start)
        if not ends or not 0<ends[0]-start<=65536:
            windows[name]={"status":"UNRESOLVED_FUNCTION_BOUNDARY","start":hex(start)}
            continue
        end=ends[0]
        payload=take(start,end-start)
        insns=list(cs.disasm(payload,start))
        calls=[]
        for i,insn in enumerate(insns):
            if insn.mnemonic!="call" or len(insn.operands)!=1 or insn.operands[0].type!=X86_OP_IMM:
                continue
            dest=insn.operands[0].imm & 0xffffffff
            labels=sorted(names[dest])
            if set(labels)&FOCUS:
                # A small operand-level witness for subsequent dataflow review.
                # No raw original bytes or full disassembly are published.
                prior=[{"offset":x.address-start,"operation":x.mnemonic,
                    "operands":[describe_operand(op,x) for op in x.operands]}
                    for x in insns[max(0,i-6):i]]
                calls.append(dict(offset=insn.address-start,target=hex(dest),
                    symbols=labels,pre_call_operands=prior))
        windows[name]={"status":"STATIC_DECODE","start":hex(start),"bytes":len(payload),
            "sha256":sha(payload),"complete_linear_decode":bool(insns and
                insns[-1].address+insns[-1].size==end),"focused_direct_calls":calls}
    return windows


def derive(archive,exe):
    raw=exe.read_bytes()
    _,take,_,_,_=capture.original_image(raw,capture.SYMBOLS)
    prior=json.loads(capture.REPORT.read_bytes())
    capture.verify_archive(archive,prior["source_member"],raw)
    for name,digest in FILES.items():
        assert sha((exe.parent/name).read_bytes())==digest
    setup=exe.parent/"setup.cf"
    data=exe.parent/"data"
    assert setup_value(setup,"enemyfile").removeprefix("./")=="data/enemy.txt"
    assert setup_value(setup,"enemybasefile").removeprefix("./")=="data/enemybase.txt"
    _,rows,bad,_,prefix=parse_enemy(data/"enemy.txt")
    assert bad==0
    master=load_recovered25_enemybase_runtime(data_dir=data,setup=setup)
    exp=load_recovered25_exp_runtime(data_dir=data,setup=setup)
    assert exp.threshold(1)==2
    bindings=[]
    for hometown in range(4):
        ref=birth_state(hometown)
        key=ref["starter_enemy_id"]
        selected=[x for x in rows if x["id"]==key]
        if len(selected)!=1:
            bindings.append(dict(hometown=hometown,instance=key,
                status="MISSING_OR_DUPLICATE_INSTANCE",matches=len(selected)))
            continue
        row=selected[0]
        template=master.templates.get(row["tempno"])
        match=dict(hometown=hometown,instance=key,template=row["tempno"],
            level_min=row["lv_min"],level_max=row["lv_max"],
            template_present=template is not None,
            status="SOURCE_JOIN" if template is not None else "MISSING_TEMPLATE")
        if template is not None:
            match.update(graphic=template.graphic_id,consensus_name=template.name,
                initnum=template.init_num,modai=template.ai)
        bindings.append(match)
    windows=static_edges(raw,take)
    create=windows["_CHAR_createNewChar"].get("focused_direct_calls",[])
    grant=windows["_ENEMY_createPetFromEnemyIndex"].get("focused_direct_calls",[])
    return dict(schema="stoneage.pet.recovered25.starter_grant_preflight.r1",
        archive_sha256=capture.ARCHIVE_SHA,exe_sha256=sha(raw),
        member_sha256=FILES,descendant_hometown_rule="hometown_plus_one",
        candidate_bindings=bindings,source_enemy_rows=len(rows),
        source_template_rows=len(master.templates),exp_level_one=exp.threshold(1),
        compiled_windows=windows,
        new_character_direct_grant_edge=any("_ENEMY_createPetFromEnemyIndex" in c["symbols"] for c in create),
        grant_direct_owner_slot_edge=any("_CHAR_setCharPet" in c["symbols"] for c in grant),
        compiled_hometown_arithmetic_executed=False,actual_grant_executed=False,
        full_original_process_started=False,historical_official_deployment_verified=False,
        original_assets_published=False,official_closures=0,npc_locked=True)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--exe",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(derive(a.archive,a.exe),sort_keys=True))
