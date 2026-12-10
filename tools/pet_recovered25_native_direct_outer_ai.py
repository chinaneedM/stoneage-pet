"""Diagnostic original direct AI command commits, not skill callbacks.

The exact native normal AI/outer dispatcher runs against the same previously
accepted controlled battle fixture. Vary the prior COM2 and both sides to
observe whether direct guard/escape retain it, rather than assuming that the
normal AI scratch output and the final actor work state are equivalent.
"""
from argparse import ArgumentParser
from collections import Counter
import json
from pathlib import Path
from hashlib import sha256
from tools.pet_recovered25_native_skill_loader import derive as load
from tools.pet_recovered25_ai_rn_native_target import derive as native_ai
from tools.pet_recovered25_rn_selector import DENOM, parse_candidate
from tools.pet_recovered25_zero_skill_native import EXPECTED, digest
from tools.stoneage_encount_chain_probe import configured_file, setup_values, parse_enemy, parse_group

ROOT=Path(__file__).resolve().parents[1]
PRIOR=ROOT/"evidence/source-screen/recovered25-ai-rn-native-target-diagnostic-r1.json"

def derive(archive,exe,data,setup):
    cfg=setup_values(setup)
    ep=configured_file(data,cfg,"enemyfile",["enemy*.txt"])
    gp=configured_file(data,cfg,"groupfile",["group*.txt"])
    assert digest(ep)==EXPECTED["enemy"] and digest(gp)==EXPECTED["group"]
    _,rows,bad,_,_=parse_enemy(ep);_,groups,gbad,_=parse_group(gp)
    assert not bad and not gbad
    byid={};gs={}
    for row in rows:byid.setdefault(row["id"],row)
    for row in groups:gs.setdefault(row["id"],row)
    refs={eid for row in gs.values() for eid,w in zip(row["enemyids"],row["enemyprobs"]) if eid>=0 and w>0}
    prior=json.loads(PRIOR.read_bytes())["calibrated_followup"]["calibrated_results"]
    assert all(prior[k]["target"]==-1515870811 for k in ("guard","escape","source_escape_interior"))
    cases={}
    for eid,modes in ((1,("attack",)),(315,("guard","escape")),(1441,("attack","guard","escape"))):
        row=byid[eid]
        assert row["tactics"]==1 and not row["act_condition_nonempty"] and eid in refs
        opt=parse_candidate(row["tactics_option"])
        weights=(opt.attack_weight,opt.guard_weight,opt.magic_weight,opt.escape_weight,*opt.skill_weights)
        for mode in modes:
            idx={"attack":0,"guard":1,"escape":3}[mode]
            assert weights[idx]>0
            # Interior raw draw, safely away from the upper reference endpoint.
            draw=(sum(weights[:idx])*DENOM+opt.total_weight-1)//opt.total_weight
            targets=(0,5) if mode=="attack" else (None,)
            for target in targets:
                draws=[draw]
                if target is not None:
                    if opt.target_selection!=1:draws.append(0)
                    draws.append(DENOM//4 if target==0 else 3*DENOM//4)
                for fn in ("one","all"):
                    for side in (0,1):
                        for old in (7,9):
                            for move in ((True,False) if fn=="all" else (True,)):
                                key=f"{eid}:{mode}:{target}:{fn}:{side}:{old}:{int(move)}"
                                cases[key]={"enemy":eid,"mode":mode,"option":row["tactics_option"],
                                    "template":row["tempno"],"draws":draws,"skill_id":-1,"slot":0,
                                    "expected_target":target,"outer":{"function":fn,"side":side,
                                    "can_move":move,"initial_work":{"0":2,"3":1,"4":old}}}
    def continuation(cpu,obs,window,skills,records,ptr,stride):
        r=native_ai(archive,exe,ep,libc_adapters=True,loaded_skill_session=(cpu,cases))
        results={};bad=[];counts=Counter()
        for key,e in sorted(cases.items()):
            v=r["cases"][key];o=e["outer"];mode=e["mode"];n=v["normal_calls"]
            initial={int(k):val for k,val in o["initial_work"].items()}
            final=dict(initial)
            for w in v["outer_work_writes"]:final[w["field"]]=w["value"]
            target_writes=[w["value"] for w in v["outer_work_writes"] if w["field"]==4]
            cmd={"attack":1,"guard":2,"escape":4}[mode]
            committed=cmd if o["can_move"] else 0
            ok=(v["returned"] and v["eax"]==1 and not v["boundary"] and
                len(n)==1 and n[0].get("eax")==1 and n[0].get("command")==cmd and
                (mode!="attack" or n[0].get("target")==e["expected_target"]) and
                not v["skill_work_writes"] and not v["use_calls"] and
                len(v["raw_draws_used"])==len(e["draws"]) and final==v["final_work"] and
                final[0]==3 and final[3]==committed)
            if not ok:bad.append(key)
            else:
                disposition="target_written" if target_writes else "target_preserved"
                counts[f'{o["function"]}:{o["side"]}:{mode}:{int(o["can_move"])}:{disposition}']+=1
            results[key]={"matched":ok,"expected":e,"actual":{k:v[k] for k in (
                "returned","eax","normal_calls","use_calls","skill_work_writes","outer_work_writes",
                "final_work","raw_draws_used","boundary","error")}}
            if not ok:results[key]["fixture_calls"]=v["workchar_fixture_calls"]
        return {"schema":"stoneage.pet.recovered25.native_direct_outer_ai.r1",
            "case_count":len(cases),"matches":len(cases)-len(bad),"mismatches":bad,
            "disposition_counts":dict(counts),"cases":results,"actual_native_outer_execution":True,
            "controlled_battle_layout":True,"original_full_round_executed":False,
            "production_skill_gate_relaxed":False,"official_closures":0,"npc_locked":True}
    result=load(archive,exe,data,setup,continuation=continuation)
    assert result["original_loader_returned"] and result["lookup_matrix_verified"]
    return result["continuation"]

if __name__=="__main__":
    p=ArgumentParser()
    for k in ("archive","exe","data","setup"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe,a.data,a.setup),sort_keys=True))
