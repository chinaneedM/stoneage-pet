"""Execute original outer AI against real loaded skill table and exact prior cases.

Character state and battle creation are controlled fixtures; native outer
dispatcher, normal AI, skill lookup and bounded callbacks execute unchanged.
The outer return is not an actor-command success indicator.
"""
import argparse,json
from collections import Counter
from pathlib import Path
from hashlib import sha256
from tools.pet_recovered25_native_skill_loader import derive as load
from tools.pet_recovered25_ai_rn_native_target import derive as native_ai
from tools.stoneage_encount_chain_probe import configured_file,setup_values,parse_enemy,parse_group
from tools.stoneage_recovered25_enemybase_runtime import load_recovered25_enemybase_runtime,_active_enemybase_path
from tools.pet_recovered25_zero_skill_native import EXPECTED,digest

PRIOR=Path(__file__).resolve().parents[1]/"evidence/source-screen/recovered25-native-ai-skill-caller-r1.json"
PRIOR_SHA="90512a1c18ccc0fa47ba03c74c8ea456cf37d479144eadadafcdb59e6b9f2ec1"

def derive(archive,exe,data,setup):
    raw=PRIOR.read_bytes()
    assert sha256(raw).hexdigest()==PRIOR_SHA
    old=json.loads(raw)["continuation"]
    assert old["case_count"]==56 and not old["mismatch_keys"]
    cfg=setup_values(setup)
    ep=configured_file(data,cfg,"enemyfile",["enemy*.txt"])
    gp=configured_file(data,cfg,"groupfile",["group*.txt"])
    assert digest(ep)==EXPECTED["enemy"] and digest(gp)==EXPECTED["group"]
    assert digest(_active_enemybase_path(data,setup))==EXPECTED["enemybase"]
    _,rows,bad,_,_=parse_enemy(ep);_,groups,gbad,_=parse_group(gp)
    assert not bad and not gbad
    master=load_recovered25_enemybase_runtime(data_dir=data,setup=setup)
    byid={};gs={}
    for row in rows:byid.setdefault(row["id"],row)
    for row in groups:gs.setdefault(row["id"],row)
    refs={eid for row in gs.values() for eid,w in zip(row["enemyids"],row["enemyprobs"]) if eid>=0 and w>0}
    cases={}
    for key,prior in sorted(old["expectations"].items()):
        if prior["source_bound"]:
            row=byid[prior["enemy"]]
            assert row["tempno"]==prior["template"] and row["tactics_option"]==prior["option"]
            assert row["tactics"]==1 and not row["act_condition_nonempty"] and prior["enemy"] in refs
            assert master.templates[row["tempno"]].skill_slot_ids[prior["slot"]]==prior["skill_id"]
        for fn in ("one","all"):
            for side in (0,1):
                # Distinct prior state makes uncommitted and committed actions
                # distinguishable even when output retains a stale ATTACK.
                initial={"0":2,"3":4,"4":7} if side==0 else {"0":1,"3":2,"4":9}
                case=dict(prior,outer={"function":fn,"side":side,"initial_work":initial})
                cases[f"{fn}:{side}:{key}"]=case
    # Mobility override is specific to group AI. Retain success and refusal.
    for sid in (-1,0,1,2,580):
        prior=old["expectations"][f"control:{sid}:0:high"]
        for side in (0,1):
            cases[f"immobile:{side}:{sid}"]=dict(prior,outer={"function":"all","side":side,
                "can_move":False,"initial_work":{"0":2,"3":4,"4":7}})
    assert len(cases)==234

    def continuation(cpu,obs,window,skills,records,ptr,stride):
        r=native_ai(archive,exe,ep,libc_adapters=True,loaded_skill_session=(cpu,cases))
        outcomes={};counts=Counter();failures=[]
        for key,v in r["cases"].items():
            e=cases[key];o=e["outer"];sid=e["skill_id"];target=e["expected_target"]
            succ=sid in (0,1,2)
            initial={int(k):value for k,value in o["initial_work"].items()}
            expected=dict(initial)
            skill_expected=[[3,sid],[4,target],[0,3]] if succ else []
            outer_expected=[]
            if succ:
                expected.update({3:sid,4:target,0:3})
                cmd=sid if o.get("can_move",True) else 0
                outer_expected.append([3,cmd])
                if o["function"]=="all" or cmd==1:
                    outer_expected.append([4,target+(o["side"]^1)*10])
                outer_expected.append([0,3])
                expected.update(dict(outer_expected))
            skill_actual=[[x["field"],x["value"]] for x in v["skill_work_writes"]]
            outer_actual=[[x["field"],x["value"]] for x in v["outer_work_writes"]]
            normal=v["normal_calls"]
            use=v["use_calls"]
            matches=(v["returned"] and v["eax"]==1 and len(normal)==1 and len(use)==1
                and normal[0].get("eax")==int(succ) and normal[0].get("command")== (sid if succ else 1)
                and normal[0].get("target")==target and use[0].get("eax")==int(succ)
                and use[0]["slot"]==e["slot"] and use[0]["target"]==target
                and skill_actual==skill_expected and outer_actual==outer_expected
                and v["final_work"]==expected and len(v["raw_draws_used"])==len(e["draws"]))
            status=("committed" if succ else "refusal_preserved") if matches else "mismatch"
            counts[status]+=1
            if matches and not o.get("can_move",True):counts["immobile_matching"]+=1
            if matches and e["source_bound"]:counts["source_matching"]+=1
            if not matches:failures.append(key)
            outcomes[key]={"matched":matches,"expected_skill_writes":skill_expected,"expected_outer_writes":outer_expected,
               "expected_final_work":expected,"actual":{k:v[k] for k in ("outer","returned","eax","normal_calls","use_calls",
                    "skill_work_writes","outer_work_writes","final_work","raw_draws_used","boundary","error")}}
            if not matches:outcomes[key]["fixture_calls"]=v["workchar_fixture_calls"]
        return {"schema":"stoneage.pet.recovered25.native_outer_ai_commit.r1",
                "case_count":len(cases),"matches":len(cases)-len(failures),"counts":dict(counts),
                "mismatches":failures,"cases":outcomes,"prior_report_sha256":PRIOR_SHA,
                "actual_native_outer_execution":True,"controlled_battle_layout":True,
                "full_original_round_verified":False,"production_skill_gate_relaxed":False}
    return load(archive,exe,data,setup,continuation=continuation)
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for k in ("archive","exe","data","setup"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe,a.data,a.setup),sort_keys=True))
