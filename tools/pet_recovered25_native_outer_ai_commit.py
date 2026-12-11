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

def derive(archive,exe,data,setup,*,native_status=False,refusal_modes=False):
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
    if native_status:
        # Each source-bound callback/refusal category, both sides, all four
        # blockers and a mixed case. Keep the previous 234 untouched.
        chosen={0:"source:1043:0",1:"source:446:0",2:"source:877:1",
                580:"source:2249:5",-1:"source:1441:2"}
        profiles=({},{"42":1},{"43":2},{"44":1},{"49":2},{"42":1,"49":2})
        for sid,key in chosen.items():
            prior=old["expectations"][key]
            assert prior["source_bound"] and prior["skill_id"]==sid
            for side in (0,1):
                for i,status in enumerate(profiles):
                    initial={"0":2,"3":4,"4":7,**status}
                    outer={"function":"all","side":side,"can_move":not any(status.values()),
                           "native_status_fields":status,"initial_work":initial}
                    cases[f"native-status:{sid}:{side}:{i}"]=dict(prior,outer=outer)
        assert len(cases)==294
    if refusal_modes:
        assert native_status
        for sid,key in ((580,"source:2249:5"),(-1,"source:1441:2")):
            prior=old["expectations"][key]
            assert prior["source_bound"] and prior["skill_id"]==sid
            for side in (0,1):
                # Cover every relevant observed readiness class; when mode
                # is ready, also exercise all four previously verified
                # direct command values. No assumed native lifecycle.
                pairs=[(mode,1 if side==0 else 2) for mode in (0,2,3,6)]
                pairs.extend((3,cmd) for cmd in (0,4))
                for mode,cmd in pairs:
                    for status in ({},{"42":1}):
                        target=10 if side==0 else 5
                        initial={"0":mode,"3":cmd,"4":target,**status}
                        outer={"function":"all","side":side,"can_move":not status,
                               "native_status_fields":status,"initial_work":initial}
                        cases[f"refusal-mode:{sid}:{side}:{mode}:{cmd}:{int(bool(status))}"]=dict(prior,outer=outer)
        assert len(cases)==342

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
            if o.get("native_status_fields") is not None:
                # Actual native outer AI calls CanMoveCheck even if Use
                # refuses. Refusal must still preserve all prior work fields
                # and produce no skill/outer writes, as asserted above.
                fields=o["native_status_fields"];reads=[]
                for f in (42,44,43,49):
                    reads.append([f,fields.get(str(f),0)])
                    if reads[-1][1]>0:break
                matches=matches and v["native_mobility_calls"]==[{
                    "return_site":5532944,"actor":1,"eax":int(o["can_move"])}]
                matches=matches and [[r["field"],r["value"]] for r in v["native_mobility_reads"]]==reads
            status=("committed" if succ else "refusal_preserved") if matches else "mismatch"
            counts[status]+=1
            if matches and not o.get("can_move",True):counts["immobile_matching"]+=1
            if matches and e["source_bound"]:counts["source_matching"]+=1
            if not matches:failures.append(key)
            outcomes[key]={"matched":matches,"expected_skill_writes":skill_expected,"expected_outer_writes":outer_expected,
               "expected_final_work":expected,"actual":{k:v[k] for k in ("outer","returned","eax","normal_calls","use_calls",
                    "skill_work_writes","outer_work_writes","final_work","raw_draws_used","boundary","error","native_mobility_calls","native_mobility_reads")}}
            if not matches:outcomes[key]["fixture_calls"]=v["workchar_fixture_calls"]
        return {"schema":"stoneage.pet.recovered25.native_outer_ai_commit.r1",
                "case_count":len(cases),"matches":len(cases)-len(failures),"counts":dict(counts),
                "native_status_case_count":sum(k.startswith("native-status:") for k in cases),
                "native_status_matches":sum(k.startswith("native-status:") and v["matched"] for k,v in outcomes.items()),
                "refusal_mode_cases":sum(k.startswith("refusal-mode:") for k in cases),
                "refusal_mode_matches":sum(k.startswith("refusal-mode:") and v["matched"] for k,v in outcomes.items()),
                "mismatches":failures,"cases":outcomes,"prior_report_sha256":PRIOR_SHA,
                "actual_native_outer_execution":True,"controlled_battle_layout":True,
                "full_original_round_verified":False,"production_skill_gate_relaxed":False}
    return load(archive,exe,data,setup,continuation=continuation)
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for k in ("archive","exe","data","setup"):p.add_argument("--"+k,type=Path,required=True)
    p.add_argument("--native-status",action="store_true")
    p.add_argument("--refusal-modes",action="store_true")
    a=p.parse_args();print(json.dumps(derive(a.archive,a.exe,a.data,a.setup,native_status=a.native_status,refusal_modes=a.refusal_modes),sort_keys=True))
