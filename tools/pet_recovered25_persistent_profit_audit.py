"""Compare original recovered25 direct pet reward with actual persistent round.
No runtime widening or original caller claim. Compare the unbounded (initial
hidden AI zero) pending delta only, not a final clamped loyalty percentage.
"""
import argparse,hashlib,json
from pathlib import Path
from tests.test_stoneage_battle_state_model import participant,session,profile
from tools.stoneage_battle_state_model import begin_persistent_battle,resolve_persistent_ordinary_round
from tools.stoneage_battle_round_model import BATTLE_COM_ATTACK,BATTLE_COM_WAIT,BattleCommand,OrdinaryAttackRolls

def load(name,sha):
    raw=Path("evidence/source-screen/recovered25-native-addexpitem-"+name+".json").read_bytes()
    assert hashlib.sha256(raw).hexdigest()==sha
    return json.loads(raw)["cases"]

def derive(*,expect_baseline=False):
    r3=load("r3","be980afb36ed43058e618ae68182693ff23e6c31fc2ef453b380062ddeadd304")
    r4=load("r4","95024c14df386a41b590fa380f1137a90772b496c54134222ba1978fb570cad7")
    cases=[v for v in r3 if v["key"].startswith("pve_side0_slot5_level")]
    cases += [v for v in r4 if v["key"].startswith("follow_pet_side0") and v["initial_ai"]==0]
    assert len(cases)==8
    rows=[]
    for n in cases:
        assert n["returned"] and not n["boundary"] and n["enemy_exp_after"]==0
        no_risk=bool(n["pve_numeric_profile"]["no_risk_word"]);lv=n["recipient_level"]
        p=participant("player","player","player",hp=500,quick=20,level=20)
        pet=participant("pet:0","player","pet",hp=500,attack=200,defense=100,quick=100,level=lv,source_pet_slot=0)
        enemy=participant("enemy","enemy","enemy",hp=247,max_hp=500,defense=100,quick=30,level=20,reward_exp=100)
        other=participant("other","enemy","enemy",hp=500,defense=100,quick=10,level=20,reward_exp=0)
        state=begin_persistent_battle(session(p,(enemy,other),pets=(pet,)),
                slots={"player":0,"pet:0":5,"enemy":10,"other":11},default_pet_slot=0)
        ids=tuple(state.hp_by_participant_id)
        result=resolve_persistent_ordinary_round(state,
            commands={"player":BattleCommand(BATTLE_COM_WAIT),"pet:0":BattleCommand(BATTLE_COM_ATTACK,command2=10),
                      "enemy":BattleCommand(BATTLE_COM_WAIT),"other":BattleCommand(BATTLE_COM_WAIT)},
            initiative_random_subtracts={k:0 for k in ids},profiles={k:profile() for k in ids},
            attack_rolls={"pet:0":OrdinaryAttackRolls(dodge_roll_1_10000=10000,critical_roll_1_10000=10000,damage_roll=0)},
            defense_profile="newpower_70pct",no_risk=no_risk)
        ev=[v for v in result.round.events if v.participant_id=="pet:0" and v.command1==BATTLE_COM_ATTACK]
        assert len(ev)==1 and ev[0].target_hp_after==0 and not ev[0].ultimate_kind
        assert result.profit_scan_settlement is None
        want={"pending_exp":n["observed_pending_exp"],"pending_ai_delta":n.get("observed_ai",0),
              "target_hp":0,"target_processed":bool(n["death_flag8_after"]["8"])}
        got={"pending_exp":result.after.pending_exp_by_participant_id["pet:0"],
             "pending_ai_delta":result.after.pending_pet_variable_ai_by_participant_id["pet:0"],
             "target_hp":result.after.hp_by_participant_id["enemy"],
             "target_processed":"enemy" in result.after.profit_processed_death_ids}
        # Legacy processed-death metadata may be separate from actual
        # reward accounting; compare and report it, do not hide drift.
        diff=sorted(k for k in want if want[k]!=got[k])
        rows.append({"key":n["key"],"recipient_level":lv,"no_risk":no_risk,"native":want,
                     "persistent":got,"differences":diff,"matched":not diff})
    report={"schema":"stoneage.pet.persistent_profit_native_differential.r1","cases":rows,
            "matched":sum(v["matched"] for v in rows),
            "no_risk_mismatches":sum("pending_ai_delta" in v["differences"] and v["no_risk"] for v in rows),
            "scope":"Canonical slot5 on modern player side0; ordinary no-item/no-ride single pet kill, exact native 5 no-risk and 3 risk-on unbounded AI-zero cases. Pending reward delta, not final hidden AI clamp, visible loyalty, repeat/save, side1 or full scan admission.",
            "official_closures":0,"npc_locked":True}
    for v in rows:
        assert v["differences"]==(["pending_ai_delta"] if expect_baseline and v["no_risk"] else []),v
    assert report["matched"]==(3 if expect_baseline else 8)
    return report

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--expect-baseline",action="store_true")
    print(json.dumps(derive(expect_baseline=p.parse_args().expect_baseline),sort_keys=True))
