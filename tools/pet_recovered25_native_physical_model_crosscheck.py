"""Compare already accepted native physical results with pinned shared primitives.
No inferred global profile equivalence or production admission.
"""
import hashlib,json
from pathlib import Path
from tools.stoneage_battle_core_model import (
    guard_damage,physical_base_damage,effective_defense_newpower,
    attribute_adjusted_damage,critical_damage,BattleUltimateDamageInputs,
    resolve_battle_ultimate_damage,
)
from tools.stoneage_battle_status_model import BaseBattleStatusState,resolve_base_damage_wakeup

def derive(path):
    raw=Path(path).read_bytes()
    assert hashlib.sha256(raw).hexdigest()=="c5ca2e7df4d360498c861038d7ba010d041224610591896de136202c15b1e72d"
    d=json.loads(raw);cases={v["key"]:v for v in d["cases"]}
    assert len(cases)==27
    assert d["source"]["witness"]["member_sha256"]=="d5b08dbcbf9e8736ba8598e38e5901f123d2bff544a9cae53a9ff88ce1971e00"
    rows=[]
    def equal(key,actual,expected):
        assert actual==expected,(key,actual,expected)
        rows.append({"key":key,"native":actual,"shared":expected})
    for v in d["cases"]:
        if v["kind"]=="guard":
            equal(v["key"],v["result"],guard_damage(101,v["raw_control"]))
    neutral=(0,0,0,0)
    # This is a candidate shared new-power profile for these particular
    # zero-damage-roll, neutral, nonride controls only. The source has
    # additional RNG reads and is not globally equivalent.
    defense=effective_defense_newpower(100)
    base=attribute_adjusted_damage(physical_base_damage(200,defense,0),neutral,neutral)
    low=attribute_adjusted_damage(physical_base_damage(10,defense,0),neutral,neutral)
    for key,expected in (("ordinary",base),("guarded",guard_damage(base,100)),
                         ("critical_candidate",critical_damage(base,100,20,20)),
                         ("low_attack",max(1,low))):
        equal(key+"_damage",cases[key]["damage"],expected)
    for key,before,sleep in (("tail_survive",248,0),("tail_exact",247,0),("tail_overkill",100,0),
                             ("tail_sleep",500,3),("tail_dodge",500,0)):
        v=cases[key];damage=v["seq_handoff"][0]["damage"]
        result=resolve_battle_ultimate_damage(BattleUltimateDamageInputs(
            damage_for_threshold=damage,hp_damage_applied=damage,
            target_hp_before=before,target_max_hp=500,accumulated_overkill_before=0))
        accumulated=next((w["after"] for w in v["work_writes"] if w["field"]==62),0)
        equal(key+"_ultimate",[v["sub_returns"][0]["result"],accumulated],
              [result.ultimate_kind,result.accumulated_overkill_after])
        wake=resolve_base_damage_wakeup(BaseBattleStatusState(sleep=sleep),
             damage_count_before=7,damage=damage)
        equal(key+"_wakeup",[v["damage_count_after"],v["sleep_after"],bool(v["status_messages"])],
              [wake.damage_count_after,wake.status_after.sleep,wake.sleep_was_cleared])
    assert len(rows)==26
    return {"schema":"stoneage.pet.recovered25.physical_shared_crosscheck.r1","matches":len(rows),
            "rows":rows,"scope":"Bounded archived outputs against pinned shared primitives; no general profile or full battle claim.",
            "npc_locked":True,"official_closures":0}
if __name__=="__main__":
    print(json.dumps(derive("evidence/source-screen/recovered25-native-attack-seq-r6.json"),sort_keys=True))
