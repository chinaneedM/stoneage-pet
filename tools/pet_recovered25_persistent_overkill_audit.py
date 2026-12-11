"""Check the shared persistent ordinary round against accepted native overkill.
This is a discrepancy audit, not a patched runtime or a new admission.
"""
import json,hashlib
from dataclasses import replace
from pathlib import Path
from tests.test_stoneage_battle_state_model import participant,session,profile
from tools.stoneage_battle_state_model import begin_persistent_battle,resolve_persistent_ordinary_round
from tools.stoneage_battle_round_model import BATTLE_COM_ATTACK,BATTLE_COM_WAIT,BATTLE_COM_GUARD,BattleCommand,OrdinaryAttackRolls
from tools.stoneage_battle_core_model import BattleUltimateDamageInputs,resolve_battle_ultimate_damage

def _run_control(hp,max_hp,accum,*,critical=False,ultimate_roll=None,abio=False,guard=False,dodge=False):
    p=participant("player","player","player",hp=500,quick=20,level=20)
    pet=participant("pet:0","player","pet",hp=500,attack=200,defense=100,quick=100,level=20,source_pet_slot=0)
    enemy=participant("enemy","enemy","enemy",hp=hp,max_hp=max_hp,defense=100,quick=30,level=20,reward_exp=0)
    other=participant("other","enemy","enemy",hp=500,defense=100,quick=10,level=20,reward_exp=0)
    state=begin_persistent_battle(session(p,(enemy,other),pets=(pet,)),
        slots={"player":0,"pet:0":1,"enemy":10,"other":11},default_pet_slot=0)
    prior=dict(state.ultimate_overkill_by_participant_id);prior["enemy"]=accum
    state=replace(state,ultimate_overkill_by_participant_id=prior)
    result=resolve_persistent_ordinary_round(state,commands={
        "player":BattleCommand(BATTLE_COM_WAIT),"pet:0":BattleCommand(BATTLE_COM_ATTACK,command2=10),
        "enemy":BattleCommand(BATTLE_COM_GUARD if guard else BATTLE_COM_WAIT),"other":BattleCommand(BATTLE_COM_WAIT)},
        initiative_random_subtracts={k:0 for k in prior},profiles={k:profile() for k in prior},
        attack_rolls={"pet:0":OrdinaryAttackRolls(dodge_roll_1_10000=None if guard else 1 if dodge else 10000,
            critical_roll_1_10000=1 if critical else 10000,damage_roll=0,
            guard_roll_1_100=100 if guard else None,ultimate_roll_1_100=ultimate_roll)},
        battle_abio_by_participant_id={"enemy":True} if abio else None,
        defense_profile="newpower_70pct")
    ev=[v for v in result.round.events if v.participant_id=="pet:0" and v.command1==BATTLE_COM_ATTACK]
    assert len(ev)==1
    v=ev[0]
    return result,v


def derive(path):
    raw=Path(path).read_bytes()
    assert hashlib.sha256(raw).hexdigest()=="c5ca2e7df4d360498c861038d7ba010d041224610591896de136202c15b1e72d"
    native={v["key"]:v for v in json.loads(raw)["cases"]}
    rows=[]
    for key,hp,max_hp,accum in (
        ("tail_survive",248,500,0),("tail_exact",247,500,0),("tail_overkill",100,500,0),
        ("accum_below",100,500,472),("accum_threshold",100,500,473)):
        result,v=_run_control(hp,max_hp,accum)
        assert v.ultimate_damage_resolution is not None
        expected=resolve_battle_ultimate_damage(BattleUltimateDamageInputs(
            damage_for_threshold=247,hp_damage_applied=247,target_hp_before=hp,target_max_hp=max_hp,
            accumulated_overkill_before=accum))
        if key in native:
            n=native[key];assert n["seq_handoff"][0]["damage"]==247
            assert n["sub_returns"][0]["result"]==expected.ultimate_kind
            assert next((w["after"] for w in n["work_writes"] if w["field"]==62),0)==expected.accumulated_overkill_after
        assert v.damage==247 and v.target_hp_before==hp and v.target_hp_after==max(0,hp-247),(key,v)
        observed={"ultimate_kind":v.ultimate_kind,
            "overkill_damage":v.ultimate_damage_resolution.overkill_damage,
            "accum_after":v.ultimate_damage_resolution.accumulated_overkill_after,
            "persistent_accum_after":result.after.ultimate_overkill_by_participant_id["enemy"]}
        want={"ultimate_kind":expected.ultimate_kind,"overkill_damage":expected.overkill_damage,
            "accum_after":expected.accumulated_overkill_after,"persistent_accum_after":expected.accumulated_overkill_after}
        rows.append({"key":key,"hp_before":hp,"damage":v.damage,"hp_after":v.target_hp_after,
            "prior_accum":accum,"native_archive_case":key in native,"expected":want,"observed":observed,
            "matched":observed==want,"round_phase":result.after.phase})
    return {"schema":"stoneage.pet.persistent_overkill_audit.r1","rows":rows,
        "matched":sum(v["matched"] for v in rows),"discrepancies":sum(not v["matched"] for v in rows),
        "scope":"Pinned shared ordinary nonride neutral pet attack round; actual native R6 matched baseline cases plus shared primitive threshold predictions. Not a patch, no other damage routes admitted.",
        "npc_locked":True,"official_closures":0}
def derive_native_finish(path):
    """Compare actual persistent outcomes to independently archived R8 observations.

    Reduced model draws select the corresponding branch; no raw CRT RNG or
    native Attack return value is asserted to be reproduced by this model.
    Sleep, original caller, gear, ride, reaction and other paths remain separate.
    """
    raw=Path(path).read_bytes()
    assert hashlib.sha256(raw).hexdigest()=="95a28bc8270cda9d5b0b4056f7e0ffaccd8d2b9a21a0a6f8a5ed7c8929b310b6"
    native={v["key"]:v for v in json.loads(raw)["cases"]}
    keys=("finish_tail_survive","finish_tail_exact","finish_tail_overkill",
          "finish_direct_ultimate","finish_direct_below","finish_accum_ultimate",
          "finish_accum_below","finish_critical_death_49","finish_critical_death_50",
          "finish_critical_live","finish_abio_death","finish_guard_live","finish_tail_dodge")
    rows=[]
    for key in keys:
        n=native[key]
        assert n["finish"] and n["returned"] and len(n["finish_flags"])==1
        hp,max_hp,accum=n["target_before"],n["target_max"],n["accumulated_before"]
        result,v=_run_control(hp,max_hp,accum,
            critical="critical" in key,
            ultimate_roll=49 if key.endswith("_49") else 50 if key.endswith("_50") else None,
            abio=key=="finish_abio_death",guard=key=="finish_guard_live",
            dodge=key=="finish_tail_dodge")
        nf=n["finish_flags"][0]
        want={"damage":nf["damage"],"hp_after":n["hp_after"]["8"],
              "persistent_accum_after":n["accumulated_after"],"ultimate_kind":nf["ultimate"],
              "ultimate_exited":bool(nf["ultimate"] and n["hp_after"]["8"]==0)}
        observed={"damage":v.damage,"hp_after":v.target_hp_after,
                  "persistent_accum_after":result.after.ultimate_overkill_by_participant_id["enemy"],
                  "ultimate_kind":v.ultimate_kind,
                  "ultimate_exited":"enemy" in result.after.ultimate_exited_participant_ids}
        rows.append({"key":key,"hp_before":hp,"target_max":max_hp,"accum_before":accum,
                     "expected":want,"observed":observed,"matched":observed==want,
                     "native_attack_return_reference_only":n["result"],
                     "native_packet_flag_reference_only":nf["flag"]})
    return {"schema":"stoneage.pet.persistent_native_finish_differential.r1",
            "rows":rows,"matched":sum(v["matched"] for v in rows),
            "discrepancies":sum(not v["matched"] for v in rows),
            "source_report_sha256":hashlib.sha256(raw).hexdigest(),
            "scope":"Reduced controlled persistent round versus archived R8 exact HP, damage, accumulation and ultimate classification; native return/packet flags reference only; sleep and whole original caller excluded.",
            "official_closures":0,"npc_locked":True}

if __name__=="__main__":
    import sys
    report=(derive_native_finish("evidence/source-screen/recovered25-native-attack-seq-r8.json")
            if sys.argv[1:]==["--native-finish"] else
            derive("evidence/source-screen/recovered25-native-attack-seq-r6.json"))
    print(json.dumps(report,sort_keys=True))
