"""Compare accepted native loot buffers with shared core and persistent model.
Same owner/pet mapping; no claim of native combo driver or final inventory.
"""
import hashlib,json
from pathlib import Path
from tests.test_stoneage_battle_state_model import participant,session,profile
from tools.stoneage_battle_core_model import (BattleDropItem,DropAllocationRoll,
    DropRecipientTicket,KillProfitRecipient,allocate_battle_drop_items,battle_kill_profit)
from tools.stoneage_battle_state_model import begin_persistent_battle,resolve_persistent_ordinary_round
from tools.stoneage_battle_round_model import BATTLE_COM_ATTACK,BATTLE_COM_WAIT,BattleCommand,OrdinaryAttackRolls,ComboExecutionRolls

def derive():
    raw=Path("evidence/source-screen/recovered25-native-item-routing-r1.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest()=="3ed7354a524290be8cb6151fe0a7ba2a79f0f5a260efde8a6d33e68b7ce47d6f"
    report=json.loads(raw);assert report["retained_rows"]==77
    core=[];persistent=[]
    ids_by_slot={0:"player",5:"pet:0"}
    for n in report["cases"]:
        assert n["returned"] and n["repeat"]["item_state_equal"]
        c=n["item_case"];slots=c["slots"];ids=[ids_by_slot[k] for k in slots]
        items=tuple(BattleDropItem(str(v),v) for v in range(101,101+c["count"]))
        selected=0 if c["raw_rng"]==0 else len(ids)-1
        rolls=tuple(DropAllocationRoll(selected) for _ in items)
        drop=allocate_battle_drop_items(items,tuple(DropRecipientTicket(pid,"player") for pid in ids),rolls)
        profit=battle_kill_profit(100,20,tuple(KillProfitRecipient(pid,20,"pet" if pid=="pet:0" else "player") for pid in ids),norisk=True)
        native={"owner_loot":[v for v in n["owner_loot"] if v!=-1],
                "owner_exp":n["owner_pending_exp"],"pet_exp":n["pet_pending_exp"],
                "owner_kill":n["owner_kill_count"],"pet_kill":n["pet_kill_count"]}
        got={"owner_loot":[v.template_id for v in drop.pending_by_player_entry_id["player"]],
             "owner_exp":profit.direct_exp_by_participant_id.get("player",0),
             "pet_exp":profit.direct_exp_by_participant_id.get("pet:0",0),
             "owner_kill":profit.kill_count_delta_by_participant_id.get("player",0),
             "pet_kill":profit.kill_count_delta_by_participant_id.get("pet:0",0)}
        assert got==native and not drop.destroyed_items and not profit.pet_variable_ai_delta_by_participant_id,(n["key"],got,native)
        core.append({"key":n["key"],"native":native,"shared":got,"matched":True})
        if n["pve_numeric_profile"]["player_side"]!=0:continue
        mixed=len(ids)==2
        p=participant("player","player","player",hp=500,attack=200,defense=100,quick=100 if "player" in ids else 20,level=20)
        pet=participant("pet:0","player","pet",hp=500,attack=200,defense=100,quick=90 if mixed else 100 if "pet:0" in ids else 20,level=20,source_pet_slot=0)
        enemy=participant("enemy","enemy","enemy",hp=359 if mixed else 247,max_hp=1000 if mixed else 500,defense=20 if mixed else 100,quick=10,level=20,reward_exp=100,reward_items=items)
        other=participant("other","enemy","enemy",hp=500,quick=1,level=20,reward_exp=0)
        state=begin_persistent_battle(session(p,(enemy,other),pets=(pet,)),slots={"player":0,"pet:0":5,"enemy":10,"other":11},default_pet_slot=0)
        all_ids=tuple(state.hp_by_participant_id)
        commands={pid:BattleCommand(BATTLE_COM_ATTACK,command2=10) if pid in ids else BattleCommand(BATTLE_COM_WAIT) for pid in all_ids}
        kwargs={"combo_start_rolls_1_100":{"player":1},"combo_rolls_by_starter_id":{"player":ComboExecutionRolls(tuple(OrdinaryAttackRolls(critical_roll_1_10000=10000,damage_roll=0) for _ in ids))}} if mixed else {}
        result=resolve_persistent_ordinary_round(state,commands=commands,
            initiative_random_subtracts={k:0 for k in all_ids},profiles={k:profile() for k in all_ids},
            attack_rolls={} if mixed else {ids[0]:OrdinaryAttackRolls(dodge_roll_1_10000=10000,critical_roll_1_10000=10000,damage_roll=0)},
            defense_profile="newpower_70pct",no_risk=True,drop_rolls_by_enemy_id={"enemy":rolls},**kwargs)
        events=[e for e in result.round.events if e.target_hp_after==0 and e.target_hp_before and e.target_hp_before>0]
        assert len(events)==1 and not events[0].ultimate_kind,(n["key"],events)
        if mixed:assert tuple(events[0].profit_participant_ids)==tuple(ids)
        actual={"owner_loot":[v.template_id for v in result.after.pending_drop_items_by_player_entry_id["player"]],
            "owner_exp":result.after.pending_exp_by_participant_id["player"],
            "pet_exp":result.after.pending_exp_by_participant_id["pet:0"]}
        expected={k:native[k] for k in actual}
        assert actual==expected and not result.after.destroyed_drop_items
        assert result.after.pending_pet_variable_ai_by_participant_id["pet:0"]==0
        assert "enemy" in result.after.profit_processed_death_ids
        persistent.append({"key":n["key"],"native":expected,"persistent":actual,
                           "legacy_path":result.profit_scan_settlement is None,"matched":True})
    assert len(core)==12 and len(persistent)==6
    return {"schema":"stoneage.pet.native_item_persistent_differential.r1","core":core,"persistent":persistent,
            "core_matches":len(core),"persistent_matches":len(persistent),
            "scope":"Original both-side item/reward controls versus shared allocation core; six side0 actual persistent rounds, mixed attack-list via modern combo fixture only. No native combo driver, inventory delivery, overflow, ride or broader binder admission.",
            "official_closures":0,"npc_locked":True}

if __name__=="__main__":print(json.dumps(derive(),sort_keys=True))
