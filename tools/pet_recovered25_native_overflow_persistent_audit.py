"""Native full/sparse loot evidence versus the shared compact buffer.
For reachable full pools, build the actual pending state by a prior kill.
The sparse control compares only the overflow after the observed first fill.
"""
import hashlib,json
from pathlib import Path
from tests.test_stoneage_battle_state_model import participant,session,profile
from tools.stoneage_battle_core_model import (BattleDropItem,DropAllocationRoll,
    DropRecipientTicket,allocate_battle_drop_items)
from tools.stoneage_battle_state_model import begin_persistent_battle,resolve_persistent_ordinary_round
from tools.stoneage_battle_round_model import BATTLE_COM_ATTACK,BATTLE_COM_WAIT,BattleCommand,OrdinaryAttackRolls

def items(ids):
    return tuple(BattleDropItem(str(v),v) for v in ids)

def ids(values):
    return [v.template_id for v in values]

def derive():
    raw=Path("evidence/source-screen/recovered25-native-item-overflow-probe-r3.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest()=="4ff4c9c8f671bc21e447268910415e1b2414955f9adbbc33b197dc275c853a5b"
    report=json.loads(raw);assert report["retained_rows"]==89
    assert report["baseline_probe_rows_replayed"]==report["stage2_probe_rows_replayed"]==16
    core=[];persistent=[];released=0
    for n in report["cases"]:
        c=n["item_case"];initial=c["initial_loot"];sparse=-1 in initial
        new=list(range(101,101+c["count"]));actor="pet:0" if c["slots"]==[5] else "player"
        replace_full=c["raw_rng"]!=0
        slot_raw=c.get("slot_rng",c["raw_rng"])
        slot={0:0,0x40000000:1,0x7fffffff:2}[slot_raw] if replace_full else None
        full_roll=DropAllocationRoll(0,replace_full,slot)
        assert n["returned"] and n["return_value"]==0 and not n["boundary"] and not n["error"]
        rep=n["repeat"]
        assert rep["returned"] and rep["state_equal"] and rep["item_state_equal"] and rep["item_pool_equal"]
        assert not rep["new_mutations"] and not rep["new_writes"]
        assert n["item_pool_after"]["count"]==3 and n["pet_loot"]==[-1]*3
        assert [d["item"] for d in n["item_detaches"]]==new
        assert all(v==-1 for v in n["item_inventory_after"].values())
        live={int(k) for k,v in n["item_pool_after"]["records"].items() if v[0]==1}
        assert live==set(n["owner_loot"])
        released_ids=[e["item"] for e in n["release_events"]]
        assert sorted(released_ids)==sorted(int(k) for k,v in n["item_pool_after"]["records"].items() if v[0]==0)
        for e in n["release_events"]:
            assert e["site"]==(5384723 if replace_full else 5384686)
            assert e["before"]["count"]-e["after"]["count"]==1
            assert e["before"]["records"][str(e["item"])]==[1,0]
            assert e["after"]["records"][str(e["item"])]==[0,-1]
        released+=len(released_ids)
        raw_expected=[]
        for j in range(len(new)):
            raw_expected.append(c["raw_rng"])
            if not(sparse and j==0):
                raw_expected.append(c["raw_rng"])
                if replace_full:raw_expected.append(slot_raw)
        assert n["item_rng"]==raw_expected
        assert [n["owner_pending_exp"],n["pet_pending_exp"]]==[100*int(actor==k) for k in ("player","pet:0")]
        assert n["enemy_exp_after"]==0 and n["death_flag8_after"]["8"]==1
        base=list(initial)
        remaining=new
        if sparse:
            i=base.index(-1);base[i]=new[0];remaining=new[1:]
            assert n["writes"][0]==[4292+372*n["pve_numeric_profile"]["player_side"]+4*i,4,new[0]]
        rolls=tuple(full_roll for _ in remaining)
        allocation=allocate_battle_drop_items(items(remaining),(DropRecipientTicket(actor,"player"),),rolls,
                       pending_by_player_entry_id={"player":items(base)})
        native={"owner_loot":n["owner_loot"],"destroyed":released_ids}
        got={"owner_loot":ids(allocation.pending_by_player_entry_id["player"]),"destroyed":ids(allocation.destroyed_items)}
        assert got==native,(n["key"],got,native)
        core.append({"key":n["key"],"scope":"overflow_after_observed_sparse_fill" if sparse else "full_pool",
                     "native":native,"shared":got,"matched":True})
        if sparse or n["pve_numeric_profile"]["player_side"]!=0:continue
        # No direct pre-seeding: first kill yields the three retained items.
        p=participant("player","player","player",hp=500,attack=200,defense=100,quick=100 if actor=="player" else 20,level=20)
        pet=participant("pet:0","player","pet",hp=500,attack=200,defense=100,quick=100 if actor=="pet:0" else 20,level=20,source_pet_slot=0)
        first_enemy=participant("first","enemy","enemy",hp=247,max_hp=500,defense=100,quick=10,level=20,reward_exp=0,reward_items=items(initial))
        second_enemy=participant("second","enemy","enemy",hp=247,max_hp=500,defense=100,quick=1,level=20,reward_exp=100,reward_items=items(new))
        state=begin_persistent_battle(session(p,(first_enemy,second_enemy),pets=(pet,)),
                slots={"player":0,"pet:0":5,"first":10,"second":11},default_pet_slot=0)
        def run(st,target,rolls):
            all_ids=tuple(k for k,v in st.hp_by_participant_id.items() if v>0)
            commands={k:BattleCommand(BATTLE_COM_ATTACK,command2=st.slots[target]) if k==actor else BattleCommand(BATTLE_COM_WAIT) for k in all_ids}
            rr=resolve_persistent_ordinary_round(st,commands=commands,
              initiative_random_subtracts={k:0 for k in all_ids},profiles={k:profile() for k in all_ids},
              attack_rolls={actor:OrdinaryAttackRolls(dodge_roll_1_10000=10000,critical_roll_1_10000=10000,damage_roll=0)},
              defense_profile="newpower_70pct",no_risk=True,drop_rolls_by_enemy_id={target:rolls})
            deaths=[e for e in rr.round.events if e.target_hp_after==0 and e.target_hp_before and e.target_hp_before>0]
            assert len(deaths)==1 and not deaths[0].ultimate_kind,(target,deaths)
            return rr
        first=run(state,"first",tuple(DropAllocationRoll(0) for _ in initial))
        assert ids(first.after.pending_drop_items_by_player_entry_id["player"])==initial
        assert not first.after.destroyed_drop_items and "first" in first.after.profit_processed_death_ids
        second=run(first.after,"second",rolls)
        after={"owner_loot":ids(second.after.pending_drop_items_by_player_entry_id["player"]),
               "destroyed":ids(second.after.destroyed_drop_items)}
        assert after==native,(n["key"],after,native)
        assert set(second.after.profit_processed_death_ids)>={"first","second"}
        assert dict(second.after.pending_exp_by_participant_id)=={"player":n["owner_pending_exp"],"pet:0":n["pet_pending_exp"]}
        assert second.after.pending_pet_variable_ai_by_participant_id["pet:0"]==0
        persistent.append({"key":n["key"],"first_buffer":initial,"native":native,"persistent":after,
                           "legacy_path":second.profit_scan_settlement is None,"matched":True})
    assert len(core)==19 and len(persistent)==7 and released==27
    return {"schema":"stoneage.pet.native_overflow_persistent_differential.r1","core":core,"persistent":persistent,
            "full_pool_core_matches":11,"post_sparse_fill_core_matches":8,"persistent_two_kill_matches":7,
            "native_release_count":released,"scope":"Native controlled no-risk no-ride ordinary reward, real original release body; 11 full core cases and 8 overflow-after-sparse-fill comparisons. Seven actual two-kill persistent controls on canonical side0. No sparse import support, final inventory delivery, referenced-release generalization or production whole-scan admission.",
            "official_closures":0,"npc_locked":True}
if __name__=="__main__":print(json.dumps(derive(),sort_keys=True))
