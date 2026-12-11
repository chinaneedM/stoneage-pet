"""Independent differential against exact accepted raw bag search evidence."""
import hashlib,json
from pathlib import Path
from tools.stoneage_battle_core_model import BattleDropItem,settle_player_battle_drops

def derive():
    raw=Path("evidence/source-screen/recovered25-native-bag-lookup-r1.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest()=="d20395e7a69435bb3342fe7529a1fcbff9b18b7a1bfcf64b7c77e131eba43343"
    report=json.loads(raw)
    assert report["matches"]==7 and report["function"]["body_sha256"]=="34565ca5ce5263eeb4751aca362e8693a81803ab34262d2eb649e8f5389e27bb"
    one=BattleDropItem("native-lookup-comparison",101)
    rows=[]
    for native in report["cases"]:
        assert native["returned"] and native["record_unchanged"] and not native["blocked"] and not native["error"]
        occupied=tuple(i for i in range(20) if i not in native["holes"])
        result=settle_player_battle_drops((one,),occupied,first_carried_slot=5)
        slots=list(result.inventory_additions_by_slot)
        got=slots[0] if slots else -1
        assert got==native["result"],(native["key"],got,native["result"])
        assert result.destroyed_items==(() if got>=0 else (one,))
        if got>=0:assert result.inventory_additions_by_slot[got]==one
        legacy=settle_player_battle_drops((one,),occupied)
        legacy_slots=list(legacy.inventory_additions_by_slot)
        rows.append({"key":native["key"],"native_raw_slot":native["result"],"scoped_model_slot":got,
            "old_normalized_slot":legacy_slots[0] if legacy_slots else -1,
            "model_overflow_destruction":bool(result.destroyed_items),"matched":True})
    return {"schema":"stoneage.pet.native_bag_lookup_differential.r1","cases":rows,"matches":len(rows),
            "native_lookup_scope":"raw native read-only search; model supplies one synthetic item, so destruction is model-only here",
            "original_end_to_end_payout_verified":False,"official_closures":0,"npc_locked":True}
if __name__=="__main__":print(json.dumps(derive(),sort_keys=True))
