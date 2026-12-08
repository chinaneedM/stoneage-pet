"""Source-qualified ITEM_petFollow decision projection for preserved mixed25.

Only item 19624 and its loaded level argument 80 are source-qualified here.
This predicts controlled call requests, not a completed pet/world operation.
Do not replace descendant source rules or infer historical official deployment.
"""
from collections import Counter

ITEM_ID = 19624
LEVEL_LIMIT = 80
REPORT_BLOB = "ec3e1e2897a2620b057b2c696f4f52aa6454d1bc"
CALLBACK_SHA256 = "b1b73219b21fdc87097fc9746bc3f0862769755d12d07383906033f12de8e8b0"

def follow_item_decision(*, existing="absent", battle=False, target_valid=True,
                         item_valid=True, level=80, loyalty=0, target_slot=4,
                         drop_result=True):
    """Project the observed controlled-callback decision, not live writes.

    The accepted replay exercised only slot 4 and slot 5 (not scanned).
    Slots 0..3 and mixed inputs below are model predictions, not new
    source observations. No duplicate roster or arbitrary item configuration.
    """
    if existing not in ("absent", "valid", "stale"):
        raise ValueError("unsupported follower state")
    if any(type(x) is not bool for x in (battle, target_valid, item_valid, drop_result)):
        raise ValueError("fixture booleans required")
    if any(type(x) is not int or not 0 <= x <= 0x7fffffff for x in (level, loyalty)):
        raise ValueError("nonnegative source fixture integers required")
    if target_slot is not None and (type(target_slot) is not int or not 0 <= target_slot <= 5):
        raise ValueError("unsupported target slot")
    calls=Counter(CHAR_getWorkInt=1)
    trace={"scanned_slots":[], "follow_requested_at_slots":[],
           "existing_follow_reset_to":[], "notification_addresses":[],
           "native_item_accessors":[]}
    def finish(reason):
        return {**trace,"controlled_dependencies":dict(calls),
                "reason":reason,"source_item_id":ITEM_ID,"source_level_limit":LEVEL_LIMIT,
                "live_follow_effect_executed":False,"source_observation":False}
    def notify(address,reason):
        calls["CHAR_talkToCli"]+=1
        trace["notification_addresses"].append(address)
        return finish(reason)
    if existing!="absent":
        calls["CHAR_getWorkInt"]+=1
        calls["CHAR_CHECKINDEX"]+=1
        if existing=="valid":
            return notify(5920435,"existing_follow")
        calls["CHAR_setWorkInt"]+=1
        trace["existing_follow_reset_to"].append(-1)
    calls["CHAR_CHECKJOINENEMY"]+=1
    if battle:
        return notify(5920456,"battle")
    calls["CHAR_CHECKINDEX"]+=1
    if not target_valid:
        return finish("invalid_target")
    calls["CHAR_getItemIndex"]+=1
    trace["native_item_accessors"].append("ITEM_CHECKINDEX")
    if not item_valid:
        return finish("invalid_item")
    trace["native_item_accessors"].append("ITEM_getChar")
    calls["sscanf"]+=1
    calls["CHAR_getInt"]+=1
    if level>LEVEL_LIMIT:
        return notify(5920473,"level_too_high")
    # The source reads loyalty; the accepted zero-loyalty case still requests
    # follow at the exact level limit. No inferred low-loyalty rejection.
    calls["CHAR_getWorkInt"]+=1
    for slot in range(5):
        trace["scanned_slots"].append(slot)
        calls["CHAR_getCharPet"]+=1
        if slot==target_slot:
            trace["follow_requested_at_slots"].append(slot)
            calls["PET_dropPetFollow"]+=1
            if not drop_result:
                return notify(5920490,"drop_request_failed")
            return finish("drop_request_succeeded")
    return finish("not_owned_first_five")
