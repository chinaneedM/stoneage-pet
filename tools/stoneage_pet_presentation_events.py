"""Read-only presentation events from authoritative owned-pet state.

Battle command/result codes are not SPR action selectors. No historical
animation selection, ownership identity or game save is inferred here.
"""
PHASES = frozenset(("capture_settled", "battle_settled", "save_reloaded",
                    "rebirth_settled", "fixture_exp", "fixture_add", "fixture_remove",
                    "fixture_save", "fixture_restore"))


def roster_snapshot(player):
    rows = {}
    for key, actor in sorted(player.pets.items()):
        slot = key.value
        if type(slot) is not int or not 0 <= slot < 5 or key != actor.slot:
            raise ValueError("invalid owned slot")
        row = {"template_id": actor.template_id.value, "variant_id": actor.variant_id.value,
               "graphic_id": actor.state.get("graphic_id"),
               "level": actor.state.get("level"), "exp": actor.state.get("exp"),
               "max_exp": actor.state.get("max_exp"), "hp": actor.state.get("hp"),
               "max_hp": actor.state.get("max_hp")}
        for k, v in row.items():
            if v is not None and type(v) is not int:
                raise ValueError("invalid roster numeric field: " + k)
        rows[slot] = row
    default = player.default_pet_slot
    if default is not None and default.value not in rows:
        raise ValueError("default pet slot is not owned")
    return {"slots": rows, "default_slot": None if default is None else default.value}


def presentation_transition(before, player, *, phase, result=None):
    if phase not in PHASES:
        raise ValueError("unqualified presentation phase")
    after = roster_snapshot(player)
    changes = []
    for slot in sorted(set(before["slots"]) | set(after["slots"])):
        a, b = before["slots"].get(slot), after["slots"].get(slot)
        if a == b:
            continue
        kind = "slot_added" if a is None else "slot_removed" if b is None else "slot_changed"
        # roster_snapshot holds flat integer/None rows. The before snapshot can
        # be reused by another trial. Never expose its row to the consumer.
        changes.append({"slot": slot, "kind": kind,
                        "before": None if a is None else a.copy(), "after": b})
    events = []
    if result is not None:
        if phase not in ("capture_settled", "battle_settled"):
            raise ValueError("round result requires a settled battle phase")
        for i, e in enumerate(result.round.events):
            events.append({"sequence": i, "participant_id": e.participant_id,
                           "battle_slot": e.slot, "command1": e.command1,
                           "result": e.result, "resolved_target_slot": e.resolved_target_slot,
                           "damage": e.damage, "target_hp_before": e.target_hp_before,
                           "target_hp_after": e.target_hp_after,
                           "capture_resolution_present": e.capture_resolution is not None})
    return {"phase": phase, "changes": changes,
            "default_slot_before": before["default_slot"], "default_slot_after": after["default_slot"],
            "battle_events": events, "native_action_code": None,
            "native_action_mapping_verified": False}
