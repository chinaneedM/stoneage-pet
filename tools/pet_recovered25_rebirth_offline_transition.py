"""Source-bounded ordinary recovered25 rebirth transition.

Independent offline state adapter; not historical save format, NPC dialogue,
actual engine RNG, live character setters or full native server execution.
Inputs explicitly supply the already verified creation buckets and external
template/current-max-HP values. Only the joined caller's level/rank and
first/second-rebirth domain is enabled. The shared arithmetic models are reused.
"""
from copy import deepcopy

from tools.pet_recovered25_rebirth_total_replay import model
from tools.pet_recovered25_rebirth_distribution_replay import distribute

RANGES = ((19625, 19628), (19629, 19632), (19672, 19687))
THRESHOLDS = (130, 100, 95, 85, 80, 0)


def _parts(value):
    if type(value) is not int or not 0 <= value <= 0xffffffff:
        raise ValueError("expected packed unsigned four-byte allocation")
    return tuple((value >> shift) & 255 for shift in (24, 16, 8, 0))


def _pack(parts):
    if any(not 0 <= v <= 255 for v in parts):
        raise ValueError("outside bounded non-overflowing creation domain")
    return sum(v << shift for v, shift in zip(parts, (24, 16, 8, 0)))


def ordinary_rebirth(state, *, template_pet_id, initnum, max_hp,
                     offsets, destinations, reject_delete_slot=None,
                     reject_creation_index=False):
    """Return (new_state, result, ordered external-effect trace).

    State uses JSON-compatible slot keys and raw numbered character fields;
    this is an adapter contract, not the original game's persistence layout.
    External failure injection deliberately preserves earlier deletions.
    No guessed outer eligibility checks or actual RNG implementation.
    """
    if (type(initnum) is not int or not 1 <= initnum <= 100000
            or (not callable(max_hp) and
                (type(max_hp) is not int or not 0 <= max_hp <= 0x7fffffff))
            or len(offsets) != 4
            or any(type(x) is not int or not -2 <= x <= 2 for x in offsets)
            or len(destinations) != 10
            or any(type(x) is not int or not 0 <= x <= 3 for x in destinations)):
        raise ValueError("invalid controlled creation inputs")
    s = deepcopy(state)
    pets, inventory, trace = s["pets"], s["inventory"], []
    owner = s["owner"]
    if (any(k not in ("0", "1", "2", "3", "4") for k in pets)
            or any(k not in tuple(map(str, range(20))) for k in inventory)):
        raise ValueError("outside verified slot domain")
    target = pets.get("0")
    if target is None:
        return s, 0, trace
    ti = target["ints"]
    prior = ti["79"]
    # All six ranks use one caller/creation rule. The matrix samples each
    # band; this is a bounded arithmetic generalization, not outer NPC
    # eligibility. Retain the old rank0 fixture domain (including its
    # intentionally rank-inconsistent inputs) for regression compatibility.
    rank = ti["65"]
    if (ti["8"] != 130 or type(rank) is not int or not 0 <= rank <= 5
            or type(prior) is not int or prior not in (0, 1)):
        raise ValueError("outside joined native caller fixture domain")
    target_parts = _parts(ti["61"])
    if rank != 0 and (not sum(target_parts) or
            next(i for i,v in enumerate(THRESHOLDS) if sum(target_parts)>=v) != rank):
        raise ValueError("target allocation/rank mismatch")
    valid_ids = (401,) if prior else (718, 401)
    selected = next((p for k, p in sorted(pets.items()) if k != "0"
                     and p["ints"]["53"] in valid_ids
                     and p["ints"]["8"] == 79
                     and p["chars"]["3"] == owner["key"]
                     and p["chars"]["4"] == owner["name"]), None)
    if selected is None or ti["53"] != template_pet_id:
        return s, 0, trace
    helper_parts = _parts(selected["ints"]["61"])
    if rank != 0 and not sum(helper_parts):
        raise ValueError("empty helper growth allocation")
    m = min(sum(helper_parts), 150)
    total = model(m, sum(target_parts), ti["8"], ti["65"], prior,
                  64, (100., 1.3, 1.2))
    allocation = distribute(target_parts, helper_parts, m, total)
    # Limit the portable path before state mutation, rather than silently
    # treating untested signed-byte arithmetic as an original rule.
    post = tuple(v + d for v, d in zip(allocation, offsets))
    if not reject_creation_index:
        packed = _pack(post)
        rank = next(i for i, v in enumerate(THRESHOLDS) if sum(post) >= v)
        allocated = tuple(v + destinations.count(i) for i, v in enumerate(post))
    chosen_id = selected["ints"]["53"]
    for k in sorted(pets, key=int):
        if k == "0" or pets[k]["ints"]["53"] != chosen_id:
            continue
        slot = int(k)
        trace.append(["delete_helper", slot])
        if slot == reject_delete_slot:
            return s, 0, trace
        del pets[k]
    trace.append(["create", target["index"], 0, list(allocation)])
    if reject_creation_index:
        return s, 0, trace
    internal = tuple(v * initnum for v in allocated)
    # Resolve the external HP projection once, from the newly created stats.
    # The constant path preserves all existing controlled native fixtures.
    hp = max_hp(internal) if callable(max_hp) else max_hp
    if type(hp) is not int or not 0 <= hp <= 0x7fffffff:
        raise ValueError("invalid resolved max HP")
    ti.update({"61": packed, "65": rank, "8": 1, "23": 7,
               "10": hp, "54": 3, "79": prior + 1, "90": -1,
               **{str(13+i): v for i, v in enumerate(internal)}})
    target["work"]["83"] = owner["index"]
    target["chars"].update({"3": owner["key"], "4": owner["name"]})
    trace.append(["set_int", target["index"], 90, -1])
    for k in sorted(inventory, key=int):
        if any(lo <= inventory[k] <= hi for lo, hi in RANGES):
            trace.append(["delete_item", int(k)])
            del inventory[k]
    s["event_calls"].append(71)
    trace.append(["event", 71])
    return s, 1, trace
