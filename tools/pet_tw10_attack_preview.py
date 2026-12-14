"""Narrow TW1.0 attack source qualification for explicit preview only.

The provider still verifies original frame-segment digests. Equal graphic IDs
across versions do not establish identity or command-to-animation mapping.
"""
from tools.stoneage_pet_preview_timing import Tw10FrameEvents

SOURCE_ID = "PET-000048"
SPR_SHA = "0be2deee9bc390903efc8e6f5f600b4aaf3cac2f0ee140cdd4d590e2300d3ec9"


def attack_group(plan):
    return (plan.get("source"),plan.get("source_id"),plan.get("graphic"),
            plan.get("spr_sha256"),plan.get("scope")) == (
                "tw10",SOURCE_ID,100297,SPR_SHA,"FULL_TW10_SOURCE_SEQUENCE")


def attack_plan(plan):
    return (attack_group(plan) and type(plan.get("direction")) is int
            and 0<=plan["direction"]<8 and type(plan.get("action")) is int
            and plan["action"]==0 and type(plan.get("sequence_index")) is int
            and plan["sequence_index"]==7*plan["direction"]
            and type(plan.get("duration_raw")) is int and plan["duration_raw"]==800
            and len(plan.get("paths",()))==8)


def source_events(assets,plan):
    if not attack_plan(plan) or not callable(getattr(assets,"event_frames",None)):
        raise ValueError("no qualified TW1.0 attack source")
    # RuntimeRosterAssets revalidates the owned slot and the original provider
    # validates each of the eight source segment hashes. No inferred mapping.
    frames=tuple(assets.event_frames(plan))
    if len(frames)!=8:
        raise ValueError("attack frame positions differ from source")
    cursor=Tw10FrameEvents(frames,plan["duration_raw"])
    events=tuple(cursor.advance() for _ in range(9))
    if (not all(e["draw"] for e in events[:-1])
            or events[-1]!={"kind":"complete","call":49}
            or [(e["index"],e["sound_id"]) for e in events[:-1] if e["sound_id"] is not None]!=[(3,1),(4,78)]
            or [(e["index"],e["marker"]) for e in events[:-1] if e["marker"] is not None]!=[(5,10000)]):
        raise ValueError("attack source event schedule differs")
    return events
