"""Actual Tk round-to-original-indexed-pixel comparison, no screenshot writes."""
import time
import tkinter as tk
from PIL import Image,ImageGrab,ImageChops
from tools.pet_battle_round_review import BattleRoundSelector, OPTION_KEYS, comparison_label
from tools.pet_saved_selector_acceptance import Dialogs


def verify_battle_round_window(review,sequence,choice,policy,*,allow_bounded):
    root=tk.Tk()
    root.geometry("+20+20")
    dialogs=Dialogs()
    selector=BattleRoundSelector(root,review,policy=policy,dialogs=dialogs)
    root.update()
    try:
        assert selector.event_box.current()==-1 and selector.sequence_box.current()==-1
        assert selector.open_button["state"]=="disabled"
        i=next(i for i,r in enumerate(selector.rows) if r.sequence==sequence)
        selector.event_box.current(i)
        selector.event_box.event_generate("<<ComboboxSelected>>")
        root.update()
        assert selector.sequence_box.current()==-1 and selector.open_button["state"]=="disabled"
        j=next(j for j,o in enumerate(selector.choices)
               if all(o[k]==choice[k] for k in OPTION_KEYS))
        selector.sequence_box.current(j)
        selector.sequence_box.event_generate("<<ComboboxSelected>>")
        selector.bounded.set(allow_bounded)
        root.update()
        selector.open_button.invoke()
        root.update()
        child=selector.child
        assert child is not None and child.last_index==0 and dialogs.calls==[]
        child.root.lift()
        root.update()
        row=selector.rows[i]
        plan=child.playback.plan
        assert child.battle_info.get()==comparison_label(row,plan)
        assert "native action mapping unverified" in child.battle_info.get()
        assert (plan.slot,plan.graphic)==(row.owner_slot,row.graphic_id)
        # Compare every selected source frame to the actual X11 canvas; no
        # synthetic image provider and no writes of screenshots or save data.
        for index in range(len(plan.frames)):
            if index:
                child.step(1)
                root.update()
            view=child.playback.current()
            x,y=child.canvas.winfo_rootx(),child.canvas.winfo_rooty()
            actual=ImageGrab.grab(bbox=(x,y,x+policy.width,y+policy.height)).convert("RGB")
            expected=Image.new("RGBA",(policy.width,policy.height),"#243648")
            expected.alpha_composite(Image.frombytes("RGBA",expected.size,view["rgba"]))
            assert child.last_index==index
            assert ImageChops.difference(actual,expected.convert("RGB")).getbbox() is None
            assert not view["native_render_verified"] and not view["native_timing_verified"]
        child.play()
        assert child.pending is not None
        selector.event_box.event_generate("<<ComboboxSelected>>")
        root.update()
        assert child.closed and child.pending is None and selector.child is None
        assert selector.sequence_box.current()==-1 and not selector.bounded.get()
        assert selector.open_button["state"]=="disabled"
        selector.sequence_box.current(j)
        selector.sequence_box.event_generate("<<ComboboxSelected>>")
        selector.bounded.set(allow_bounded)
        root.update()
        selector.open_button.invoke()
        root.update()
        assert selector.child is not None and selector.child is not child
        final=selector.child
        selector.close()
        assert final.closed and review.closed
        try:
            final.playback.current()
        except ValueError as exc:
            assert "stale" in str(exc)
        else:
            raise AssertionError("closed battle review retained live frame plan")
        return len(plan.frames)
    finally:
        if not selector.closed:
            selector.close()
