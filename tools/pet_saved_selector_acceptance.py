"""Actual Tk control acceptance; source pixels stay in memory."""
import tkinter as tk
from PIL import Image,ImageGrab,ImageChops
from tools.pet_saved_roster_preview import SavedRosterSelector


class Dialogs:
    def __init__(self):
        self.calls=[]
    def showinfo(self,*args,**kwargs):
        self.calls.append("info")
    def showerror(self,*args,**kwargs):
        self.calls.append("error")


def verify_saved_selector(controller,selected_index):
    root=tk.Tk()
    dialogs=Dialogs()
    selector=SavedRosterSelector(root,controller,dialogs=dialogs)
    root.geometry("+20+20")
    root.update()
    try:
        assert selector.open_button["state"]=="disabled" and selector.child is None
        selector.open_preview()
        assert dialogs.calls==["info"]
        selector.slot_box.current(0)
        selector.slot_box.event_generate("<<ComboboxSelected>>")
        root.update()
        assert selector.sequence_box.current()==-1
        assert selector.open_button["state"]=="disabled"
        selector.sequence_box.current(selected_index)
        selector.sequence_box.event_generate("<<ComboboxSelected>>")
        root.update()
        assert selector.open_button["state"]=="normal"
        selector.bounded.set(True)
        selector.open_button.invoke()
        root.update()
        child=selector.child
        assert child is not None and child.last_index==0
        child.root.lift()
        root.update()
        view=child.playback.current()
        x,y=child.canvas.winfo_rootx(),child.canvas.winfo_rooty()
        w,h=child.playback.policy.width,child.playback.policy.height
        actual=ImageGrab.grab(bbox=(x,y,x+w,y+h)).convert("RGB")
        expected=Image.new("RGBA",(w,h),"#243648")
        expected.alpha_composite(Image.frombytes("RGBA",(w,h),view["rgba"]))
        assert ImageChops.difference(actual,expected.convert("RGB")).getbbox() is None
        child.play()
        assert child.pending is not None
        # Selecting another sequence (even same index) invalidates the child.
        selector.sequence_box.event_generate("<<ComboboxSelected>>")
        root.update()
        assert child.closed and child.pending is None and selector.child is None
        selector.open_button.invoke()
        root.update()
        child=selector.child
        assert child is not None
        # Invoke the registered window close handler and verify reopening works.
        child.root.tk.call(child.root.protocol("WM_DELETE_WINDOW"))
        root.update()
        assert selector.child is None and child.closed
        selector.open_button.invoke()
        root.update()
        assert selector.child is not None
        selector.slot_box.event_generate("<<ComboboxSelected>>")
        root.update()
        assert selector.child is None and selector.sequence_box.current()==-1
        assert selector.open_button["state"]=="disabled"
        assert dialogs.calls==["info"]
        controller.assert_unchanged()
    finally:
        selector.close()
