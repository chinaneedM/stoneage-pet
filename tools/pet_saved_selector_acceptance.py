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


def verify_compatible_selector(controller,*,strict_index=None,direction_index=None,
                               bounded_index=None,slot_switch=False,missing_index=None):
    """Exercise actual Tk controls. Caller separately qualifies provider pixels."""
    root=tk.Tk()
    dialogs=Dialogs()
    selector=SavedRosterSelector(root,controller,dialogs=dialogs)
    root.geometry("+20+20")
    root.update()
    def choose(box,index):
        box.current(index)
        box.event_generate("<<ComboboxSelected>>")
        root.update()
    def open_child():
        assert selector.open_button["state"]=="normal"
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
        return child
    try:
        choose(selector.slot_box,0)
        choose(selector.source_box,1)
        assert selector.sequence_box.current()==-1 and not selector.bounded.get()
        assert selector.open_button["state"]=="disabled"
        if missing_index is not None:
            choose(selector.sequence_box,missing_index)
            assert selector.open_button["state"]=="disabled"
            selector.bounded_box.invoke()
            root.update()
            assert selector.open_button["state"]=="disabled"
            selector.open_preview()
            assert selector.child is None and dialogs.calls==["info"]
            assert "私有资源包" in selector.status.get()
        if strict_index is not None:
            choose(selector.sequence_box,strict_index)
            first=open_child()
            assert first.playback.current()["event"]["grade"]=="compatible_strict_preview"
            first.play()
            assert first.pending is not None
            choose(selector.sequence_box,direction_index)
            assert first.closed and first.pending is None
            second=open_child()
            assert second.playback.binding["direction"]!=first.playback.binding["direction"]
            assert second.playback.binding["action"]==first.playback.binding["action"]
            choose(selector.sequence_box,bounded_index)
            assert second.closed and selector.child is None
            assert selector.open_button["state"]=="disabled"
            selector.open_preview()
            assert dialogs.calls==["info"] and selector.child is None
            selector.bounded_box.invoke()
            root.update()
            bounded=open_child()
            assert bounded.playback.current()["event"]["grade"]=="compatible_bounded_preview"
            bounded.play()
            assert bounded.pending is not None
            selector.bounded_box.invoke()
            root.update()
            assert bounded.closed and bounded.pending is None
            assert selector.open_button["state"]=="disabled"
            assert selector.child is None
            choose(selector.sequence_box,strict_index)
            child=open_child()
            if slot_switch:
                choose(selector.slot_box,1)
                assert child.closed and selector.child is None
                assert selector.sequence_box.current()==-1 and not selector.bounded.get()
                assert selector.open_button["state"]=="disabled"
                choose(selector.sequence_box,strict_index)
                other=open_child()
                assert other.playback.binding["roster"]["slot"]!=child.playback.binding["roster"]["slot"]
                child=other
            choose(selector.source_box,0)
            assert child.closed and selector.child is None and not selector.bounded.get()
            assert selector.sequence_box.current()==-1
            assert selector.open_button["state"]=="disabled"
            assert dialogs.calls==["info"]
        controller.assert_unchanged()
    finally:
        selector.close()


def verify_controlled_compatible_window():
    """Public GUI regression only: explicitly synthetic pixels and fixture rows."""
    from io import BytesIO
    from tools.pet_compatible_action_catalog import receipt_catalog,playback_option
    from tools.pet_compatible_playback import CompatiblePlayback
    sample=dict(source="hf74",source_id="fixture",spr_sha256="a"*64,sequence_index=0)
    def header(i,action,direction):
        return dict(index=i,action=action,direction=direction,duration=100,count=2,
                    frames=[[1,0,0,0],[2,0,0,0]])
    rows=receipt_catalog(sample,dict(all_source_sequences=3,
        sequences=[header(0,0,0),header(1,0,1)],bounded_sequences=[header(2,2,0)]))
    class Assets:
        def sequence_for_slot(self,*,slot,source,source_id,spr_sha256,sequence_index):
            r=rows[sequence_index]
            assert slot in (0,3) and r["option"]["source_id"]==source_id
            return dict(source=source,source_id=source_id,spr_sha256=spr_sha256,
                sequence_index=sequence_index,scope="TW85_"+("BOUNDED" if r["grade"]=="BOUNDED" else "STRICT")+"_CANDIDATE_COLOR_SEQUENCE",
                action=r["action"],direction=r["direction"],roster={"slot":slot},
                paths=("test-0","test-1"),original_timing_verified=False,
                original_palette_verified=False)
        def read_frame(self,binding,index):
            out=BytesIO()
            Image.new("RGBA",(12,14),(30+binding["direction"],80+binding["action"],110+index,255)).save(out,format="PNG")
            return out.getvalue()
    class Controller:
        def slots(self):
            return tuple(dict(slot=i,template_id=10,variant_id=20,graphic_id=30,default=i==3) for i in (0,3))
        def options(self,slot):
            return dict(local=(),compatible_metadata=(sample,))
        def compatible_catalog(self,slot):
            assert slot in (0,3)
            return rows
        def catalog_playback(self,slot,row,*,policy,allow_bounded):
            return CompatiblePlayback(Assets(),slot=slot,option=playback_option(row,allow_bounded=allow_bounded),
                policy=policy,allow_bounded=allow_bounded)
        def assert_unchanged(self):
            pass
    verify_compatible_selector(Controller(),strict_index=0,direction_index=1,bounded_index=2,slot_switch=True)
