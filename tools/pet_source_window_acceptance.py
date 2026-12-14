"""Actual virtual-display acceptance for source-backed pet playback.

Screenshots are compared in memory and never persisted or uploaded.
"""
import time
import tkinter as tk
from PIL import Image,ImageGrab,ImageChops

from tools.pet_framebuffer_window import FramebufferWindow
from tools.pet_indexed_framebuffer_preview import FramebufferPlayback


def verify_source_window(reader,plan,policy,invalidate):
    root=tk.Tk()
    root.geometry("+20+20")
    background="#243648"
    playback=FramebufferPlayback(reader,plan,policy)
    displayed=[]

    class CheckedWindow(FramebufferWindow):
        def show(self,view):
            super().show(view)
            root.update_idletasks()
            x,y=self.canvas.winfo_rootx(),self.canvas.winfo_rooty()
            actual=ImageGrab.grab(bbox=(x,y,x+policy.width,y+policy.height)).convert("RGB")
            expected=Image.new("RGBA",(policy.width,policy.height),background)
            expected.alpha_composite(Image.frombytes("RGBA",expected.size,view["rgba"]))
            if ImageChops.difference(actual,expected.convert("RGB")).getbbox() is not None:
                raise AssertionError("actual desktop framebuffer mismatch")
            displayed.append(view["index"])

    window=CheckedWindow(root,playback,background=background)
    root.update()
    try:
        window.play()
        pending=window.pending
        window.play()
        assert pending is not None and pending==window.pending
        n=len(plan.frames)
        deadline=time.monotonic()+max(5,n*policy.interval_ms/1000+5)
        while len(displayed)<n+1 and window.error is None and time.monotonic()<deadline:
            root.update()
            time.sleep(.005)
        if window.error is not None:
            raise window.error
        window.pause()
        assert displayed==list(range(n))+[0], "actual scheduled frame order or wrap differs"
        deadline=time.monotonic()+policy.interval_ms*1.5/1000
        while time.monotonic()<deadline:
            root.update()
            time.sleep(.005)
        assert len(displayed)==n+1 and window.pending is None
        window.play()
        invalidate()
        deadline=time.monotonic()+3
        while window.error is None and time.monotonic()<deadline:
            root.update()
            time.sleep(.005)
        assert isinstance(window.error,ValueError) and "stale" in str(window.error)
        assert window.pending is None and not playback.playing and window.photo is None
    finally:
        window.close()
    return n
