"""Actual Tk/X11 display tests with generated fixture pixels, no private assets."""
import io
import time
import tkinter as tk
import unittest
from types import SimpleNamespace
from PIL import Image,ImageGrab,ImageChops

from tools.pet_framebuffer_window import FramebufferWindow


class Playback:
    def __init__(self):
        self.policy=SimpleNamespace(width=32,height=24,interval_ms=40)
        self.plan=SimpleNamespace(frames=(0,1,2))
        self.index=0
        self.playing=False
        self.stale=False
        self.colors=((220,30,40,255),(0,0,0,0),(10,190,70,255))

    @property
    def interval_ms(self):
        return self.policy.interval_ms

    def current(self):
        if self.stale:
            raise ValueError("stale")
        image=Image.new("RGBA",(32,24),self.colors[self.index])
        raw=io.BytesIO()
        image.save(raw,format="PNG")
        return {"index":self.index,"event":{"grade":"fixture"},"png":raw.getvalue()}

    def play(self):
        view=self.current()
        self.playing=True
        return view

    def pause(self):
        self.playing=False

    def step(self,delta):
        self.index=(self.index+delta)%3
        return self.current()

    def advance(self,ms):
        return (self.step(1),) if self.playing else ()


class WindowTests(unittest.TestCase):
    def test_actual_compatible_countdown_scheduler(self):
        from tools.pet_compatible_playback import CompatiblePlayback
        from tools.pet_indexed_framebuffer_preview import PreviewPolicy,grayscale_table
        class Assets:
            def sequence_for_slot(self,*,slot,**option):
                return dict(option,scope="FULL_TW10_SOURCE_SEQUENCE",duration_raw=64,
                    paths=("a","b"),original_timing_verified=False,original_palette_verified=False)
            def read_frame(self,binding,index):
                raw=io.BytesIO()
                Image.new("RGBA",(32,24),(30+index*90,60,120,255)).save(raw,format="PNG")
                return raw.getvalue()
        root=tk.Tk()
        root.geometry("+20+20")
        play=CompatiblePlayback(Assets(),slot=0,option=dict(source="tw10",source_id="fixture",
            spr_sha256="fixture",sequence_index=0),
            policy=PreviewPolicy(32,24,grayscale_table(),0,False,100),tw10_tick_ms=10)
        window=FramebufferWindow(root,play)
        root.update()
        scheduled=[]
        original_after=root.after
        def capture(ms,callback=None,*args):
            if callback==window._tick:
                scheduled.append(ms)
            return original_after(ms,callback,*args)
        root.after=capture
        try:
            window.load()
            self.assertIn("R101 2 ticks/frame",window.info.get())
            self.assertIn("20 ms (preview)",window.info.get())
            window.play()
            end=time.monotonic()+2
            while window.last_index!=1 and time.monotonic()<end:
                root.update()
                time.sleep(.002)
            window.pause()
            self.assertEqual(window.last_index,1)
            self.assertTrue(scheduled)
            self.assertEqual(set(scheduled),{20})
            self.assertEqual(play.policy.interval_ms,100)
            self.assertFalse(play.current()["native_timing_verified"])
            root.update()
            x,y=window.canvas.winfo_rootx(),window.canvas.winfo_rooty()
            actual=ImageGrab.grab(bbox=(x,y,x+32,y+24)).convert("RGB")
            expected=Image.new("RGB",(32,24),(120,60,120))
            self.assertIsNone(ImageChops.difference(actual,expected).getbbox())
            self.assertIsNone(window.pending)
        finally:
            window.close()

    def test_actual_one_shot_attack_window(self):
        from tools.pet_compatible_playback import CompatiblePlayback
        from tools.pet_indexed_framebuffer_preview import PreviewPolicy,grayscale_table
        from tools.pet_tw10_attack_preview import SOURCE_ID,SPR_SHA
        class Assets:
            def sequence_for_slot(self,*,slot,**option):
                return dict(option,graphic=100297,scope="FULL_TW10_SOURCE_SEQUENCE",
                    action=0,direction=0,duration_raw=800,paths=tuple(range(8)),
                    original_timing_verified=False,original_palette_verified=False)
            def event_frames(self,plan):
                return tuple((100+i,0,0,{3:1,4:78,5:10000}.get(i,0)) for i in range(8))
            def read_frame(self,binding,index):
                raw=io.BytesIO()
                Image.new("RGBA",(32,24),(30+index,60,120,255)).save(raw,format="PNG")
                return raw.getvalue()
        root=tk.Tk()
        root.geometry("+20+20")
        play=CompatiblePlayback(Assets(),slot=0,option=dict(source="tw10",source_id=SOURCE_ID,
            spr_sha256=SPR_SHA,sequence_index=0),policy=PreviewPolicy(32,24,grayscale_table(),0,False,100),
            tw10_tick_ms=2)
        checked=[]
        class CheckedWindow(FramebufferWindow):
            def show(self,view):
                super().show(view)
                if "attack_event" in view:
                    root.update_idletasks()
                    x,y=self.canvas.winfo_rootx(),self.canvas.winfo_rooty()
                    actual=ImageGrab.grab(bbox=(x,y,x+32,y+24)).convert("RGB")
                    expected=Image.new("RGB",(32,24),(30+view["index"],60,120))
                    if ImageChops.difference(actual,expected).getbbox() is not None:
                        raise AssertionError("attack window pixel mismatch")
                    checked.append(view["index"])
        window=CheckedWindow(root,play)
        root.update()
        try:
            window.load()
            window.attack_button.invoke()
            pending=window.pending
            window.attack_button.invoke()
            self.assertEqual(window.pending,pending)
            end=time.monotonic()+3
            while not play.attack_completed and window.error is None and time.monotonic()<end:
                root.update()
                time.sleep(.002)
            self.assertIsNone(window.error)
            self.assertTrue(play.attack_completed)
            self.assertEqual(checked,list(range(8)))
            self.assertEqual(window.last_index,7)
            self.assertIsNone(window.pending)
            self.assertIn("source complete at call 49",window.info.get())
            self.assertEqual(len(play.attack_trace),9)
            window.attack_button.invoke()
            window.pause()
            root.update()
            self.assertIsNone(window.pending)
            self.assertFalse(play.attack_completed)
            self.assertEqual(len(play.attack_trace),1)
        finally:
            window.close()

    def test_actual_window_pixels_and_scheduler(self):
        root=tk.Tk()
        root.geometry("+20+20")
        player=Playback()
        window=FramebufferWindow(root,player)
        root.update()
        def check(index):
            root.update()
            x,y=window.canvas.winfo_rootx(),window.canvas.winfo_rooty()
            actual=ImageGrab.grab(bbox=(x,y,x+32,y+24)).convert("RGB")
            expected=Image.new("RGBA",(32,24),"#243648")
            expected.alpha_composite(Image.new("RGBA",(32,24),player.colors[index]))
            self.assertIsNone(ImageChops.difference(actual,expected.convert("RGB")).getbbox())
            self.assertEqual(window.last_index,index)
        try:
            window.load()
            check(0)
            window.step(1)
            check(1)
            window.play()
            pending=window.pending
            window.play()
            self.assertEqual(window.pending,pending)
            end=time.monotonic()+2
            while window.last_index!=2 and time.monotonic()<end:
                root.update()
                time.sleep(.005)
            check(2)
            window.pause()
            shown=window.displayed
            end=time.monotonic()+.15
            while time.monotonic()<end:
                root.update()
                time.sleep(.005)
            self.assertEqual(window.displayed,shown)
            window.play()
            player.stale=True
            end=time.monotonic()+2
            while window.error is None and time.monotonic()<end:
                root.update()
                time.sleep(.005)
            self.assertIsInstance(window.error,ValueError)
            self.assertIsNone(window.pending)
            self.assertFalse(player.playing)
            self.assertIsNone(window.photo)
        finally:
            window.close()


if __name__=="__main__":
    unittest.main()
