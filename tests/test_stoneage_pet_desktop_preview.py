"""Real Tk framebuffer and event-loop regression; only synthetic PNG in CI."""
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import tkinter as tk
import unittest
import zipfile
import zlib

from PIL import Image, ImageChops, ImageGrab

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from stoneage_pet_desktop_preview import DesktopPreview, RosterDesktopPreview
from stoneage_pet_private_assets import R123Assets


def png(color):
    def chunk(kind, raw):
        return struct.pack(">I", len(raw)) + kind + raw + struct.pack(">I", zlib.crc32(kind + raw))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 2, 1, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"\0" + bytes((*color, 255, 0, 0, 0, 0))))
            + chunk(b"IEND", b""))


class DesktopPreviewTest(unittest.TestCase):
    def test_framebuffer_and_event_loop(self):
        h = "a" * 64
        images = {f"images/{i}.png": png(c) for i, c in enumerate(((255, 0, 0), (0, 255, 0), (0, 0, 255)))}
        data = {"rows": [{"id": "fixture", "graphic": 100297, "spr_sha256": h, "sequences": [
            {"action": 0, "direction": 0, "duration_raw": 800, "frames": [0, 1, 0, 2]},
            {"action": 0, "direction": 1, "duration_raw": 800, "frames": [2, 1]}]}],
            "assets": {k: {"sha256": hashlib.sha256(raw).hexdigest(), "size": [2, 1]}
                       for k, raw in images.items()}}
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "synthetic.zip"
            with zipfile.ZipFile(p, "w") as z:
                z.writestr("R66-tw10-all-actions-fields.json", json.dumps(data))
                for k, raw in images.items():
                    z.writestr(k, raw)
            raw = p.read_bytes()
            with R123Assets(p, expected_sha256=hashlib.sha256(raw).hexdigest(), expected_bytes=len(raw)) as assets:
                root = tk.Tk()
                root.geometry("+10+10")
                self.addCleanup(lambda: root.destroy() if root.winfo_exists() else None)
                preview = DesktopPreview(root, assets, preview_ms=50, zoom=2)
                args = dict(source="tw10", source_id="fixture", graphic=100297, spr_sha256=h)

                def compare():
                    root.update()
                    x, y = preview.canvas.winfo_rootx(), preview.canvas.winfo_rooty()
                    shot = ImageGrab.grab(bbox=(x, y, x+640, y+480)).convert("RGB")
                    source = Image.open(io.BytesIO(assets.read_frame(preview.plan, preview.index))).convert("RGBA")
                    source = source.resize((source.width*2, source.height*2), Image.Resampling.NEAREST)
                    expected = Image.new("RGBA", (640, 480), "#243648")
                    expected.alpha_composite(source, (320-source.width//2, 240-source.height//2))
                    self.assertIsNone(ImageChops.difference(shot, expected.convert("RGB")).getbbox())

                preview.load(assets.sequence(**args, sequence_index=0))
                compare()
                preview.step(1)
                compare()
                self.assertEqual(preview.index, 1)
                preview.step(-1)
                preview.step(-1)
                self.assertEqual(preview.index, 3)
                compare()
                preview.sequence_text.set("1")
                preview.select_sequence()
                self.assertEqual(preview.plan["direction"], 1)
                self.assertEqual(preview.index, 0)
                compare()
                preview.play()
                pending = preview._pending
                preview.play()
                self.assertEqual(preview._pending, pending)
                before = preview.displayed
                root.after(450, root.quit)
                root.mainloop()
                preview.pause()
                self.assertGreater(preview.displayed, before)
                compare()
                before = preview.displayed
                root.after(150, root.quit)
                root.mainloop()
                self.assertEqual(preview.displayed, before)
                preview.sequence_text.set("99")
                preview.select_sequence()
                self.assertIn("Selection refused", preview.info.get())
                self.assertEqual(preview.plan["sequence_index"], 1)
                self.assertEqual(preview.sequence_text.get(), "1")
                self.assertIsNone(preview._pending)
                self.assertFalse(preview.plan["original_timing_verified"])
                self.assertFalse(preview.plan["original_palette_verified"])
                print("PET_DESKTOP_PREVIEW_PASS synthetic native framebuffer, alpha, direction, wrap, timer and pause")
                preview.pause()

    def test_roster_panel_refresh_and_explicit_selection(self):
        # UI boundary only: actual domain and private provider switch are
        # independently exercised by the pinned atlas replay.
        class FixtureRoster:
            def __init__(self):
                self.rows=[{"slot":0,"name":"first","level":1,"default":False},
                           {"slot":1,"name":"late","level":1,"default":True},
                           {"slot":2,"name":"second","level":1,"default":False}]
                self.revision=1
            def roster(self):
                return self.rows
            def sequence_for_slot(self, *, slot, source, source_id, spr_sha256, sequence_index):
                row=next((r for r in self.rows if r["slot"]==slot),None)
                if row is None or sequence_index not in (0,1,9):
                    raise ValueError("invalid fixture selection")
                result={"source":source,"source_id":source_id,"spr_sha256":spr_sha256,
                        "graphic":100451 if slot==1 else 100297,"sequence_index":sequence_index,
                        "action":0,"direction":sequence_index,"duration_raw":800,"scope":"SYNTHETIC",
                        "paths":["a","b"],"roster":{**row,"revision":self.revision}}
                if sequence_index==9:
                    result.update(scope="TW85_SENTINEL_ONLY",action=12,direction=0,paths=[],
                                  source_fields=[[0,0,4],[0,0,10006],[0,0,0]])
                return result
            def read_frame(self,plan,index):
                if plan["roster"]["revision"]!=self.revision:
                    raise ValueError("stale")
                return png((255,0,0) if plan["graphic"]==100297 else (0,255,0))
            def reselect_sequence(self,plan,index):
                if plan["roster"]["revision"]!=self.revision:
                    raise ValueError("stale")
                return self.sequence_for_slot(slot=plan["roster"]["slot"],source=plan["source"],
                    source_id=plan["source_id"],spr_sha256=plan["spr_sha256"],sequence_index=index)
            def replace_roster(self,player,templates):
                self.rows=player
                self.revision+=1
        root=tk.Tk()
        self.addCleanup(lambda: root.destroy() if root.winfo_exists() else None)
        assets=FixtureRoster()
        early={"source":"tw10","source_id":"fixture","spr_sha256":"a"*64,"sequence_index":0}
        late={"source":"hf74","source_id":"414","spr_sha256":"b"*64,"sequence_index":0}
        p=RosterDesktopPreview(root,assets,{0:early,1:late,2:early},preview_ms=50,zoom=1)
        root.update()
        self.assertEqual(len(p.roster_panel.winfo_children()),3)
        p.roster_panel.winfo_children()[1].invoke()
        self.assertEqual(p.plan["roster"]["slot"],1)
        self.assertIn("late",p.info.get())
        p.sequence_text.set("1")
        p.select_sequence()
        self.assertEqual(p.plan["direction"],1)
        p.play()
        p.sequence_text.set("9")
        p.select_sequence()
        empty=p.plan
        self.assertEqual(empty["sequence_index"],9)
        self.assertIn("no drawable frames",p.info.get())
        self.assertEqual(p.canvas.itemcget(p.item,"image"),"")
        self.assertIsNone(p.timing)
        p.play()
        p.step(-1)
        self.assertIsNone(p._pending)
        self.assertIsNone(p._photo)
        self.assertEqual(p.index,0)
        p.sequence_text.set("1")
        p.select_sequence()
        self.assertEqual(p.plan["direction"],1)
        self.assertIsNotNone(p._photo)
        with self.assertRaisesRegex(ValueError,"sentinel"):
            p.load({**empty,"source_fields":[]})
        self.assertEqual(p.plan["sequence_index"],1)
        p.play()
        p.refresh_roster([{"slot":0,"name":"renamed","level":2,"default":True},
                          {"slot":2,"name":"second","level":1,"default":False}],{}, {0:early,2:early})
        with self.assertRaisesRegex(ValueError,"stale"):
            p.load(empty)
        self.assertEqual(p.sequence_text.get(),"0")
        self.assertIsNone(p.plan)
        self.assertIsNone(p._pending)
        self.assertEqual(p.canvas.itemcget(p.item,"image"),"")
        self.assertEqual(len(p.roster_panel.winfo_children()),2)
        p.select_slot(1)
        self.assertIsNone(p.plan)
        self.assertIn("refused",p.info.get())
        p.roster_panel.winfo_children()[0].invoke()
        self.assertIn("renamed",p.info.get())
        self.assertEqual(p.plan["roster"]["level"],2)
        p.roster_panel.winfo_children()[1].invoke()
        self.assertEqual(p.plan["roster"]["slot"],2)
        self.assertIn("second",p.info.get())
        print("PET_DESKTOP_ROSTER_PANEL_PASS synthetic selection, refresh, removed slot and duplicate model")

    def test_source_tick_scheduler_and_late_fixed_fallback(self):
        class Frames:
            def read_frame(self, plan, index):
                return png((255,0,0) if index==0 else (0,255,0))
        root=tk.Tk()
        self.addCleanup(lambda: root.destroy() if root.winfo_exists() else None)
        preview=DesktopPreview(root,Frames(),preview_ms=50,zoom=1,tw10_tick_ms=20)
        plan={"source":"tw10","source_id":"fixture","graphic":100297,"spr_sha256":"a"*64,
              "sequence_index":0,"scope":"FULL_TW10_SOURCE_SEQUENCE","action":0,"direction":0,
              "duration_raw":1000,"paths":["a","b"]}
        preview.load(plan)
        self.assertEqual(preview.timing["source_frame_ticks"],31)
        self.assertEqual(preview.timing["interval_ms"],620)
        self.assertIn("user tick 20 ms",preview.info.get())
        preview.play()
        count=preview.displayed
        root.after(80,root.quit)
        root.mainloop()
        self.assertEqual(preview.displayed,count)
        preview.pause()
        # Switch to later carrier: no TW10 derived interval is used.
        preview.load({**plan,"source":"hf74","scope":"TW85_STRICT_GRAYSCALE_SEQUENCE"})
        self.assertEqual(preview.timing["interval_ms"],50)
        self.assertIsNone(preview.timing["source_frame_ticks"])
        preview.play()
        count=preview.displayed
        root.after(300,root.quit)
        root.mainloop()
        preview.pause()
        self.assertGreater(preview.displayed,count)
        print("PET_SOURCE_TICK_PREVIEW_PASS TW10 R101 user-tick scheduling; later carrier fixed fallback")


class SourceEventTests(unittest.TestCase):
    def test_source_position_schedule(self):
        from stoneage_pet_preview_timing import Tw10FrameEvents
        frames = [(109539+i, 0, 0, word) for i, word in
                  enumerate((0,0,0,1,78,10000,0,0))]
        c = Tw10FrameEvents(frames, 800)
        events = [c.advance() for _ in range(9)]
        self.assertEqual([e["call"] for e in events], list(range(1,50,6)))
        self.assertEqual([(e["call"],e["sound_id"]) for e in events[:-1]
                          if e["sound_id"]], [(19,1),(25,78)])
        self.assertEqual([(e["call"],e["marker"]) for e in events[:-1]
                          if e["marker"]], [(31,10000)])
        self.assertEqual(events[-1], {"kind":"complete","call":49})
        self.assertIsNone(c.advance())

    def test_invisible_events_and_invalid_source(self):
        from stoneage_pet_preview_timing import Tw10FrameEvents
        c = Tw10FrameEvents([(0xffffffff,0,0,3),(0xffffffff,0,0,10000)],64)
        a,b,end = c.advance(),c.advance(),c.advance()
        self.assertFalse(a["draw"]); self.assertFalse(b["draw"])
        self.assertEqual((a["sound_id"],b["marker"],end["call"]),(3,10000,5))
        for bad in ([],[(0,0,0,1)],[(100000,0,0,65536)],[(100000,0,0,True)]):
            with self.assertRaises(ValueError):
                Tw10FrameEvents(bad,64)

    def test_native_tk_one_shot_events_and_cancel(self):
        class Fixture:
            def __init__(self):
                self.plan = dict(source="tw10",source_id="fixture",graphic=100297,
                    spr_sha256="a"*64,sequence_index=0,scope="FULL_TW10_SOURCE_SEQUENCE",
                    action=0,direction=0,duration_raw=96,paths=["a",None,"b"])
                self.reads=[]
            def sequence(self,**kwargs): return dict(self.plan)
            def event_frames(self,p):
                if p != self.plan: raise ValueError("changed")
                return ((109539,0,0,1),(0xffffffff,0,0,10000),(109540,0,0,0))
            def read_frame(self,p,i):
                if i == 1: raise AssertionError("invisible frame must not decode")
                self.reads.append(i)
                return png((255,0,0) if i==0 else (0,255,0))
        root=tk.Tk()
        try:
            f=Fixture()
            p=DesktopPreview(root,f,preview_ms=50,zoom=1,tw10_tick_ms=5)
            p.load(f.plan)
            p.play_attack_events(); pending=p._pending
            p.play_attack_events()
            self.assertEqual(p._pending,pending)
            root.after(120,root.quit); root.mainloop()
            self.assertEqual([e["call"] for e in p.event_trace],[1,3,5,7])
            self.assertEqual([e.get("marker") for e in p.event_trace],[None,10000,None,None])
            self.assertEqual(f.reads,[0,0,2])
            self.assertIsNone(p._pending)
            p.play_attack_events(); p.pause()
            root.after(80,root.quit); root.mainloop()
            self.assertEqual(len(p.event_trace),1)
            self.assertIsNone(p._pending)
        finally:
            root.destroy()


class TraceIsolationTests(unittest.TestCase):
    """Two legitimate slots share the same model. No real asset is needed."""
    def setUp(self):
        from stoneage_pet_roster_preview_assets import RuntimeRosterAssets

        class Roster(RuntimeRosterAssets):
            def replace_roster(self, player, templates):
                self.revision += 1
                self._rows = {i: dict(slot=i, name=f"pet {i}", level=1, default=False,
                                      reference=dict(graphic_id=900, template_id=7, variant_id=11))
                              for i in (0, 2)}

        class Provider:
            reject = False

            def runtime_sequence(self, atlas, ref, **args):
                return dict(args, graphic=ref["graphic_id"], duration_raw=32, action=0,
                            direction=0, scope="FULL_TW10_SOURCE_SEQUENCE", paths=["a", "b"])

            def event_frames(self, plan):
                if self.reject:
                    raise ValueError("unqualified")
                return ((110, 0, 0, 0), (111, 0, 0, 0))

            def read_frame(self, plan, index):
                return png((10, 10, 10))

        self.provider = Provider()
        self.assets = Roster({}, source_version="synthetic", player=None, templates={},
                             providers={"tw10": self.provider})
        self.binding = dict(source="tw10", source_id="fixture", spr_sha256="b"*64, sequence_index=0)

    def plan(self, slot):
        return self.assets.sequence_for_slot(slot=slot, **self.binding)

    def test_real_tk_selection_clear_refresh_and_refusal(self):
        root = tk.Tk()
        self.addCleanup(root.destroy)
        bindings = {slot: self.binding for slot in (0, 2)}
        panel = RosterDesktopPreview(root, self.assets, bindings, zoom=1, tw10_tick_ms=5)
        panel.select_slot(0)
        panel.play_attack_events()
        root.after(120, root.quit)
        root.mainloop()
        self.assertEqual(panel.event_trace[-1]["kind"], "complete")
        panel.select_slot(2)
        self.assertEqual(panel.plan["roster"]["slot"], 2)
        self.assertEqual(panel.event_trace, [])
        panel.play_attack_events()
        root.after(120, root.quit)
        root.mainloop()
        self.assertEqual(panel.event_trace[-1]["kind"], "complete")
        self.provider.reject = True
        panel.play_attack_events()
        self.assertIn("refused", panel.info.get())
        self.assertEqual(panel.event_trace, [])
        self.provider.reject = False
        panel.play_attack_events()
        panel.refresh_roster(None, {}, bindings)
        root.after(80, root.quit)
        root.mainloop()
        self.assertEqual(panel.event_trace, [])
        self.assertIsNone(panel._pending)
        self.assertIsNone(panel.plan)

    def test_late_and_duplicate_callbacks_cannot_advance_another_run(self):
        # Deliberately deliver callbacks out of order even after cancellation.
        from functools import partial
        from unittest.mock import Mock
        panel = DesktopPreview.__new__(DesktopPreview)
        panel.assets, panel.preview_ms, panel.tw10_tick_ms = self.assets, 50, 1
        panel._event_cursor = panel._event_plan = panel._pending = None
        panel.displayed = 0
        panel.event_trace = []
        panel.root, panel.canvas, panel.info, panel.sequence_text = (Mock() for _ in range(4))
        panel.item = 0
        panel._decode = Mock(return_value="photo")
        panel.info.get.return_value = ""
        panel.root.after.side_effect = lambda ms, fn, *args: partial(fn, *args)
        supplied = self.plan(0)
        panel.load(supplied)
        panel.play()
        old_loop = panel._pending
        panel.play_attack_events()
        old_event = panel._pending
        panel.pause()
        self.assertEqual(len(panel.event_trace), 1)
        panel.load(self.plan(2))
        panel.play_attack_events()
        first = panel._pending
        old_loop()
        old_event()
        self.assertIs(panel._pending, first)
        self.assertEqual(len(panel.event_trace), 1)
        first()
        last = panel._pending
        first()
        self.assertIs(panel._pending, last)
        self.assertEqual(len(panel.event_trace), 2)
        last()
        last()
        self.assertEqual([e["kind"] for e in panel.event_trace], ["frame", "frame", "complete"])
        panel.load(supplied)
        panel.play_attack_events()
        supplied["roster"].update(self.plan(2)["roster"])
        self.assertEqual(panel.plan["roster"]["slot"], 0)
        panel._pending()
        # A valid second binding must not relabel a running first-slot trace.
        panel.plan["roster"].update(self.plan(2)["roster"])
        panel._pending()
        self.assertIsNone(panel._pending)
        self.assertIsNone(panel.plan)
        self.assertEqual(panel.event_trace, [])
        self.assertIn("source changed", panel.info.set.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
