"""Tk display adapter for an explicitly selected modern pet preview.

The playback object owns frame decode and the clock policy. The window does
not select a source, infer native timings, or write images to disk.
"""
import base64
import tkinter as tk


class FramebufferWindow:
    def __init__(self,root,playback,*,background="#243648"):
        self.root=root
        self.playback=playback
        self.pending=None
        self.photo=None
        self.closed=False
        self.displayed=0
        self.last_index=None
        self.error=None
        policy=playback.policy
        root.title("StoneAge PET - modern source preview")
        self.canvas=tk.Canvas(root,width=policy.width,height=policy.height,
            bg=background,highlightthickness=0,borderwidth=0)
        self.canvas.pack()
        self.item=self.canvas.create_image(0,0,anchor="nw")
        self.info=tk.StringVar(root,value="Explicit source preview")
        tk.Label(root,textvariable=self.info).pack()
        tk.Label(root,text="Modern preview; original palette and timing unverified").pack()
        controls=tk.Frame(root)
        controls.pack()
        for title,command in (("Previous",lambda:self.step(-1)),("Play",self.play),
                              ("Pause",self.pause),("Next",lambda:self.step(1))):
            tk.Button(controls,text=title,command=command).pack(side="left")
        root.protocol("WM_DELETE_WINDOW",self.close)

    def show(self,view):
        if self.closed:
            raise ValueError("preview window closed")
        photo=tk.PhotoImage(master=self.root,data=base64.b64encode(view["png"]))
        policy=self.playback.policy
        if (photo.width(),photo.height())!=(policy.width,policy.height):
            raise ValueError("preview PNG geometry mismatch")
        self.canvas.itemconfigure(self.item,image=photo)
        self.photo=photo
        self.last_index=view["index"]
        self.displayed+=1
        interval=self.playback.interval_ms
        timing=view.get("timing",{})
        clock=f"modern {interval} ms"
        if timing.get("mode")=="TW10_R101_COUNTDOWN_USER_TICK_PREVIEW":
            clock=(f"TW1.0 R101 {timing['source_frame_ticks']} ticks/frame"
                   f" × chosen {timing['user_tick_ms']} ms/tick = {interval} ms (preview)")
        self.info.set(f"Frame {self.last_index+1} / {len(self.playback.plan.frames)}"
                      f" | {view['event']['grade']} | {clock}")

    def load(self):
        self.pause()
        self.show(self.playback.current())

    def _schedule(self):
        if self.pending is None and not self.closed and self.playback.playing:
            self.pending=self.root.after(self.playback.interval_ms,self._tick)

    def play(self):
        if self.closed or self.pending is not None:
            return
        try:
            self.show(self.playback.play())
            self._schedule()
        except Exception as exc:
            self._fail(exc)

    def _tick(self):
        self.pending=None
        if self.closed or not self.playback.playing:
            return
        try:
            for view in self.playback.advance(self.playback.interval_ms):
                self.show(view)
            self._schedule()
        except Exception as exc:
            self._fail(exc)

    def _fail(self,exc):
        self.pause()
        self.error=exc
        self.photo=None
        self.canvas.itemconfigure(self.item,image="")
        self.info.set("Preview stopped: stale or invalid resource")

    def pause(self):
        self.playback.pause()
        if self.pending is not None:
            self.root.after_cancel(self.pending)
            self.pending=None

    def step(self,delta):
        self.pause()
        try:
            self.show(self.playback.step(delta))
        except Exception as exc:
            self._fail(exc)

    def close(self):
        if not self.closed:
            self.pause()
            self.closed=True
            self.root.destroy()
