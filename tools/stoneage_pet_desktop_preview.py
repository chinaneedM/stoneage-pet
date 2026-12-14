"""Native Tk preview of explicitly selected private source sequences.

Modern preview timing and centered display are not original game semantics.
Run with Python 3.12+ and Tk, using the owner's verified R123 ZIP locally.
"""
import argparse
import base64
from copy import deepcopy
import tkinter as tk

from stoneage_pet_private_assets import R123Assets
from stoneage_pet_late_motion_assets import LateMotionAssets, SENTINEL_ONLY
from stoneage_pet_preview_timing import preview_timing, Tw10FrameEvents


class DesktopPreview:
    def __init__(self, root, assets, *, preview_ms=160, zoom=2, tw10_tick_ms=None):
        if type(preview_ms) is not int or not 40 <= preview_ms <= 2000:
            raise ValueError("preview interval must be 40..2000 ms")
        if type(zoom) is not int or not 1 <= zoom <= 4:
            raise ValueError("preview zoom must be 1..4")
        self.root, self.assets = root, assets
        self.preview_ms, self.zoom = preview_ms, zoom
        if tw10_tick_ms is not None and (type(tw10_tick_ms) is not int or not 1 <= tw10_tick_ms <= 250):
            raise ValueError("invalid user-selected TW10 preview tick")
        self.tw10_tick_ms = tw10_tick_ms
        self.timing = None
        self.plan = None
        self.index = 0
        self.displayed = 0
        self._pending = None
        self._photo = None
        self._event_cursor = None
        self._event_plan = None
        self.event_trace = []
        root.title("StoneAge PET - source preview")
        self.canvas = tk.Canvas(root, width=640, height=480, bg="#243648",
                                highlightthickness=0)
        self.canvas.pack()
        self.item = self.canvas.create_image(320, 240)
        self.info = tk.StringVar(value="No source selected")
        tk.Label(root, textvariable=self.info).pack()
        tk.Label(root, text="Modern centered preview; original timing/palette not certified").pack()
        controls = tk.Frame(root)
        controls.pack()
        for title, command in (("Previous", lambda: self.step(-1)),
                               ("Play", self.play), ("Pause", self.pause),
                               ("Attack events (once)", self.play_attack_events),
                               ("Next", lambda: self.step(1))):
            tk.Button(controls, text=title, command=command).pack(side="left")
        self.sequence_text = tk.StringVar(value="0")
        tk.Entry(controls, width=6, textvariable=self.sequence_text).pack(side="left")
        tk.Button(controls, text="Select sequence", command=self.select_sequence).pack(side="left")
        root.protocol("WM_DELETE_WINDOW", self.close)

    def _decode(self, plan, index):
        raw = self.assets.read_frame(plan, index)
        photo = tk.PhotoImage(master=self.root, data=base64.b64encode(raw))
        return photo.zoom(self.zoom, self.zoom) if self.zoom != 1 else photo

    def _show(self, plan, index, photo):
        self.canvas.itemconfigure(self.item, image=photo)
        self._photo = photo
        self.plan, self.index = plan, index
        self.displayed += 1
        self.timing = preview_timing(plan, fixed_ms=self.preview_ms, tw10_tick_ms=self.tw10_tick_ms)
        self.info.set(
            f"{plan['source']} / {plan['source_id']} / graphic {plan['graphic']} "
            f"| action {plan['action']} direction {plan['direction']} "
            f"| frame {index+1}/{len(plan['paths'])} | raw duration {plan['duration_raw']} "
            f"| preview {self.timing['interval_ms']} ms | {plan['scope']}")
        if self.timing["source_frame_ticks"] is not None:
            self.info.set(self.info.get() + f" | TW10 R101 {self.timing['source_frame_ticks']} ticks/frame"
                          + (f" at user tick {self.tw10_tick_ms} ms" if self.tw10_tick_ms is not None else " (fixed preview)"))
        if "roster" in plan:
            row = plan["roster"]
            self.info.set(f"Slot {row['slot']} / {row['name']} / Lv {row['level']} | " + self.info.get())

    def _select(self, plan, index):
        if "roster" in plan:
            return self.assets.reselect_sequence(plan, index)
        args = {k: plan[k] for k in ("source", "source_id", "graphic", "spr_sha256")}
        return self.assets.sequence(**args, sequence_index=index)

    def load(self, plan):
        # Selection owns its nested slot binding, even if the caller reuses a dictionary.
        plan = deepcopy(plan)
        if plan.get("scope") == SENTINEL_ONLY:
            # A real source header with no drawable frames. Check the binding
            # even though this path has no read_frame() to do that for us.
            if plan["paths"] or self._select(plan, plan["sequence_index"]) != plan:
                raise ValueError("invalid sentinel-only selection")
            self.clear()
            self.plan = plan
            self.sequence_text.set(str(plan["sequence_index"]))
            slot = f"Slot {plan['roster']['slot']} / " if "roster" in plan else ""
            self.info.set(
                f"{slot}{plan['source']} / {plan['source_id']} | action {plan['action']} "
                f"direction {plan['direction']} | {len(plan['source_fields'])} sentinel positions "
                f"| raw duration {plan['duration_raw']} | no drawable frames")
            return
        # Validate timing before replacing the active plan or framebuffer.
        preview_timing(plan, fixed_ms=self.preview_ms, tw10_tick_ms=self.tw10_tick_ms)
        photo = self._decode(plan, 0)
        self.pause()
        self.event_trace = []
        self._show(plan, 0, photo)
        self.sequence_text.set(str(plan["sequence_index"]))

    def select_sequence(self):
        if self.plan is None:
            return
        try:
            index = int(self.sequence_text.get())
            self.load(self._select(self.plan, index))
        except (ValueError, KeyError, OSError, tk.TclError) as exc:
            self.pause()
            self.sequence_text.set(str(self.plan["sequence_index"]))
            self.info.set(f"Selection refused: {exc}")

    def step(self, delta):
        self.pause()
        self._advance(delta)

    def _advance(self, delta):
        if self.plan is not None and self.timing is not None:
            i = (self.index + delta) % len(self.plan["paths"])
            self._show(self.plan, i, self._decode(self.plan, i))

    def play_attack_events(self):
        """Explicit source preview; never a battle command or damage operation."""
        if self._event_cursor is not None or self.plan is None:
            return
        # A refused new attempt cannot inherit a previous completion.
        self.event_trace = []
        try:
            if not hasattr(self.assets, "event_frames"):
                raise ValueError("no original-qualified event source")
            frames = self.assets.event_frames(self.plan)
            cursor = Tw10FrameEvents(frames, self.plan["duration_raw"])
            timing = preview_timing(self.plan, fixed_ms=self.preview_ms,
                                    tw10_tick_ms=self.tw10_tick_ms)
            if len(frames) != len(self.plan["paths"]):
                raise ValueError("event/display position mismatch")
        except (ValueError, KeyError, OSError, tk.TclError) as exc:
            self.pause()
            self.info.set(f"Event preview refused: {exc}")
            return
        self.pause()
        # The admission snapshot must never alias the mutable display plan.
        self._event_cursor, self._event_plan = cursor, deepcopy(self.plan)
        self.timing = timing
        self._event_tick()

    def _schedule(self, callback):
        # A cancelled or already consumed callback has no authority over a new timer.
        def dispatch():
            if self._pending != handle:
                return
            self._pending = None
            callback()

        handle = self.root.after(self.timing["interval_ms"], dispatch)
        self._pending = handle

    def _event_tick(self):
        cursor, plan = self._event_cursor, self._event_plan
        if cursor is None:
            return
        try:
            if self.plan != plan or self._select(plan, plan["sequence_index"]) != plan:
                raise ValueError("event preview source changed")
            event = cursor.advance()
            if event is None:
                raise ValueError("event preview already completed")
            if event["kind"] == "complete":
                self.event_trace.append(event)
                self._event_cursor = self._event_plan = None
                self.info.set(self.info.get() + f" | complete at source call {event['call']}")
                return
            i = event["index"]
            if event["draw"]:
                self._show(self.plan, i, self._decode(plan, i))
            else:
                self.canvas.itemconfigure(self.item, image="")
                self._photo = None
                self.index = i
                self.info.set(f"Source position {i+1}: no actor draw")
            self.event_trace.append(event)
            self.info.set(self.info.get() + f" | source call {event['call']}"
                          + f" | sound event {event['sound_id']} | marker {event['marker']}")
            self._schedule(self._event_tick)
        except (ValueError, KeyError, OSError, tk.TclError) as exc:
            self.clear()
            self.info.set(f"Event preview stopped: {exc}")

    def play(self):
        if self._event_cursor is not None:
            return
        if self.plan is not None and self.timing is not None and self._pending is None:
            self._schedule(self._tick)

    def _tick(self):
        try:
            self._advance(1)
        except (ValueError, KeyError, OSError, tk.TclError) as exc:
            self.info.set(f"Playback stopped: {exc}")
            return
        self.play()

    def pause(self):
        self._event_cursor = self._event_plan = None
        if self._pending is not None:
            handle, self._pending = self._pending, None
            self.root.after_cancel(handle)

    def clear(self):
        self.pause()
        self.event_trace = []
        self.canvas.itemconfigure(self.item, image="")
        self._photo = self.plan = None
        self.timing = None
        self.index = 0
        self.sequence_text.set("0")
        self.info.set("No source selected")

    def close(self):
        self.pause()
        self.root.destroy()


class RosterDesktopPreview(DesktopPreview):
    """Native roster panel driven by explicit per-slot provider selections.

    Caller supplies real RuntimeRosterAssets and a slot->source binding map.
    The bindings are UI choices, never persisted or guessed from a name.
    """
    def __init__(self, root, assets, bindings, **kwargs):
        super().__init__(root, assets, **kwargs)
        self.roster_panel = tk.Frame(root)
        self.roster_panel.pack()
        self._bindings = {slot: dict(value) for slot, value in bindings.items()}
        self._build_roster()

    def _build_roster(self):
        for child in self.roster_panel.winfo_children():
            child.destroy()
        for row in self.assets.roster():
            slot = row["slot"]
            mark = "*" if row["default"] else ""
            text = f"{mark} {slot}: {row['name']} Lv {row['level']}"
            tk.Button(self.roster_panel, text=text,
                      command=lambda s=slot: self.select_slot(s)).pack(side="left")

    def select_slot(self, slot):
        try:
            if slot not in self._bindings:
                raise ValueError("no explicit source bound to this pet slot")
            self.load(self.assets.sequence_for_slot(slot=slot, **self._bindings[slot]))
        except (ValueError, KeyError, OSError, tk.TclError) as exc:
            self.clear()
            self.info.set(f"Pet selection refused: {exc}")

    def refresh_roster(self, player, templates, bindings):
        choices = {slot: dict(value) for slot, value in bindings.items()}
        self.assets.replace_roster(player, templates)
        self.clear()
        self._bindings = choices
        self._build_roster()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive")
    parser.add_argument("--source", choices=("tw10", "tw85_grid", "hf74"), required=True)
    parser.add_argument("--source-id", required=True)
    parser.add_argument("--graphic", type=int, required=True)
    parser.add_argument("--spr-sha256", required=True)
    parser.add_argument("--sequence-index", type=int, default=0)
    parser.add_argument("--preview-ms", type=int, default=160)
    parser.add_argument("--tw10-tick-ms", type=int, help="Opt in to TW10 R101 ticks at an explicitly chosen modern tick duration; other carriers remain fixed")
    parser.add_argument("--zoom", type=int, default=2)
    parser.add_argument("--allow-bounded", action="store_true", help="Permit explicitly bounded hf74 sequences only")
    parser.add_argument("--color-preview", action="store_true", help="Use historical candidate palette, not original runtime color")
    args = parser.parse_args()
    if (args.allow_bounded or args.color_preview) and args.source != "hf74":
        parser.error("--allow-bounded and --color-preview apply only to hf74")
    provider = (LateMotionAssets(args.archive, allow_bounded=args.allow_bounded,
                                 color_preview=args.color_preview)
                if args.source == "hf74" else R123Assets(args.archive))
    with provider as assets:
        plan = assets.sequence(source=args.source, source_id=args.source_id,
                               graphic=args.graphic, spr_sha256=args.spr_sha256,
                               sequence_index=args.sequence_index)
        root = tk.Tk()
        preview = DesktopPreview(root, assets, preview_ms=args.preview_ms, zoom=args.zoom,
                                 tw10_tick_ms=args.tw10_tick_ms)
        preview.load(plan)
        root.mainloop()


if __name__ == "__main__":
    main()
