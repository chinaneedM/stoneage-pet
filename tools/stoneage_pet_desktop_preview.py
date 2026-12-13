"""Native Tk preview of explicitly selected private source sequences.

Modern preview timing and centered display are not original game semantics.
Run with Python 3.12+ and Tk, using the owner's verified R123 ZIP locally.
"""
import argparse
import base64
import tkinter as tk

from stoneage_pet_private_assets import R123Assets
from stoneage_pet_late_motion_assets import LateMotionAssets


class DesktopPreview:
    def __init__(self, root, assets, *, preview_ms=160, zoom=2):
        if type(preview_ms) is not int or not 40 <= preview_ms <= 2000:
            raise ValueError("preview interval must be 40..2000 ms")
        if type(zoom) is not int or not 1 <= zoom <= 4:
            raise ValueError("preview zoom must be 1..4")
        self.root, self.assets = root, assets
        self.preview_ms, self.zoom = preview_ms, zoom
        self.plan = None
        self.index = 0
        self.displayed = 0
        self._pending = None
        self._photo = None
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
        self.info.set(
            f"{plan['source']} / {plan['source_id']} / graphic {plan['graphic']} "
            f"| action {plan['action']} direction {plan['direction']} "
            f"| frame {index+1}/{len(plan['paths'])} | raw duration {plan['duration_raw']} "
            f"| preview {self.preview_ms} ms | {plan['scope']}")

    def load(self, plan):
        photo = self._decode(plan, 0)
        self.pause()
        self._show(plan, 0, photo)
        self.sequence_text.set(str(plan["sequence_index"]))

    def select_sequence(self):
        if self.plan is None:
            return
        try:
            index = int(self.sequence_text.get())
            args = {k: self.plan[k] for k in ("source", "source_id", "graphic", "spr_sha256")}
            self.load(self.assets.sequence(**args, sequence_index=index))
        except (ValueError, KeyError, OSError, tk.TclError) as exc:
            self.pause()
            self.info.set(f"Selection refused: {exc}")

    def step(self, delta):
        self.pause()
        self._advance(delta)

    def _advance(self, delta):
        if self.plan is not None:
            i = (self.index + delta) % len(self.plan["paths"])
            self._show(self.plan, i, self._decode(self.plan, i))

    def play(self):
        if self.plan is not None and self._pending is None:
            self._pending = self.root.after(self.preview_ms, self._tick)

    def _tick(self):
        self._pending = None
        try:
            self._advance(1)
        except (ValueError, KeyError, OSError, tk.TclError) as exc:
            self.info.set(f"Playback stopped: {exc}")
            return
        self.play()

    def pause(self):
        if self._pending is not None:
            self.root.after_cancel(self._pending)
            self._pending = None

    def close(self):
        self.pause()
        self.root.destroy()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive")
    parser.add_argument("--source", choices=("tw10", "tw85_grid", "hf74"), required=True)
    parser.add_argument("--source-id", required=True)
    parser.add_argument("--graphic", type=int, required=True)
    parser.add_argument("--spr-sha256", required=True)
    parser.add_argument("--sequence-index", type=int, default=0)
    parser.add_argument("--preview-ms", type=int, default=160)
    parser.add_argument("--zoom", type=int, default=2)
    parser.add_argument("--allow-bounded", action="store_true", help="Permit explicitly bounded hf74 sequences only")
    args = parser.parse_args()
    if args.allow_bounded and args.source != "hf74":
        parser.error("--allow-bounded applies only to hf74")
    provider = (LateMotionAssets(args.archive, allow_bounded=args.allow_bounded)
                if args.source == "hf74" else R123Assets(args.archive))
    with provider as assets:
        plan = assets.sequence(source=args.source, source_id=args.source_id,
                               graphic=args.graphic, spr_sha256=args.spr_sha256,
                               sequence_index=args.sequence_index)
        root = tk.Tk()
        preview = DesktopPreview(root, assets, preview_ms=args.preview_ms, zoom=args.zoom)
        preview.load(plan)
        root.mainloop()


if __name__ == "__main__":
    main()
