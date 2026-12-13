"""Owner-local native roster acceptance. No private pixels written or uploaded.

Requires the public preview bundle, its pinned private R123/R5/R10 ZIPs,
Python Tk and Pillow; on Linux a real or Xvfb display. Temporary saves only.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import tempfile
import tkinter as tk

from PIL import Image, ImageGrab, ImageChops
from stoneage_pet_roster_session import ControlledRosterSession, make_window
from stoneage_pet_private_assets import R123Assets
from stoneage_pet_late_motion_assets import LateMotionAssets
from stoneage_pet_preview_timing import tw10_countdown
from tools.stoneage_local_filesystem_persistence import LocalFilesystemPersistenceStore
from tools.stoneage_singleplayer_domain import PetSlot
from tools.stoneage_singleplayer_persistence import encode_persistent_state


def verify_bundle(root):
    manifest=json.loads((root/"bundle-manifest.json").read_bytes())
    if manifest["scope"]!="PUBLIC_CODE_AND_TWO_GRAPHIC_METADATA_ONLY":
        raise ValueError("unexpected bundle scope")
    paths=set()
    for row in manifest["files"]:
        rel=Path(row["path"])
        if rel.is_absolute() or ".." in rel.parts or rel in paths:
            raise ValueError("unsafe or repeated bundle path")
        paths.add(rel)
        file=root/rel
        if file.is_symlink() or not file.resolve().is_relative_to(root.resolve()):
            raise ValueError("unsafe bundle member")
        raw=file.read_bytes()
        if (len(raw)!=row["bytes"] or hashlib.sha256(raw).hexdigest()!=row["sha256"]
                or hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()!=row["git_blob_sha"]):
            raise ValueError("bundle fingerprint mismatch")
    return manifest


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def run(root_dir, r123, splits, *, tw10_tick_ms=None):
    manifest=verify_bundle(root_dir)
    root=tk.Tk()
    root.geometry("+10+10")
    try:
        with tempfile.TemporaryDirectory(prefix="stoneage-roster-actual-") as tmp, R123Assets(r123) as early, LateMotionAssets(splits,color_preview=True) as late:
            session=ControlledRosterSession(json.loads((root_dir/"roster-preview-input.json").read_bytes()),
                                            LocalFilesystemPersistenceStore(Path(tmp)))
            panel=make_window(root,session,{"tw10":early,"hf74":late},preview_ms=50,zoom=1,tw10_tick_ms=tw10_tick_ms)
            root.update()
            controls={str(w.cget("text")):w for f in root.winfo_children() if isinstance(f,tk.Frame)
                      for w in f.winfo_children() if isinstance(w,tk.Button)}
            shots=[]
            def compare(label):
                root.update()
                x,y=panel.canvas.winfo_rootx(),panel.canvas.winfo_rooty()
                shot=ImageGrab.grab(bbox=(x,y,x+640,y+480)).convert("RGB")
                source=Image.open(io.BytesIO(panel.assets.read_frame(panel.plan,panel.index))).convert("RGBA")
                expected=Image.new("RGBA",(640,480),"#243648")
                expected.alpha_composite(source,(320-source.width//2,240-source.height//2))
                require(ImageChops.difference(shot,expected.convert("RGB")).getbbox() is None,
                        "framebuffer mismatch: "+label)
                rec={"label":label,"slot":panel.plan["roster"]["slot"],"level":panel.plan["roster"]["level"],
                     "source":panel.plan["source"],"sequence":panel.plan["sequence_index"],"index":panel.index,
                     "screen_sha256":hashlib.sha256(shot.tobytes()).hexdigest()}
                shots.append(rec)
                return rec["screen_sha256"]
            def choose(slot):
                i=[r["slot"] for r in panel.assets.roster()].index(slot)
                panel.roster_panel.winfo_children()[i].invoke()
                require(panel.plan["roster"]["slot"]==slot,"slot selection")
            def click(text):
                controls[text].invoke()
                root.update()
                require("refused" not in panel.info.get().lower(),panel.info.get())
            initial=encode_persistent_state(session.player)
            choose(0);a=compare("owned-first");old_plan=panel.plan
            tw10_timing=dict(panel.timing)
            expected=tw10_countdown(panel.plan["duration_raw"],len(panel.plan["paths"]))
            require(tw10_timing["source_frame_ticks"]==expected,"TW10 countdown mismatch")
            require(tw10_timing["interval_ms"]==(50 if tw10_tick_ms is None else expected*tw10_tick_ms),
                    "TW10 preview interval mismatch")
            early_ticks=None
            if tw10_tick_ms is not None:
                before=panel.displayed
                panel.play()
                root.after(panel.timing["interval_ms"]*2+50,root.quit);root.mainloop()
                panel.pause()
                early_ticks=panel.displayed-before
                require(early_ticks>0,"TW10 source-tick playback did not advance")
                compare("TW10-source-tick")
            choose(2);b=compare("owned-duplicate")
            require(a==b and panel.plan["roster"]["slot"]==2,"same resource distinct slot")
            choose(1);c=compare("owned-late-color")
            require(panel.timing["interval_ms"]==50 and panel.timing["source_frame_ticks"] is None,
                    "later carrier must retain independent fixed preview")
            require(c!=a,"late provider selection")
            panel.play();count=panel.displayed;root.after(280,root.quit);root.mainloop();panel.pause()
            ticks=panel.displayed-count
            require(ticks>0,"timer did not advance")
            compare("late-timed")
            panel.sequence_text.set("1");panel.select_sequence();compare("late-sequence-switch")
            choose(0);click("Save fixture")
            require(session.store.load("manual")==initial,"initial disk save")
            click("Controlled +1 EXP")
            require(session.player.pets[PetSlot(0)].state["exp"]==1,"first EXP")
            compare("first-exp")
            click("Controlled +1 EXP")
            grown=session.player.pets[PetSlot(0)]
            require((grown.state["level"],grown.state["exp"],grown.state["max_exp"])==(2,0,6),"level crossing")
            compare("grown")
            e=panel.last_presentation_event
            require(e["phase"]=="fixture_exp" and e["changes"][0]["after"]["level"]==2
                    and e["native_action_code"] is None,"level transition presentation")
            require(session.store.load("manual")==initial,"older save changed")
            try:
                panel.assets.read_frame(old_plan,0)
            except ValueError as exc:
                require("stale" in str(exc),"wrong stale error")
            else:
                raise AssertionError("stale plan accepted")
            click("Save fixture");grown_save=session.store.load("manual")
            choose(1);click("Remove selected")
            require(panel.plan is None and panel.canvas.itemcget(panel.item,"image")=="" and PetSlot(1) not in session.player.pets,
                    "removed slot not cleared")
            require(panel.last_presentation_event["changes"][0]["kind"]=="slot_removed","removal event missing")
            panel.select_slot(1)
            require(panel.plan is None,"removed slot accepted")
            click("Load fixture")
            require(encode_persistent_state(session.player)==grown_save and session.player.pets[PetSlot(0)]==grown,
                    "grown save restore")
            choose(1);compare("restored-helper")
            choose(0);compare("restored-grown")
            choose(2);compare("restored-duplicate")
            choose(1);click("Remove selected");click("Add helper")
            choose(1);compare("readded-helper")
            require(session.store.load("manual")==grown_save,"preview changed disk save")
            return {"schema":"stoneage.pet.actual-controlled-roster-native.r1",
                    "archive_commit":manifest["archive_commit"],"comparisons":len(shots),"exact_matches":len(shots),
                    "timer_ticks":ticks,"tw10_source_preview_timing":tw10_timing,"tw10_timer_ticks":early_ticks,
                    "presentation_transition_checked":True,"native_action_mapping_verified":False,
                    "same_model_distinct_slots":True,"birth_exp_growth_disk_restore":True,
                    "removed_slot_clear":True,"stale_refused":True,"save_unchanged_by_preview":True,
                    "source_graphics":[100297,100451],"original_timing_verified":False,
                    "original_palette_verified":False,"natural_capture_verified":False,"screens":shots}
    finally:
        root.destroy()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--r123",type=Path,required=True)
    p.add_argument("--splits",type=Path,required=True)
    p.add_argument("--output",type=Path)
    p.add_argument("--tw10-tick-ms",type=int)
    a=p.parse_args()
    result=run(Path(__file__).resolve().parents[1],a.r123,a.splits,tw10_tick_ms=a.tw10_tick_ms)
    raw=json.dumps(result,ensure_ascii=False,sort_keys=True,indent=2)+"\n"
    if a.output is not None:
        with a.output.open("x",encoding="utf-8") as f:
            f.write(raw)
    print("ACTUAL_ROSTER_NATIVE_PASS",json.dumps(result,ensure_ascii=False,sort_keys=True))


if __name__=="__main__":
    main()
