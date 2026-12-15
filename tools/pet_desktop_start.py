"""Owner-local PET desktop launcher; no original resources embedded or downloaded."""
from __future__ import annotations
import argparse
import json
import os
import tempfile
import time
from hashlib import sha256
from pathlib import Path
import sys
import tkinter as tk
from tkinter import filedialog, messagebox
from types import SimpleNamespace
from PIL import Image, ImageTk
from pet_desktop_module_host import PetDesktopWindow, open_catalog
from pet_visual_catalog_relation_query import read_receipt

ARCHIVE = "StoneAge-PET-R123-WAYI-Events.zip"

def app_root():
    return Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parents[1]

def launch_inputs(data, archive, full, split_dir=None):
    data, archive = Path(data), Path(archive)
    return SimpleNamespace(r123=archive, baseline=data/"baseline.json",
        hf74=data/"HF74.json" if full else None,
        late_directory=Path(split_dir) if full and split_dir else (data/"splits" if full else None),
        candidate_color=False, allow_bounded=False)

def default_practice_saves():
    # Keep the owner's trial state across replacement of the portable app.
    return Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "StoneAgePET" / "practice-r1"

def open_practice(data, save_dir, *, required=False):
    path = Path(data) / "roster-preview-input.json"
    if not path.is_file():
        if required:
            raise ValueError("缺少试养输入 data/roster-preview-input.json；请完整解压新版一体包。")
        return None
    from pet_desktop_practice import PracticeRoster
    return PracticeRoster.open(path, save_dir)

def frozen_practice_check(root, data):
    # Real bundled input + real Tk widgets + actual atomic disk save/reopen.
    # A temporary directory guarantees the owner's saves are never touched.
    from pet_desktop_practice import PracticePanel
    from tkinter import ttk
    with tempfile.TemporaryDirectory(prefix="pet-frozen-practice-") as d:
        practice = open_practice(data, d, required=True)
        frame = ttk.Frame(root)
        frame.pack()
        visual = []
        panel = PracticePanel(frame, practice, lambda binding,graphic: visual.append((binding,graphic)))
        root.update()
        assert practice.snapshot().pet_count == 3
        panel.table.selection_set("0")
        panel.award()
        panel.award()
        assert practice.actor(0).state["level"] == 2
        panel.visual()
        assert visual == [(practice.visual_binding(0),practice.actor(0).state["graphic_id"])]
        panel.select()
        panel.add()
        reopened = open_practice(data, d, required=True)
        assert reopened.actor(0).state["level"] == 2
        assert reopened.snapshot().default_slot == 0
        assert reopened.snapshot().pet_count == 4
        frame.destroy()
    return True

def practice_visual_check(root, data, catalog, *, full=False):
    """Exercise the same host widgets, qualified frame reader and disk store.

    The caller determines whether the supplied catalog is private or synthetic.
    No owner save, resource byte, screenshot or local path is exported.
    """
    top=tk.Toplevel(root)
    try:
        with tempfile.TemporaryDirectory(prefix="pet-local-acceptance-") as d:
            practice=open_practice(data,d,required=True)
            w=PetDesktopWindow(top,catalog,mode="离线自验",practice=practice)
            top.update()
            panel=w.practice_panel
            panel.table.selection_set("0")
            panel.award()
            panel.award()
            if practice.actor(0).state["level"]!=2:
                raise ValueError("practice growth check failed")
            rows=[]
            for slot in ((0,1,2) if full else (0,2)):
                w.tabs.select(panel.table.master)
                panel.table.selection_set(str(slot))
                panel.visual()
                top.update()
                binding=practice.visual_binding(slot)
                graphic=practice.actor(slot).state["graphic_id"]
                h=binding["spr_sha256"]
                option=catalog.practice_option(binding,graphic)
                if w.h!=h or w.option!=option or w.index!=0 or w.photo is None:
                    raise ValueError("exact owned-pet visual handoff failed")
                count=len(catalog.records[h]["options"][option]["paths"])
                def verify_frame():
                    expected=catalog.frame(h,option,w.index).convert("RGBA")
                    expected.thumbnail((420,340),Image.Resampling.NEAREST)
                    actual=ImageTk.getimage(w.photo).convert("RGBA")
                    if actual.size!=expected.size:
                        raise ValueError("Tk frame size mismatch")
                    # Transparent RGB is not observable; compare both composites
                    # and alpha independently rather than guessing Tk's hidden RGB.
                    for color in ("black","white"):
                        a=Image.alpha_composite(Image.new("RGBA",actual.size,color),actual)
                        b=Image.alpha_composite(Image.new("RGBA",expected.size,color),expected)
                        if a.tobytes()!=b.tobytes():
                            raise ValueError("Tk visible pixels mismatch")
                    if actual.getchannel("A").tobytes()!=expected.getchannel("A").tobytes():
                        raise ValueError("Tk frame alpha mismatch")
                    return sha256(expected.tobytes()).hexdigest()
                first=verify_frame()
                advanced=False
                if count>1:
                    w.toggle()
                    deadline=time.monotonic()+2
                    while w.index==0 and w.pending is not None and time.monotonic()<deadline:
                        top.update()
                        time.sleep(.003)
                    w.stop()
                    if w.index==0:
                        raise ValueError("animation timer did not advance")
                    verify_frame()
                    advanced=True
                rows.append(dict(slot=slot,graphic=graphic,binding=binding,frames=count,
                                 first_preview_rgba_sha256=first,timer_advanced=advanced))
            panel.table.selection_set("0")
            panel.select()
            reopened=open_practice(data,d,required=True)
            if reopened.actor(0).state["level"]!=2 or reopened.snapshot().default_slot!=0:
                raise ValueError("practice disk restart mismatch")
            w.stop()
            return rows
    finally:
        top.destroy()

def synthetic_host_check(root,data):
    # Separate from private acceptance: real widgets with only generated pixels.
    from pet_visual_catalog import Catalog,option_seal
    from stoneage_pet_roster_session import BINDINGS
    class SyntheticCatalog(Catalog):
        def __init__(self):
            self.records={}
            self._practice_tw10={}
            self._r123_admissions=set()
            for tid,b in BINDINGS.items():
                h=b["spr_sha256"]
                g=100297 if tid==113 else 100451
                o=dict(source="tw10" if tid==113 else "tw85_r8",
                       position=0,name="fixture",graphic=g,action=0,direction=0,
                       paths=("a","b"),scope="FULL_TW10_SEQUENCE" if tid==113 else "TW85_STRICT_GRAYSCALE_SEQUENCE",duration_raw=1)
                if tid==113:
                    seal=option_seal(h,o)
                    self._r123_admissions.add(seal)
                    self._practice_tw10[(b["source_id"],g,h,b["sequence_index"])]=seal
                else:
                    o["late_plan"]={**b,"graphic":g}
                self.records[h]=dict(options=[o])
        def frame(self,h,option,index):
            return Image.new("RGBA",(32,24),("red","blue")[index])
    rows=practice_visual_check(root,data,SyntheticCatalog(),full=True)
    return len(rows)==3 and all(r["timer_advanced"] for r in rows)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data",type=Path)
    parser.add_argument("--selftest",type=Path)
    parser.add_argument("--practice-saves",type=Path)
    parser.add_argument("--private-selftest",type=Path,help="Owner-local source-frame and temporary save acceptance receipt")
    parser.add_argument("--private-splits",type=Path,help="Optional explicit full PC split directory for private selftest")
    a=parser.parse_args()
    if a.selftest and a.private_selftest:
        parser.error("choose one selftest")
    if a.private_splits and not a.private_selftest:
        parser.error("--private-splits requires --private-selftest")
    data=(a.data or app_root()/"data").resolve()
    root=tk.Tk()
    root.withdraw()
    catalog=None
    try:
        if a.selftest:
            # Test the frozen executable, Tk, Pillow and the exact relation
            # receipt path. This is NOT private source playback acceptance.
            image=Image.new("RGBA",(16,16),"red")
            photo=ImageTk.PhotoImage(image,master=root)
            receipt=read_receipt()
            assert photo.width()==16 and receipt["original_renderer_verified"] is False
            practice_ok=frozen_practice_check(root,data)
            host_ok=synthetic_host_check(root,data)
            a.selftest.write_text(json.dumps({"tk":True,"pillow":True,
                "relation_receipt_verified":True,"practice_disk_restart_verified":practice_ok,
                "practice_host_synthetic_verified":host_ok,"private_assets_loaded":False}),encoding="utf-8")
            return 0
        if a.private_selftest:
            full=a.private_splits is not None
            catalog,mode=open_catalog(launch_inputs(data,data/ARCHIVE,full,a.private_splits))
            rows=practice_visual_check(root,data,catalog,full=full)
            a.private_selftest.write_text(json.dumps(dict(
                schema="stoneage.pet.owner-local-acceptance.r1",status="PASS",
                mode="FULL" if full else "BASE",private_assets_loaded=True,
                practice_disk_restart_verified=True,visuals=rows,
                original_renderer_verified=False,original_timing_verified=False,
                shared_world_verified=False),ensure_ascii=False,indent=2),encoding="utf-8")
            return 0
        if not (data/"baseline.json").is_file():
            messagebox.showerror("缺少目录","请保留 data 文件夹中的 baseline.json。",parent=root)
            return 2
        archive=data/ARCHIVE
        if not archive.is_file():
            selected=filedialog.askopenfilename(parent=root,title="选择已保存的原版 PC 宠物 R123 资源包",
                filetypes=[("ZIP 资源包","*.zip")])
            if not selected:return 0
            archive=Path(selected)
        full=False; splits=None
        if (data/"HF74.json").is_file():
            full=messagebox.askyesno("选择运行模式","是否加载完整晚期 PC 资源目录？\n选“否”进入基础目录；选“是”后选择原有分包所在文件夹。",parent=root)
            if full:
                if (data/"splits").is_dir():splits=data/"splits"
                else:
                    selected=filedialog.askdirectory(parent=root,title="选择已保存的晚期资源分包目录")
                    if not selected:return 0
                    splits=Path(selected)
        catalog,mode=open_catalog(launch_inputs(data,archive,full,splits))
        practice=open_practice(data,a.practice_saves or default_practice_saves(),
                               required=getattr(sys,"frozen",False))
        PetDesktopWindow(root,catalog,mode=mode,practice=practice)
        root.deiconify()
        root.mainloop()
        return 0
    except Exception as exc:
        if a.private_selftest:
            # No exception text: it may contain a private path.
            a.private_selftest.write_text(json.dumps(dict(
                schema="stoneage.pet.owner-local-acceptance.r1",status="FAIL",
                error_type=type(exc).__name__,acceptance_verified=False)),encoding="utf-8")
            return 2
        if a.selftest:
            a.selftest.write_text(json.dumps({"error":str(exc),"private_assets_loaded":False}),encoding="utf-8")
            return 2
        messagebox.showerror("石器时代 · 启动失败",str(exc),parent=root)
        return 2
    finally:
        if catalog is not None:catalog.close()
        try:root.destroy()
        except tk.TclError:pass

if __name__=="__main__":raise SystemExit(main())
