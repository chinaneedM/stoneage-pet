"""Owner-local PET desktop launcher; no original resources embedded or downloaded."""
from __future__ import annotations
import argparse
import json
import os
import tempfile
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

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data",type=Path)
    parser.add_argument("--selftest",type=Path)
    parser.add_argument("--practice-saves",type=Path)
    a=parser.parse_args()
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
            a.selftest.write_text(json.dumps({"tk":True,"pillow":True,
                "relation_receipt_verified":True,"practice_disk_restart_verified":practice_ok,
                "private_assets_loaded":False}),encoding="utf-8")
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
