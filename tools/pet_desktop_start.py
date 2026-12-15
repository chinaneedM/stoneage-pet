"""Owner-local PET desktop launcher; no original resources embedded or downloaded."""
from __future__ import annotations
import argparse
import json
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

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data",type=Path)
    parser.add_argument("--selftest",type=Path)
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
            a.selftest.write_text(json.dumps({"tk":True,"pillow":True,
                "relation_receipt_verified":True,"private_assets_loaded":False}),encoding="utf-8")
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
        PetDesktopWindow(root,catalog,mode=mode)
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
