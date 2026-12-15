"""Read-only, explicitly selected original partial positions; no playback clock."""
from pet_partial_frame_audit import TARGETS, partial_plan, read_position, VALID, MISSING, GEOMETRY
from pet_visual_catalog_boundary import require


def targets(catalog):
    out={}
    for gid in TARGETS:
        ref=catalog.hf74[gid]
        h=ref['spr_sha256']
        require(h not in out and ref['graphic'] in catalog.records[h]['graphics'] and
                not catalog.records[h]['options'],'partial target binding')
        out[h]=gid
    return out


class PartialWindow:
    def __init__(self,root,catalog,plan):
        import tkinter as tk
        from tkinter import ttk
        self.root,self.catalog,self.plan=root,catalog,plan
        self.row=plan[0]
        require(self.row['playable'] is False,'partial inspection only')
        self.index=0;self.photo=None
        self.status=tk.StringVar()
        root.title(f"图{self.row['graphic']} · 残缺源帧（不可播放）")
        ttk.Label(root,text=f"TW85 HF74 #{self.row['group']} | 原动作 {self.row['action']} | 方向 {self.row['direction']} | duration {self.row['duration_raw']}").pack()
        ttk.Label(root,text='仅逐位置查阅；不补帧、不跳帧、不解释缺失位置为透明。灰度非原版渲染。').pack()
        self.canvas=tk.Canvas(root,width=420,height=340,bg='#243648',highlightthickness=0)
        self.canvas.pack()
        self.choice=ttk.Combobox(root,state='readonly',width=50,values=[
            f"{i+1} | {f['status']} | 位图 {f['source_fields'][0]}" for i,f in enumerate(self.row['frames'])])
        self.choice.pack()
        self.choice.bind('<<ComboboxSelected>>',lambda _:self.show(self.choice.current()))
        controls=ttk.Frame(root);controls.pack()
        ttk.Button(controls,text='上一位置',command=lambda:self.show(max(0,self.index-1))).pack(side='left')
        ttk.Button(controls,text='下一位置',command=lambda:self.show(min(len(self.row['frames'])-1,self.index+1))).pack(side='left')
        ttk.Label(root,textvariable=self.status,wraplength=420).pack()
        self.show(0)

    def show(self,index):
        from PIL import Image, ImageTk
        require(type(index) is int and 0<=index<len(self.row['frames']),'partial frame position')
        self.canvas.delete('all');self.photo=None
        self.index=index;self.choice.current(index)
        f=self.row['frames'][index]
        prefix=f"{index+1}/{len(self.row['frames'])} | 原帧字段 {f['source_fields']}"
        try:
            im=read_position(self.catalog,self.plan,index)
            if im is not None:
                im.thumbnail((420,340),Image.Resampling.NEAREST)
                self.photo=ImageTk.PhotoImage(im,master=self.root)
                self.canvas.create_image(210,170,image=self.photo)
                self.status.set(prefix+' | 已验证独立灰度帧')
            elif f['status']==MISSING:
                self.status.set(prefix+' | 原位图编号缺失；不推定透明或跳帧')
            elif f['status']==GEOMETRY:
                self.status.set(prefix+f" | 非正几何 {f['geometry']}；没有像素")
        except Exception as e:
            self.canvas.delete('all');self.photo=None
            self.status.set(prefix+' | 读取或校验失败：'+str(e))
            raise
