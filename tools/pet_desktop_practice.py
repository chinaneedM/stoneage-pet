"""Isolated source-backed PET practice session. No map/capture or native UI claim."""
from __future__ import annotations
from dataclasses import replace
import json
from pathlib import Path
from types import SimpleNamespace
from tkinter import ttk
import tkinter as tk

from pet_module_runtime import PetModuleRuntime
from stoneage_pet_roster_session import ControlledRosterSession, BINDINGS
from tools.stoneage_singleplayer_domain import PetSlot
from tools.stoneage_local_filesystem_persistence import LocalFilesystemPersistenceStore
from tools.stoneage_singleplayer_persistence import encode_persistent_state

SAVE_KEY="stoneage-pet-practice-r1"

class PracticeRoster:
    """Use the existing bounded birth/EXP implementation and actual disk store."""
    def __init__(self, inputs, store):
        self.session=ControlledRosterSession(inputs,store)
        self.store=store
        if store.load(SAVE_KEY) is not None:
            self.session.restore(SAVE_KEY)
        else:
            self.session.save(SAVE_KEY)

    @classmethod
    def open(cls, path, save_dir):
        return cls(json.loads(Path(path).read_bytes()),LocalFilesystemPersistenceStore(Path(save_dir)))

    def snapshot(self):
        return PetModuleRuntime.snapshot(SimpleNamespace(player_state=self.session.player))

    def actor(self,slot):
        return self.session.player.pets[PetSlot(slot)]

    def commit(self, operation):
        before=self.session.player
        try:
            result=operation()
            self.snapshot()
            self.session.save(SAVE_KEY)
        except BaseException:
            self.session.player=before
            raise
        return result

    def add(self, tid):
        if type(tid) is not int or tid not in BINDINGS:
            raise ValueError("unsupported practice template")
        slot=next((i for i in range(5) if PetSlot(i) not in self.session.player.pets),None)
        if slot is None:
            raise ValueError("宠物栏已满（五格）")
        self.commit(lambda:self.session.add(slot,tid,"昆伊" if tid==113 else "100451"))
        return slot

    def remove(self,slot):
        self.commit(lambda:self.session.remove(slot))

    def select(self,slot):
        # Practice-only selection: no battle or unknown native flag inference.
        key=None if slot is None else PetSlot(slot)
        if key is not None and key not in self.session.player.pets:
            raise ValueError("not owned")
        self.commit(lambda:setattr(self.session,"player",replace(self.session.player,default_pet_slot=key)))

    def award_one(self,slot):
        return self.commit(lambda:self.session.award_one(slot))

    def reload(self):
        before=self.session.player
        try:
            self.session.restore(SAVE_KEY)
            self.snapshot()
        except BaseException:
            self.session.player=before
            raise

    def visual_binding(self,slot):
        return dict(BINDINGS[self.actor(slot).template_id.value])

class PracticePanel:
    """All mutations go through the practice service, not through the widgets."""
    def __init__(self,parent,controller,open_visual):
        self.controller,self.open_visual=controller,open_visual
        self.status=tk.StringVar(value="试养模式 · 使用已恢复的 2.5 版参考模板；独立自动存档")
        self.detail=tk.StringVar(value="请选择持有宠物")
        parent.columnconfigure(0,weight=1);parent.rowconfigure(2,weight=1)
        ttk.Label(parent,textvariable=self.status,wraplength=900).grid(row=0,column=0,sticky="w",pady=4)
        buttons=ttk.Frame(parent);buttons.grid(row=1,column=0,sticky="w",pady=4)
        self.template=tk.StringVar(value="昆伊 · 113")
        ttk.Combobox(buttons,textvariable=self.template,values=("昆伊 · 113","图号100451 · 718"),state="readonly",width=19).pack(side="left")
        for label,command in (("测试加入",self.add),("测试移除",self.remove),("设为默认",self.select),("取消默认",self.clear),("+1 测试经验",self.award),("查看模型",self.visual),("重新读档",self.load)):
            ttk.Button(buttons,text=label,command=command).pack(side="left",padx=2)
        self.table=ttk.Treeview(parent,columns=("slot","name","level","hp","atk","def","quick","default"),show="headings",selectmode="browse",height=5)
        for col,title,width in (("slot","栏位",46),("name","宠物",130),("level","等级",54),("hp","体力",90),("atk","攻击",70),("def","防御",70),("quick","敏捷",70),("default","默认",58)):
            self.table.heading(col,text=title);self.table.column(col,width=width)
        self.table.grid(row=2,column=0,sticky="nsew",pady=8)
        self.table.bind("<<TreeviewSelect>>",lambda _:self.show_detail())
        ttk.Label(parent,textvariable=self.detail,wraplength=900).grid(row=3,column=0,sticky="w",pady=8)
        ttk.Label(parent,text="试养加入不是原版捕捉。昆伊仅支持已核验的 1→2 级测试经验过程。测试存档不属于正式地图会话；每次成功操作自动保存。",wraplength=900).grid(row=4,column=0,sticky="w")
        self.refresh()

    def slot(self):
        selected=self.table.selection()
        if not selected:raise ValueError("请选择宠物")
        return int(selected[0])

    def refresh(self,selected=None):
        for item in self.table.get_children():self.table.delete(item)
        for p in self.controller.snapshot().pets:
            s=self.controller.actor(p.slot).state
            self.table.insert("","end",iid=str(p.slot),values=(p.slot+1,p.name,p.level,
                str(s.get("hp","—"))+"/"+str(s.get("max_hp","—")),s.get("attack","—"),
                s.get("defense","—"),s.get("quick","—"),"是" if p.is_default else "否"))
        if selected is not None and self.table.exists(str(selected)):
            self.table.selection_set(str(selected));self.table.focus(str(selected))
        self.show_detail()

    def show_detail(self):
        if not self.table.selection():
            self.detail.set("请选择持有宠物");return
        a=self.controller.actor(self.slot());s=a.state
        self.detail.set(f"模板 {a.template_id.value} | 图号 {s['graphic_id']} | 经验 {s['exp']}/{s['max_exp']} | 地水火风 {s['earth']}/{s['water']}/{s['fire']}/{s['wind']} | 技能编号 "+",".join(str(x.template_id) for x in a.skills))

    def execute(self,fn,success,selected=None):
        try:
            result=fn()
            self.refresh(selected)
            self.status.set(success)
            return result
        except (ValueError,KeyError,OSError,TypeError) as exc:
            self.status.set("操作未完成："+str(exc))
            return None

    def add(self):
        tid=113 if self.template.get()=="昆伊 · 113" else 718
        slot=self.execute(lambda:self.controller.add(tid),"测试加入并保存")
        if slot is not None:self.refresh(slot)
    def remove(self):
        self.execute(lambda:self.controller.remove(self.slot()),"测试移除并保存")
    def select(self):
        try:slot=self.slot()
        except ValueError as exc:self.status.set(str(exc));return
        self.execute(lambda:self.controller.select(slot),"默认选择已保存",slot)
    def clear(self):
        self.execute(lambda:self.controller.select(None),"已取消默认并保存")
    def award(self):
        try:slot=self.slot()
        except ValueError as exc:self.status.set(str(exc));return
        self.execute(lambda:self.controller.award_one(slot),"测试经验已结算并保存",slot)
    def visual(self):
        try:
            slot=self.slot()
            binding=self.controller.visual_binding(slot)
            self.open_visual(binding,self.controller.actor(slot).state["graphic_id"])
        except (ValueError,KeyError) as exc:self.status.set(str(exc))
    def load(self):
        self.execute(self.controller.reload,"已从磁盘重新读取")
