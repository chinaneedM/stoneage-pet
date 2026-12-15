"""First unified desktop host for the offline original-PC PET reference.

No original assets are embedded. Use the existing verified archive loaders.
The optional shared-runtime configuration connects real session/save commands.
This is a reference application, not the final game engine.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
import tkinter as tk
from tkinter import ttk

from PIL import Image, ImageTk
from pet_module_runtime import PetModuleRuntime
from pet_visual_catalog import Catalog
from pet_visual_catalog_display import DisplayCatalog, require_pc_carrier
from pet_visual_catalog_launch import preflight

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

def open_catalog(args):
    if (args.late_directory is None) != (args.hf74 is None):
        raise ValueError("完整目录须同时提供晚期分包目录与 HF74；不提供二者则打开基础目录。")
    if args.late_directory is None:
        if args.candidate_color or args.allow_bounded:
            raise ValueError("候选配色及受限动作须使用完整目录。")
        return Catalog(args.r123, args.baseline), "基础 PC 目录 · 未加载晚期扩展"
    report = preflight(args.r123, args.baseline, args.late_directory, args.hf74)
    if not report["ready_for_verified_load"]:
        missing = [k for k, v in report["inputs"].items()
                   if v not in ("LENGTH_ONLY", "IDENTITY_CHECKED") and k not in report["advisory_split_inputs"]]
        raise ValueError("完整目录资料未就绪：" + ", ".join(missing) +
                         "；可明确省略两个扩展参数启动基础目录。")
    return DisplayCatalog(args.r123, args.baseline, args.late_directory, args.hf74,
                          candidate_color=args.candidate_color, allow_bounded=args.allow_bounded), "完整 PC 目录"

def open_runtime(config_path):
    """Use the canonical recovered25 stack, never a parallel game/save model."""
    config_path = Path(config_path).resolve()
    cfg = json.loads(config_path.read_text(encoding="utf-8"))
    keys = {"governance", "bootstrap", "client_dat_dir", "npc_dir", "setup",
            "server_data_dir", "server_map_root", "mapset", "client_adrn", "save_root"}
    if set(cfg) != keys or any(not isinstance(v, str) or not v.strip() for v in cfg.values()):
        raise ValueError("运行时配置字段不完整")
    paths = {k: (config_path.parent / v).resolve() for k, v in cfg.items()}
    # Use separate checkout of existing shared runtime; never download on startup.
    # Shared evidence paths are resolved relative to the governance checkout.
    if not (paths["governance"] / "tools/stoneage_local_runtime_core.py").is_file():
        raise ValueError("缺少共享运行时仓库")
    sys.path.append(str(paths["governance"]))
    from tools.stoneage_recovered25_local_runtime_stack import Recovered25LocalRuntimeStack
    from tools.stoneage_recovered25_local_runtime_stack_smoke import _player_state
    from tools.stoneage_local_runtime_core import load_runtime_bootstrap_file
    from tools.stoneage_local_runtime_session_coordinator import LocalRuntimeSessionCoordinator
    from tools.stoneage_local_filesystem_persistence import LocalFilesystemPersistenceStore
    from tools.pet_application_facade import PetApplicationFacade
    profile = load_runtime_bootstrap_file(paths["bootstrap"])
    stack = Recovered25LocalRuntimeStack.from_verified_bundle(profile=profile,
        player_state_factory=_player_state, client_dat_dir=paths["client_dat_dir"],
        npc_dir=paths["npc_dir"], setup=paths["setup"], server_data_dir=paths["server_data_dir"],
        server_map_root=paths["server_map_root"], mapset_path=paths["mapset"],
        client_adrn_path=paths["client_adrn"])
    app = PetApplicationFacade(LocalRuntimeSessionCoordinator(stack=stack,
        persistence=LocalFilesystemPersistenceStore(paths["save_root"])))
    return PetModuleRuntime(app, templates=stack.enemybase_runtime.templates)

DIRECT_NAME_LANES=frozenset({"tw10","cn50","cn85","tw85_grid"})

def direct_option_name(option):
    # Later archive wrappers may carry inherited dossier labels rather than
    # a source-direct literal. Do not turn these into admitted display names.
    return option["name"] if option["source"] in DIRECT_NAME_LANES else ""

class PetDesktopWindow:
    def __init__(self, root, catalog, *, mode, runtime=None, practice=None):
        self.root, self.catalog, self.runtime = root, catalog, runtime
        self.session = None
        self.h = self.option = self.pending = self.photo = None
        self.index = 0
        self.visible = []
        self.records = {}
        # Use only the exact admitted option labels, not unchecked archive labels
        # from a mixed historical metadata row. Missing resources stay unlabelled.
        for h, r in catalog.records.items():
            options = r["options"]
            for o in options:
                require_pc_carrier(o)
            if options:
                self.records[h] = (tuple(sorted({direct_option_name(o) for o in options} - {""})),
                                   tuple(sorted({o["graphic"] for o in options})))
        root.title("石器时代 · 原版参考 · 宠物 R1")
        root.geometry("1080x680")
        root.minsize(860, 560)
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.columnconfigure(0, weight=1)
        root.rowconfigure(1, weight=1)
        ttk.Label(root, text="石器时代  /  宠物模块", font=("TkDefaultFont", 16, "bold")).grid(row=0,column=0,sticky="w",padx=14,pady=10)
        self.tabs = ttk.Notebook(root)
        self.tabs.grid(row=1,column=0,sticky="nsew",padx=10,pady=4)
        self.catalog_tab = ttk.Frame(self.tabs, padding=8)
        self.roster_tab = ttk.Frame(self.tabs, padding=12)
        self.tabs.add(self.catalog_tab,text="宠物图鉴")
        self.tabs.add(self.roster_tab,text="持有宠物 / 存档")
        self.tabs.bind("<<NotebookTabChanged>>", lambda e: self.stop())
        self.catalog_tab.columnconfigure(0,weight=1)
        self.catalog_tab.columnconfigure(1,weight=2)
        self.catalog_tab.rowconfigure(2,weight=1)
        self.query=tk.StringVar()
        ttk.Label(self.catalog_tab,text="名称 / 图号 / 资源指纹").grid(row=0,column=0,sticky="w")
        ttk.Entry(self.catalog_tab,textvariable=self.query).grid(row=1,column=0,sticky="ew",padx=(0,10))
        self.list=tk.Listbox(self.catalog_tab,exportselection=False,width=36)
        self.list.grid(row=2,column=0,rowspan=4,sticky="nsew",padx=(0,10),pady=4)
        self.list.bind("<<ListboxSelect>>",self.choose_row)
        self.detail=tk.StringVar(value="请选择 PC 宠物资源")
        ttk.Label(self.catalog_tab,textvariable=self.detail,wraplength=570).grid(row=0,column=1,sticky="w")
        self.options=ttk.Combobox(self.catalog_tab,state="readonly",width=55)
        self.options.grid(row=1,column=1,sticky="ew")
        self.options.bind("<<ComboboxSelected>>",lambda e:self.select_option(self.options.current()))
        self.canvas=tk.Canvas(self.catalog_tab,width=420,height=340,bg="#243648",highlightthickness=0)
        self.canvas.grid(row=2,column=1)
        controls=ttk.Frame(self.catalog_tab)
        controls.grid(row=3,column=1,pady=6)
        self.prev_button=ttk.Button(controls,text="上一帧",command=lambda:self.step(-1))
        self.play_button=ttk.Button(controls,text="播放 / 暂停",command=self.toggle)
        self.next_button=ttk.Button(controls,text="下一帧",command=lambda:self.step(1))
        for w in (self.prev_button,self.play_button,self.next_button):w.pack(side="left",padx=3)
        self.status=tk.StringVar()
        ttk.Label(self.catalog_tab,textvariable=self.status,wraplength=570).grid(row=4,column=1,sticky="w")
        ttk.Label(self.catalog_tab,text="现代 100ms 预览；非原版计时、配色或动作语义认证。",wraplength=570).grid(row=5,column=1,sticky="w")
        self.footer=tk.StringVar(value=f"{mode} | {len(self.records)} 组可预览资源；{len(catalog.records)-len(self.records)} 组暂未展示（非宠物总数）")
        ttk.Label(root,textvariable=self.footer,wraplength=950).grid(row=2,column=0,sticky="w",padx=14,pady=8)
        self.query.trace_add("write",lambda *_:self.refresh())
        self.make_roster()
        if practice is not None:
            from pet_desktop_practice import PracticePanel
            panel=ttk.Frame(self.tabs,padding=12)
            self.tabs.add(panel,text="宠物试养")
            self.practice_panel=PracticePanel(panel,practice,self.open_practice_visual)
        self.refresh()

    def stop(self):
        if self.pending is not None:
            self.root.after_cancel(self.pending)
            self.pending=None

    def clear_frame(self):
        self.stop()
        self.option=None; self.index=0; self.photo=None
        self.canvas.delete("all")
        self.options.set("")
        for w in (self.prev_button,self.play_button,self.next_button): w.configure(state="disabled")

    def refresh(self):
        self.clear_frame()
        self.h=None
        self.options["values"]=()
        self.detail.set("请选择 PC 宠物资源")
        q=self.query.get().strip().casefold()
        self.visible=[h for h,(names,graphics) in self.records.items()
                      if not q or q in h or any(q in n.casefold() for n in names)
                      or any(q==str(g) for g in graphics)]
        self.visible.sort(key=lambda h:(self.records[h][0],h))
        self.list.delete(0,"end")
        for h in self.visible:
            names,graphics=self.records[h]
            self.list.insert("end",(" / ".join(names) or "未命名")+" | "+",".join(map(str,graphics))+" | "+h[:8])
        self.status.set(f"{len(self.visible)} 组匹配资源")

    def choose_row(self,event=None):
        if self.list.curselection():
            self.select_resource(self.visible[self.list.curselection()[0]])

    def select_resource(self,h):
        if h not in self.records:raise ValueError("resource unavailable")
        self.clear_frame()
        self.h=h
        names,graphics=self.records[h]
        self.detail.set((" / ".join(names) or "未命名")+" | 图号 "+",".join(map(str,graphics)))
        self.options["values"]=[f"{o['source']} #{o['position']} | {direct_option_name(o) or '来源资源'} | 动作 {o['action']} 方向 {o['direction']} | {len(o['paths'])}帧 | {o['scope']}" for o in self.catalog.records[h]["options"]]
        self.status.set("请选择来源动作；不会自动换用其他版本资源")

    def select_option(self,index):
        self.clear_frame()
        if self.h is None or type(index) is not int or not 0<=index<len(self.catalog.records[self.h]["options"]):
            return
        self.option=index
        self.options.current(index)
        if self.draw():
            for w in (self.prev_button,self.play_button,self.next_button):w.configure(state="normal")

    def draw(self):
        try:
            o=self.catalog.records[self.h]["options"][self.option]
            require_pc_carrier(o)
            im=self.catalog.frame(self.h,self.option,self.index)
            im=im.copy();im.thumbnail((420,340),Image.Resampling.NEAREST)
            self.photo=ImageTk.PhotoImage(im,master=self.root)
            self.canvas.delete("all");self.canvas.create_image(210,170,image=self.photo)
            self.status.set(f"{o['source']} · {o['scope']} | {self.index+1}/{len(o['paths'])}帧 | 原始时长字段 {o['duration_raw']}")
            return True
        except (ValueError, OSError, KeyError, IndexError, tk.TclError) as exc:
            self.clear_frame()
            self.status.set("画面无法验证，已停止；请重新选择来源。"+type(exc).__name__)
            return False

    def step(self,delta):
        self.stop()
        if self.option is not None:
            self.advance(delta)

    def advance(self,delta):
        o=self.catalog.records[self.h]["options"][self.option]
        self.index=(self.index+delta)%len(o["paths"])
        return self.draw()

    def tick(self):
        self.pending=None
        if self.option is not None and self.advance(1):
            self.pending=self.root.after(100,self.tick)

    def toggle(self):
        if self.pending is not None:self.stop()
        elif self.option is not None:self.pending=self.root.after(100,self.tick)

    def open_practice_visual(self,binding,graphic):
        digest=binding["spr_sha256"]
        try:
            index=self.catalog.practice_option(binding,graphic)
        except (ValueError,KeyError,TypeError) as exc:
            raise ValueError("当前目录没有此精确来源动作，不换用其他模型或版本") from exc
        if digest not in self.records:
            raise ValueError("当前目录没有此精确来源画面，不换用其他模型")
        self.query.set(digest)
        self.select_resource(digest)
        self.select_option(index)
        if self.option!=index or self.photo is None:
            raise ValueError("精确来源画面校验失败，未展示替代画面")
        self.list.selection_set(self.visible.index(digest))
        self.list.see(self.visible.index(digest))
        self.tabs.select(self.catalog_tab)

    def make_roster(self):
        panel=self.roster_tab
        panel.columnconfigure(0,weight=1);panel.rowconfigure(2,weight=1)
        self.roster_status=tk.StringVar(value="尚未连接共享运行时；图鉴仍可使用。" if self.runtime is None else "请选择新建会话或读取已有存档。")
        ttk.Label(panel,textvariable=self.roster_status,wraplength=900).grid(row=0,column=0,sticky="w",pady=8)
        controls=ttk.Frame(panel);controls.grid(row=1,column=0,sticky="w")
        self.home=tk.StringVar(value="1");self.key=tk.StringVar(value="pet-reference")
        ttk.Label(controls,text="出生地序号").pack(side="left")
        ttk.Combobox(controls,textvariable=self.home,values=("1","2","3","4"),state="readonly",width=3).pack(side="left",padx=4)
        ttk.Label(controls,text="存档名").pack(side="left")
        ttk.Entry(controls,textvariable=self.key,width=20).pack(side="left",padx=4)
        for label,cmd in (("新建会话",self.new_session),("读取存档",self.load_session),("保存会话",self.save_session)):
            ttk.Button(controls,text=label,command=cmd,state="normal" if self.runtime else "disabled").pack(side="left",padx=3)
        self.roster=ttk.Treeview(panel,columns=("slot","name","level","template","variant","graphic","default"),show="headings")
        for col,title,width in (("slot","栏位",50),("name","宠物",160),("level","等级",60),("template","模板",85),("variant","变体",85),("graphic","图号",85),("default","默认出战",90)):
            self.roster.heading(col,text=title);self.roster.column(col,width=width)
        self.roster.grid(row=2,column=0,sticky="nsew",pady=12)
        ttk.Label(panel,text="持有栏读取真实会话；捕捉、升级及出战界面待接入。图鉴选中不等于获得宠物。",wraplength=900).grid(row=3,column=0,sticky="w")

    def show_session(self,candidate):
        snap=self.runtime.snapshot(candidate)
        self.session=candidate
        for item in self.roster.get_children():self.roster.delete(item)
        for p in snap.pets:
            self.roster.insert("","end",values=(p.slot+1,p.name,p.level if p.level is not None else "—",p.template_id,p.variant_id,p.graphic_id if p.graphic_id is not None else "—","是" if p.is_default else "否"))
        self.roster_status.set(f"当前持有 {snap.pet_count} 只宠物；会话已连接")

    def new_session(self):
        if self.runtime is None:return
        try:self.show_session(self.runtime.application.new_game(int(self.home.get())))
        except (ValueError, OSError, KeyError, TypeError) as exc:self.roster_status.set("新建失败："+type(exc).__name__)

    def load_session(self):
        if self.runtime is None:return
        try:self.show_session(self.runtime.load(self.key.get()))
        except (ValueError, OSError, KeyError, TypeError) as exc:self.roster_status.set("读取失败："+type(exc).__name__)

    def save_session(self):
        if self.runtime is None or self.session is None:
            self.roster_status.set("没有可保存的会话");return
        try:
            self.runtime.save(self.key.get(),self.session)
            self.roster_status.set("共享存档服务已保存")
        except (ValueError, OSError, KeyError, TypeError) as exc:self.roster_status.set("保存失败："+type(exc).__name__)

    def close(self):
        self.stop();self.root.destroy()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--r123",type=Path,required=True)
    p.add_argument("--baseline",type=Path,required=True)
    p.add_argument("--late-directory",type=Path);p.add_argument("--hf74",type=Path)
    p.add_argument("--candidate-color",action="store_true");p.add_argument("--allow-bounded",action="store_true")
    p.add_argument("--runtime-config",type=Path)
    p.add_argument("--practice-inputs",type=Path)
    p.add_argument("--practice-saves",type=Path)
    a=p.parse_args()
    try:catalog,mode=open_catalog(a)
    except (OSError,ValueError,KeyError,TypeError) as exc:
        print("PET 启动失败："+str(exc),file=sys.stderr);return 2
    try:
        runtime=None;runtime_error=None
        if a.runtime_config:
            try:runtime=open_runtime(a.runtime_config)
            except (OSError,ValueError,KeyError,TypeError,ImportError) as exc:
                runtime_error="共享运行时未能启动："+type(exc).__name__
        practice=None
        if a.practice_inputs is not None:
            if a.practice_saves is None:p.error("--practice-inputs requires --practice-saves")
            from pet_desktop_practice import PracticeRoster
            practice=PracticeRoster.open(a.practice_inputs,a.practice_saves)
        root=tk.Tk()
        w=PetDesktopWindow(root,catalog,mode=mode,runtime=runtime,practice=practice)
        if runtime_error:w.roster_status.set(runtime_error+"；图鉴仍可使用。")
        root.mainloop()
    finally:catalog.close()
    return 0

if __name__=="__main__":raise SystemExit(main())
