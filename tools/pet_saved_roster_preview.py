"""Read-only preview of owned pets from a reconstructed runtime save.

Requires the authenticated source and pinned atlas inputs. Local same-bundle
sequences are playable; compatible options require owner-supplied private packages.
No automatic source selection or writes to the selected save.
"""
import argparse
from pathlib import Path

from tools.pet_application_facade import PetApplicationFacade
from tools.pet_source_visual_bridge import load_atlas, visual_roster, motion_options
from tools.pet_same_bundle_sprites import SameBundleSprites
from tools.pet_same_bundle_roster_preview import SameBundleRosterPreview
from tools.pet_indexed_framebuffer_preview import PreviewPolicy, grayscale_table, FramebufferPlayback
from tools.stoneage_local_filesystem_persistence import LocalFilesystemPersistenceStore
from tools.stoneage_local_runtime_session_coordinator import LocalRuntimeSessionCoordinator
from tools.stoneage_singleplayer_persistence import encode_persistent_state


class ReadOnlySaveStore:
    def __init__(self,root):
        if not Path(root).is_dir():
            raise ValueError("existing save directory required")
        self._store=LocalFilesystemPersistenceStore(root)

    def load(self,key):
        return self._store.load(key)

    def save(self,key,payload):
        raise PermissionError("pet preview cannot write saves")


class SavedRosterPreview:
    def __init__(self,app,save_key,sprites,atlas,data,templates,motion_index,providers=None,*,tw10_tick_ms=None):
        if tw10_tick_ms is not None and (type(tw10_tick_ms) is not int or not 1<=tw10_tick_ms<=250):
            raise ValueError("invalid user-selected TW10 preview tick")
        self.tw10_tick_ms=tw10_tick_ms
        self.session=app.continue_game(save_key)
        self.snapshot=encode_persistent_state(self.session.player_state)
        self.rows={r["slot"]:r for r in visual_roster(atlas,data,self.session.player_state,templates)}
        self.reader=SameBundleRosterPreview(sprites,atlas,data,self.session.player_state,templates)
        self.motion_index=motion_index
        self.providers=dict(providers or {})
        self.compatible_assets=None
        if self.providers:
            from stoneage_pet_roster_preview_assets import RuntimeRosterAssets
            self.compatible_assets=RuntimeRosterAssets(data,source_version="recovered25",
                player=self.session.player_state,templates=templates,providers=self.providers)

    def slots(self):
        return tuple({"slot":slot,"default":row["default"],
            "template_id":row["reference"]["template_id"],
            "variant_id":row["reference"]["variant_id"],
            "graphic_id":row["reference"]["graphic_id"]}
            for slot,row in sorted(self.rows.items()))

    def options(self,slot):
        if type(slot) is not int or slot not in self.rows:
            raise ValueError("preview slot not owned")
        reference=self.rows[slot]["reference"]
        local=self.reader.sequence_options(slot)
        identity=(reference["template_id"],reference["variant_id"],reference["graphic_id"])
        compatible=motion_options(reference,self.motion_index) if identity in self.motion_index[0] else ()
        return {"local":local,"compatible_metadata":compatible,"selected":None}

    def playback(self,slot,choice,*,allow_bounded,policy):
        if type(choice) is not int:
            raise ValueError("explicit sequence choice required")
        local=self.options(slot)["local"]
        if not 0<=choice<len(local):
            raise ValueError("local sequence choice outside list")
        option=local[choice]
        plan=self.reader.sequence_for_slot(slot=slot,allow_bounded=allow_bounded,
            **{k:option[k] for k in ("record_index","segment_sha256","sequence_index")})
        if not plan.frames:
            raise ValueError("empty source sequence")
        self.assert_unchanged()
        return FramebufferPlayback(self.reader,plan,policy)

    def compatible_playback(self,slot,choice,*,policy):
        from tools.pet_compatible_playback import CompatiblePlayback
        options=self.options(slot)["compatible_metadata"]
        if type(choice) is not int or not 0<=choice<len(options):
            raise ValueError("explicit compatible choice outside list")
        option=options[choice]
        if self.compatible_assets is None or option["source"] not in self.providers:
            raise ValueError("owner-supplied compatible resource package required")
        self.assert_unchanged()
        return CompatiblePlayback(self.compatible_assets,slot=slot,option=option,policy=policy,
            tw10_tick_ms=self.tw10_tick_ms)

    def compatible_catalog(self,slot):
        from tools.pet_compatible_action_catalog import catalog_for_samples
        return catalog_for_samples(self.compatible_assets,slot,self.options(slot)["compatible_metadata"])

    def catalog_playback(self,slot,row,*,policy,allow_bounded=False):
        from tools.pet_compatible_action_catalog import playback_option
        from tools.pet_compatible_playback import CompatiblePlayback
        if row not in self.compatible_catalog(slot):
            raise ValueError("source catalog selection changed")
        option=playback_option(row,allow_bounded=allow_bounded)
        self.assert_unchanged()
        return CompatiblePlayback(self.compatible_assets,slot=slot,option=option,
            policy=policy,allow_bounded=allow_bounded,tw10_tick_ms=self.tw10_tick_ms)

    def assert_unchanged(self):
        if encode_persistent_state(self.session.player_state)!=self.snapshot:
            raise ValueError("preview changed authoritative save state")


class SavedRosterSelector:
    """Explicit, read-only desktop selection; no implicit resource fallback."""
    def __init__(self,root,controller,*,dialogs=None):
        import tkinter as tk
        from tkinter import ttk,messagebox
        self.root,self.controller=root,controller
        self.dialogs=messagebox if dialogs is None else dialogs
        self.slots=controller.slots()
        self.child=None
        self.compatible_rows=()
        self.closed=False
        self.root.title("石器时代 · 宠物存档预览")
        tk.Label(root,text="只读存档 · 现代预览 · 原版调色与计时未确认").pack()
        self.slot_box=ttk.Combobox(root,state="readonly",width=62,
            values=[f"栏位 {r['slot']+1} | 模板 {r['template_id']} | 模型 {r['graphic_id']}"+
                    (" | 默认参战" if r["default"] else "") for r in self.slots])
        self.slot_box.pack(padx=10,pady=4)
        self.source_box=ttk.Combobox(root,state="readonly",values=("同来源","跨版本候选"))
        self.source_box.current(0)
        self.source_box.pack(padx=10,pady=4)
        self.source_box.bind("<<ComboboxSelected>>",self.choose_slot)
        self.sequence_box=ttk.Combobox(root,state="readonly",width=70)
        self.sequence_box.pack(padx=10,pady=4)
        self.bounded=tk.BooleanVar(root,value=False)
        self.bounded_box=tk.Checkbutton(root,text="允许已限定的兼容解码",variable=self.bounded,
                       command=self.choose_sequence)
        self.bounded_box.pack()
        self.status=tk.StringVar(root,value="请选择宠物栏位" if self.slots else "存档中没有宠物")
        tk.Label(root,textvariable=self.status,wraplength=560).pack()
        self.slot_box.bind("<<ComboboxSelected>>",self.choose_slot)
        self.open_button=tk.Button(root,text="打开动作预览",command=self.open_preview,state="disabled")
        self.open_button.pack(pady=8)
        self.sequence_box.bind("<<ComboboxSelected>>",self.choose_sequence)
        root.protocol("WM_DELETE_WINDOW",self.close)

    def close_child(self):
        child,self.child=self.child,None
        if child is not None and not child.closed:
            child.close()

    def choose_slot(self,event=None):
        self.close_child()
        self.compatible_rows=()
        self.bounded.set(False)
        self.sequence_box.set("")
        self.sequence_box["values"]=()
        self.open_button.configure(state="disabled")
        i=self.slot_box.current()
        if not 0<=i<len(self.slots):
            self.status.set("请选择宠物栏位")
            return
        try:
            options=self.controller.options(self.slots[i]["slot"])
            if self.source_box.current()==1:
                self.compatible_rows=self.controller.compatible_catalog(self.slots[i]["slot"])
        except (ValueError,KeyError,OSError) as exc:
            self.status.set(f"资源不可用：{exc}")
            return
        if self.source_box.current()==1:
            self.sequence_box["values"]=[
                f"{r['option']['source']} | {r['option']['source_id']} | 序列 {r['option']['sequence_index']} | "
                f"方向 {r['direction']} | 动作 {r['action']} | {r['frame_count']} 帧 | {r['grade']}"
                for r in self.compatible_rows]
        else:
            self.sequence_box["values"]=[f"记录 {r['record_index']} | 序列 {r['sequence_index']} | "
                f"方向 {r['direction']} | 动作 {r['action']} | {r['frame_count']} 帧"
                for r in options["local"]]
        self.status.set(f"同来源序列 {len(options['local'])}；跨版本候选组 {len(options['compatible_metadata'])}；"
                        f"当前跨版本目录 {len(self.compatible_rows)}（无自动选择；动作编号未作语义映射）")

    def _selection_error(self):
        i,j=self.slot_box.current(),self.sequence_box.current()
        if not 0<=i<len(self.slots) or j<0:
            return "请选择宠物及明确动作序列"
        if self.source_box.current()==1:
            if j>=len(self.compatible_rows):
                return "跨版本序列不存在"
            grade=self.compatible_rows[j]["grade"]
            if grade=="PACKAGE_REQUIRED":
                return "需要已验证的私有资源包"
            if grade=="SENTINEL":
                return "非绘制序列，不可播放"
            if grade=="BOUNDED" and not self.bounded.get():
                return "限定兼容序列须明确允许后播放"
            if grade not in ("STRICT","BOUNDED"):
                return "未验收的资源序列"
        return None

    def choose_sequence(self,event=None):
        self.close_child()
        error=self._selection_error()
        self.open_button.configure(state="disabled" if error else "normal")
        if error:
            self.status.set(error)
        elif self.source_box.current()==1:
            row=self.compatible_rows[self.sequence_box.current()]
            self.status.set(f"动作 {row['action']} / 方向 {row['direction']} / "
                            f"{row['frame_count']} 帧 / {row['grade']}；现代预览，非原版语义")
        else:
            self.status.set("已明确选择同来源序列；现代预览")

    def open_preview(self):
        import tkinter as tk
        from tools.pet_framebuffer_window import FramebufferWindow
        i,j=self.slot_box.current(),self.sequence_box.current()
        self.close_child()
        error=self._selection_error()
        if error:
            self.dialogs.showinfo("宠物预览",error,parent=self.root)
            self.open_button.configure(state="disabled")
            self.status.set(error)
            return
        top=None
        try:
            policy=PreviewPolicy(384,384,grayscale_table(),0,False,100)
            if self.source_box.current()==1:
                if j>=len(self.compatible_rows):
                    raise ValueError("explicit compatible sequence required")
                player=self.controller.catalog_playback(self.slots[i]["slot"],self.compatible_rows[j],
                    policy=policy,allow_bounded=self.bounded.get())
            else:
                player=self.controller.playback(self.slots[i]["slot"],j,
                    allow_bounded=self.bounded.get(),policy=policy)
            player.current()
            top=tk.Toplevel(self.root)
            self.child=FramebufferWindow(top,player)
            top.protocol("WM_DELETE_WINDOW",self.close_child)
            self.child.load()
        except (ValueError,KeyError,OSError,tk.TclError) as exc:
            self.close_child()
            if top is not None and top.winfo_exists():
                top.destroy()
            self.dialogs.showerror("宠物预览",str(exc),parent=self.root)

    def close(self):
        if not self.closed:
            self.close_child()
            self.controller.assert_unchanged()
            self.closed=True
            self.root.destroy()


def open_selector(controller):
    import tkinter as tk
    root=tk.Tk()
    SavedRosterSelector(root,controller)
    root.mainloop()


def main():
    from tools.stoneage_recovered25_local_runtime_stack import Recovered25LocalRuntimeStack
    from tools.stoneage_recovered25_local_runtime_stack_smoke import _player_state
    from tools.stoneage_local_runtime_core import load_runtime_bootstrap_file
    p=argparse.ArgumentParser(description=__doc__)
    for key in ("client-dat-dir","npc-dir","setup","server-data-dir","server-map-root",
                "mapset","client-adrn","bootstrap","atlas-archive","same-bundle-client-root","save-root"):
        p.add_argument("--"+key,type=Path,required=True)
    p.add_argument("--save-key",required=True)
    p.add_argument("--private-motion-dir",type=Path,help="Owner-supplied verified compatible packages")
    p.add_argument("--tw10-preview-tick-ms",type=int,
                   help="Explicit modern tick length (1–250 ms) for TW1.0 R101 countdown only; not original wall time")
    p.add_argument("--list",action="store_true",help="Read-only metadata, no display")
    a=p.parse_args()
    if a.tw10_preview_tick_ms is not None and not 1<=a.tw10_preview_tick_ms<=250:
        p.error("--tw10-preview-tick-ms must be in 1..250")
    store=ReadOnlySaveStore(a.save_root)
    profile=load_runtime_bootstrap_file(a.bootstrap)
    stack=Recovered25LocalRuntimeStack.from_verified_bundle(profile=profile,
        player_state_factory=_player_state,client_dat_dir=a.client_dat_dir,npc_dir=a.npc_dir,
        setup=a.setup,server_data_dir=a.server_data_dir,server_map_root=a.server_map_root,
        mapset_path=a.mapset,client_adrn_path=a.client_adrn)
    sprites=SameBundleSprites(a.same_bundle_client_root,a.client_adrn)
    atlas,data,motion_index=load_atlas(a.atlas_archive)
    app=PetApplicationFacade(LocalRuntimeSessionCoordinator(stack=stack,persistence=store))
    from tools.pet_compatible_playback import compatible_providers
    with compatible_providers(a.private_motion_dir,allow_bounded=True) as providers:
        controller=SavedRosterPreview(app,a.save_key,sprites,atlas,data,
            stack.enemybase_runtime.templates,motion_index,providers=providers,
            tw10_tick_ms=a.tw10_preview_tick_ms)
        if a.list:
            import json
            print(json.dumps([dict(row,options=controller.options(row["slot"])) for row in controller.slots()],
                             ensure_ascii=False))
        else:
            open_selector(controller)
        controller.assert_unchanged()


if __name__=="__main__":
    main()
