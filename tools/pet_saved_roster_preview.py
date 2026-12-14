"""Read-only preview of owned pets from a reconstructed runtime save.

Requires the authenticated source and pinned atlas inputs. Local same-bundle
sequences are playable; compatible cross-carrier options are metadata only.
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
    def __init__(self,app,save_key,sprites,atlas,data,templates,motion_index):
        self.session=app.continue_game(save_key)
        self.snapshot=encode_persistent_state(self.session.player_state)
        self.rows={r["slot"]:r for r in visual_roster(atlas,data,self.session.player_state,templates)}
        self.reader=SameBundleRosterPreview(sprites,atlas,data,self.session.player_state,templates)
        self.motion_index=motion_index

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

    def assert_unchanged(self):
        if encode_persistent_state(self.session.player_state)!=self.snapshot:
            raise ValueError("preview changed authoritative save state")


def open_selector(controller):
    import tkinter as tk
    from tkinter import ttk, messagebox
    from tools.pet_framebuffer_window import FramebufferWindow
    root=tk.Tk()
    root.title("石器时代 · 宠物存档预览")
    tk.Label(root,text="只读存档 · 现代预览 · 原版调色与计时未确认").pack()
    slots=controller.slots()
    slot_box=ttk.Combobox(root,state="readonly",width=62,
        values=[f"栏位 {r['slot']+1} | 模板 {r['template_id']} | 模型 {r['graphic_id']}"+
                (" | 默认参战" if r["default"] else "") for r in slots])
    slot_box.pack(padx=10,pady=4)
    sequence_box=ttk.Combobox(root,state="readonly",width=70)
    sequence_box.pack(padx=10,pady=4)
    bounded=tk.BooleanVar(root,value=False)
    tk.Checkbutton(root,text="允许已限定的兼容解码",variable=bounded).pack()
    status=tk.StringVar(root,value="请选择宠物栏位" if slots else "存档中没有宠物")
    tk.Label(root,textvariable=status,wraplength=560).pack()
    child=[None]

    def close_child():
        if child[0] is not None:
            child[0].close()
            child[0]=None

    def choose_slot(event=None):
        close_child()
        sequence_box.set("")
        sequence_box["values"]=()
        i=slot_box.current()
        if i<0:
            return
        options=controller.options(slots[i]["slot"])
        sequence_box["values"]=[f"记录 {r['record_index']} | 序列 {r['sequence_index']} | "
            f"方向 {r['direction']} | 动作 {r['action']} | {r['frame_count']} 帧"
            for r in options["local"]]
        status.set(f"同来源序列 {len(options['local'])}；跨版本候选 {len(options['compatible_metadata'])}（仅索引，未自动选用）")

    def play():
        i,j=slot_box.current(),sequence_box.current()
        if i<0 or j<0:
            messagebox.showinfo("宠物预览","请选择宠物及明确动作序列",parent=root)
            return
        close_child()
        try:
            policy=PreviewPolicy(384,384,grayscale_table(),0,False,100)
            player=controller.playback(slots[i]["slot"],j,allow_bounded=bounded.get(),policy=policy)
            # Decode before creating a new window; failure never displays an old image.
            player.current()
            top=tk.Toplevel(root)
            window=FramebufferWindow(top,player)
            child[0]=window
            window.load()
        except (ValueError,KeyError) as exc:
            close_child()
            messagebox.showerror("宠物预览",str(exc),parent=root)

    def close():
        close_child()
        controller.assert_unchanged()
        root.destroy()

    slot_box.bind("<<ComboboxSelected>>",choose_slot)
    tk.Button(root,text="打开动作预览",command=play).pack(pady=8)
    root.protocol("WM_DELETE_WINDOW",close)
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
    p.add_argument("--list",action="store_true",help="Read-only metadata, no display")
    a=p.parse_args()
    store=ReadOnlySaveStore(a.save_root)
    profile=load_runtime_bootstrap_file(a.bootstrap)
    stack=Recovered25LocalRuntimeStack.from_verified_bundle(profile=profile,
        player_state_factory=_player_state,client_dat_dir=a.client_dat_dir,npc_dir=a.npc_dir,
        setup=a.setup,server_data_dir=a.server_data_dir,server_map_root=a.server_map_root,
        mapset_path=a.mapset,client_adrn_path=a.client_adrn)
    sprites=SameBundleSprites(a.same_bundle_client_root,a.client_adrn)
    atlas,data,motion_index=load_atlas(a.atlas_archive)
    app=PetApplicationFacade(LocalRuntimeSessionCoordinator(stack=stack,persistence=store))
    controller=SavedRosterPreview(app,a.save_key,sprites,atlas,data,stack.enemybase_runtime.templates,motion_index)
    if a.list:
        import json
        print(json.dumps([dict(row,options=controller.options(row["slot"])) for row in controller.slots()],
                         ensure_ascii=False))
    else:
        open_selector(controller)
    controller.assert_unchanged()


if __name__=="__main__":
    main()
