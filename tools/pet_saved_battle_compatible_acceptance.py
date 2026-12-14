"""Actual recovered25 captured-save round -> explicit TW10 source comparison.

Run with the pinned shared runtime and atlas, verified mixed25 archive and
extracted executable. Public CI uses a deliberately synthetic image provider;
owner-local mode requires the authenticated R123 private package. Never
equate either comparison with original native command/action mapping.
"""
import argparse
from contextlib import nullcontext
from io import BytesIO
import json
from pathlib import Path
import time
import tkinter as tk
from PIL import Image, ImageGrab, ImageChops

from tools.pet_battle_visual_handoff import owned_attack_events, explicit_attack_preview, require
from tools.pet_tw10_attack_preview import SOURCE_ID, SPR_SHA
from tools.pet_indexed_framebuffer_preview import PreviewPolicy, grayscale_table
from tools.pet_framebuffer_window import FramebufferWindow
from tools.stoneage_pet_private_assets import R123Assets


def option(direction):
    return dict(source="tw10",source_id=SOURCE_ID,spr_sha256=SPR_SHA,sequence_index=7*direction)


class SyntheticProvider:
    """Synthetic pixels and frame IDs only. Reuse the real candidate admission."""
    runtime_sequence=R123Assets.runtime_sequence

    def sequence(self, *, source, source_id, graphic, spr_sha256, sequence_index):
        require(source=="tw10" and source_id==SOURCE_ID and graphic==100297
                and spr_sha256==SPR_SHA and type(sequence_index) is int
                and sequence_index in range(0,56,7),"synthetic option identity")
        return dict(source=source,source_id=source_id,graphic=graphic,spr_sha256=spr_sha256,
                    sequence_index=sequence_index,scope="FULL_TW10_SOURCE_SEQUENCE",action=0,
                    direction=sequence_index//7,duration_raw=800,paths=[f"synthetic/{i}" for i in range(8)],
                    original_timing_verified=False,original_palette_verified=False)

    def _check(self, plan):
        require(plan==self.sequence(**{k:plan[k] for k in
            ("source","source_id","graphic","spr_sha256","sequence_index")}),"synthetic plan changed")

    def event_frames(self, plan):
        self._check(plan)
        return tuple((100+i,i,-i,{3:1,4:78,5:10000}.get(i,0)) for i in range(8))

    def read_frame(self, plan,index):
        self._check(plan)
        require(type(index) is int and 0<=index<8,"synthetic frame range")
        image=Image.new("RGBA",(17+index,19),(index*30,plan["direction"]*30,137,255))
        target=BytesIO()
        image.save(target,format="PNG")
        return target.getvalue()


def verify_window(row,playback,provider,*,invalidate=None):
    plan={k:v for k,v in playback.binding.items() if k!="roster"}
    policy=playback.policy
    expected=[]
    for i in range(8):
        with Image.open(BytesIO(provider.read_frame(plan,i))) as source:
            image=source.convert("RGBA")
        canvas=Image.new("RGBA",(policy.width,policy.height),"#243648")
        canvas.alpha_composite(image,((canvas.width-image.width)//2,(canvas.height-image.height)//2))
        expected.append(canvas.convert("RGB"))
    root=tk.Tk()
    root.geometry("+10+10")
    seen=[]
    class CheckedWindow(FramebufferWindow):
        def show(self,view):
            super().show(view)
            if "attack_event" not in view:
                return
            root.update_idletasks()
            x,y=self.canvas.winfo_rootx(),self.canvas.winfo_rooty()
            actual=ImageGrab.grab(bbox=(x,y,x+policy.width,y+policy.height)).convert("RGB")
            require(ImageChops.difference(actual,expected[view["index"]]).getbbox() is None,
                    "actual round comparison canvas differs")
            seen.append(view["index"])
    window=CheckedWindow(root,playback)
    try:
        root.update()
        window.load()
        require(window.attack_button is not None,"qualified attack control missing")
        window.attack_button.invoke()
        deadline=time.monotonic()+8
        while not playback.attack_completed and window.error is None and time.monotonic()<deadline:
            root.update()
            time.sleep(.002)
        require(window.error is None and seen==list(range(8)) and playback.attack_completed
                and window.pending is None and playback.attack_trace[-1]=={"kind":"complete","call":49},
                "actual round attack schedule")
        require([e["call"] for e in playback.attack_trace]==list(range(1,50,6)),
                "source call sequence differs")
        require(playback.interval_ms==12 and not playback.timing["native_wall_clock_verified"],
                "explicit preview interval differs")
        require(not row.native_action_mapping_verified and row.native_action_code is None,
                "native action inferred")
        if invalidate is not None:
            window.attack_button.invoke()
            invalidate()
            deadline=time.monotonic()+3
            while window.error is None and time.monotonic()<deadline:
                root.update()
                time.sleep(.002)
            require(isinstance(window.error,ValueError) and "stale" in str(window.error)
                    and window.pending is None and not playback.playing and window.photo is None,
                    "stale live round binding not revoked")
        return 8
    finally:
        window.close()


def replay(archive,exe,atlas_archive,*,r123=None):
    from tools.pet_source_visual_bridge import load_atlas
    from tools.pet_recovered25_source_lifecycle import run
    from tools.stoneage_singleplayer_domain import PetSlot
    _,atlas,_=load_atlas(atlas_archive)
    policy=PreviewPolicy(384,384,grayscale_table(),0,False,100)
    counts=dict(independent=0,mounted_refused=0,frames=0,directions=0,stale_refused=0)
    with (R123Assets(r123) if r123 is not None else nullcontext(SyntheticProvider())) as provider:
        providers={"tw10":provider}
        def review(mode,previous,current,result,*,templates,pre_player,post_player):
            pre=pre_player.pets[PetSlot(0)]
            post=post_player.pets[PetSlot(0)]
            require((pre.template_id.value,pre.variant_id.value,pre.state["graphic_id"])==(113,119,100297),
                    "wrong saved source pet")
            rows=owned_attack_events(previous,current,result)
            if mode=="mounted_only":
                require(not rows,"mounted owner attributed to pet")
                sequence=next(i for i,e in enumerate(result.round.events)
                              if e.participant_id=="player" and e.command1==1)
                try:
                    explicit_attack_preview(previous,current,result,sequence=sequence,atlas=atlas,
                        templates=templates,providers=providers,option=option(0),policy=policy)
                except ValueError as exc:
                    require("no independently acting owned pet" in str(exc),"wrong rejection boundary")
                else:
                    raise ValueError("mounted owner admitted to owned-pet visual")
                counts["mounted_refused"]+=1
                return
            require(mode=="independent" and len(rows)==1,"unexpected source review branch")
            row,=rows
            require((row.owner_slot,row.battle_slot,row.template_id,row.variant_id,row.graphic_id,
                     row.target_slot,row.damage)==(0,1,113,119,100297,10,1),"wrong live round identity")
            require((pre.state["level"],pre.state["exp"],post.state["level"],post.state["exp"])==(1,0,2,1),
                    "saved pre/post progression differs")
            for direction in range(8):
                bound,play=explicit_attack_preview(previous,current,result,sequence=row.sequence,
                    atlas=atlas,templates=templates,providers=providers,option=option(direction),
                    policy=policy,tw10_tick_ms=2)
                require(bound==row and play.binding["roster"]["level"]==1
                        and play.binding["direction"]==direction,"wrong pre-round binding")
                invalidate=(lambda:play.assets.replace_roster(post_player,templates)) if direction==7 else None
                counts["frames"]+=verify_window(bound,play,provider,invalidate=invalidate)
                counts["directions"]+=1
                if invalidate is not None:
                    counts["stale_refused"]+=1
            counts["independent"]+=1
        result=run(archive,exe,independent_pet_stage=True,round_review=review)
    require(counts==dict(independent=1,mounted_refused=1,frames=64,directions=8,stale_refused=1),
            "joint verification totals differ")
    require(result["save_reload_verified"] and result["independent_pet_participation"]["same_baseline_retained"],
            "source lifecycle or original save baseline differs")
    return dict(schema="stoneage.pet.saved-battle-compatible-window.r1",**counts,
                actual_source_round=True,actual_save_reload=True,actual_x11=True,
                private_R123_verified=r123 is not None,synthetic_pixels=r123 is None,
                explicit_source_choice=True,save_bytes_unchanged=True,
                original_client_executed=False,native_action_mapping_verified=False,
                original_palette_verified=False,original_wall_clock_verified=False,
                actual_audio_output=False,private_pixels_published=False)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive",required=True,type=Path)
    parser.add_argument("--exe",required=True,type=Path)
    parser.add_argument("--atlas-archive",required=True,type=Path)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--synthetic",action="store_true")
    mode.add_argument("--r123",type=Path)
    args=parser.parse_args()
    # The pinned atlas verifier emits diagnostic summaries on stdout. Keep
    # those on stderr so stdout contains exactly one machine-readable receipt.
    import sys
    from contextlib import redirect_stdout
    with redirect_stdout(sys.stderr):
        receipt=replay(args.archive,args.exe,args.atlas_archive,r123=args.r123)
    print(json.dumps(receipt,sort_keys=True))
