"""Owner-local R123 attack witness for the current compatible framebuffer path.

The owner-slot adapter is controlled, not a live recovered25 game/save. All
PNG and SPR fields are authenticated by the production R123 reader; compare
actual X11 pixels against an independent composition of private PNGs in RAM.
No private pixels, paths or original files are emitted.
"""
import argparse
from copy import deepcopy
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import time
import tkinter as tk
from PIL import Image, ImageGrab, ImageChops

from tools.stoneage_pet_private_assets import R123Assets, R123_SHA256, R123_BYTES
from tools.pet_compatible_playback import CompatiblePlayback
from tools.pet_framebuffer_window import FramebufferWindow
from tools.pet_indexed_framebuffer_preview import PreviewPolicy, grayscale_table
from tools.pet_tw10_attack_preview import SOURCE_ID, SPR_SHA

PINS={
    'pet_compatible_playback.py':'af4b9680b6d3dbf038f69d6e95b46fd63af8ed10',
    'pet_framebuffer_window.py':'0849c1ac6a4bfa83d930a5de092674c13c75441b',
    'pet_indexed_framebuffer_preview.py':'fe8a0594c63158c26b1dae548c7b4d23679a7ef2',
    'pet_tw10_attack_preview.py':'e6f05253eec82fab95051df2e96eb9b16d2d6dd2',
    'stoneage_pet_preview_timing.py':'77b448ca25f8b2947ccefae31d4828d298a0aa0b',
    'stoneage_pet_private_assets.py':'0f6e385ef62580b17f3a58c13cbed01635ab70e1',
}


def require(ok,detail):
    if not ok:
        raise ValueError(detail)


class ControlledSlots:
    """Two controlled owned positions; no source gameplay identity claim."""
    def __init__(self,provider):
        self.provider=provider
        self.revision=1
        self.slots={0,3}

    def sequence_for_slot(self,*,slot,**option):
        require(type(slot) is int and slot in self.slots,'unowned controlled slot')
        plan=self.provider.sequence(graphic=100297,**option)
        return dict(plan,roster={'slot':slot,'revision':self.revision})

    def _check(self,plan):
        binding=plan['roster']
        require(binding['revision']==self.revision,'stale controlled roster')
        checked=self.sequence_for_slot(slot=binding['slot'],**{k:plan[k] for k in
            ('source','source_id','spr_sha256','sequence_index')})
        require(checked==plan,'controlled binding changed')
        return {k:v for k,v in checked.items() if k!='roster'}

    def read_frame(self,plan,index):
        return self.provider.read_frame(self._check(plan),index)

    def event_frames(self,plan):
        return self.provider.event_frames(self._check(plan))


def replay(archive):
    import hashlib
    for name,digest in PINS.items():
        raw=(Path(__file__).parent/name).read_bytes()
        require(hashlib.sha1(f'blob {len(raw)}\0'.encode()+raw).hexdigest()==digest,
                'production blob differs: '+name)
    policy=PreviewPolicy(384,384,grayscale_table(),0,False,100)
    checked=[]; sounds=markers=completions=0; refusals=0
    with R123Assets(archive) as provider:
        require(len(provider._members)==49414,'archive inventory')
        assets=ControlledSlots(provider)
        for direction in range(8):
            slot=0 if direction<4 else 3
            option=dict(source='tw10',source_id=SOURCE_ID,spr_sha256=SPR_SHA,
                        sequence_index=7*direction)
            playback=CompatiblePlayback(assets,slot=slot,option=option,policy=policy,tw10_tick_ms=2)
            root=tk.Tk(); root.geometry('+10+10')
            expected=[]
            for i in range(8):
                source=Image.open(BytesIO(provider.read_frame(assets._check(playback.binding),i))).convert('RGBA')
                canvas=Image.new('RGBA',(policy.width,policy.height),'#243648')
                canvas.alpha_composite(source,((canvas.width-source.width)//2,(canvas.height-source.height)//2))
                expected.append(canvas.convert('RGB'))
            class CheckedWindow(FramebufferWindow):
                def show(self,view):
                    super().show(view)
                    if 'attack_event' not in view:
                        return
                    root.update_idletasks()
                    x,y=self.canvas.winfo_rootx(),self.canvas.winfo_rooty()
                    got=ImageGrab.grab(bbox=(x,y,x+policy.width,y+policy.height)).convert('RGB')
                    require(ImageChops.difference(got,expected[view['index']]).getbbox() is None,
                            'private source pixel comparison differs')
                    checked.append((slot,direction,view['index']))
            window=CheckedWindow(root,playback);root.update()
            try:
                window.load();window.attack_button.invoke()
                pending=window.pending;window.attack_button.invoke()
                require(pending is not None and window.pending==pending,'duplicate scheduler')
                deadline=time.monotonic()+4
                while not playback.attack_completed and window.error is None and time.monotonic()<deadline:
                    root.update();time.sleep(.002)
                require(window.error is None and playback.attack_completed and window.pending is None,
                        'attack window not complete')
                require(checked[-8:]==[(slot,direction,i) for i in range(8)],'frame order')
                trace=playback.attack_trace
                require(trace[-1]=={'kind':'complete','call':49} and len(trace)==9,'completion')
                require([e['call'] for e in trace]==list(range(1,50,6)),'call schedule')
                sounds+=sum(e.get('sound_id') is not None for e in trace)
                markers+=sum(e.get('marker') is not None for e in trace);completions+=1
                require(playback.interval_ms==12 and not playback.timing['native_wall_clock_verified'],
                        'preview clock')
                # Repeated button and late invalidation must not run old frames.
                if direction==7:
                    window.attack_button.invoke();window.pause()
                    require(window.pending is None and not playback.attack_completed and len(playback.attack_trace)==1,'pause')
                    window.attack_button.invoke();assets.revision+=1
                    deadline=time.monotonic()+2
                    while window.error is None and time.monotonic()<deadline:
                        root.update();time.sleep(.002)
                    require(isinstance(window.error,ValueError) and window.pending is None
                            and not playback.playing and window.photo is None,'stale stop')
                    refusals+=1
            finally:
                window.close()
        for bad in (dict(option,sequence_index=1),dict(option,source_id='wrong'),dict(option,spr_sha256='0'*64)):
            try:
                play=CompatiblePlayback(assets,slot=0,option=bad,policy=policy)
                play.play_attack_once()
            except ValueError:
                refusals+=1
            else:
                raise ValueError('invalid attack admitted')
    require(len(checked)==66 and completions==8 and sounds==16 and markers==8 and refusals==4,'totals')
    return dict(schema='stoneage.pet.private-compatible-attack-window.r1',
        production_blobs=PINS,archive_bytes=R123_BYTES,archive_sha256=R123_SHA256,
        archive_members=49414,actual_x11_attack_frames=64,additional_start_frames=2,
        directions=8,completed_sequences=completions,sound_metadata=sounds,marker_metadata=markers,
        controlled_slots=2,refusals=refusals,user_tick_ms=2,interval_ms=12,
        controlled_roster=True,actual_live_battle=False,actual_saved_game=False,
        original_client_executed=False,native_action_mapping_verified=False,
        original_palette_verified=False,original_wall_clock_verified=False,
        actual_audio_output=False,private_pixels_published=False)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('archive',type=Path);a=p.parse_args()
    print(json.dumps(replay(a.archive),sort_keys=True,indent=2))
