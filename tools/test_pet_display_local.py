"""Exercise source-qualified display switches and actual timer/window pixels."""
import argparse
import json
from pathlib import Path
import time
import tkinter as tk
from PIL import Image, ImageChops, ImageGrab
from pet_visual_catalog_display import DisplayCatalog, DisplayWindow, COLOR_SOURCES, checked_timing
from pet_visual_catalog_boundary import BOUNDED_SCOPE, BOUNDARY_SOURCE, BoundaryCatalog, require


def run(c):
    root=tk.Tk();root.geometry('+0+0');w=DisplayWindow(root,c);root.update()
    counts={};timers={}
    try:
        lanes = ['tw10','tw85_r8','tw85_r9_residual','tw85_r10_residual',BOUNDARY_SOURCE,
                 'tw85_r4','tw85_r6','tw85_r7']
        if c.allow_bounded:
            lanes.append('bounded')
        for label in lanes:
            lane = BOUNDARY_SOURCE if label == 'bounded' else label
            choices=[(h,i) for h in c.keys for i,o in enumerate(c.records[h]['options'])
                     if o['source']==lane and len(o['paths'])>=3
                     and (o['scope']==BOUNDED_SCOPE) == (label=='bounded')]
            require(choices, 'no eligible display sample for '+label)
            h,i=choices[len(choices)//2];o=c.records[h]['options'][i];w.select_resource(h);w.select_option(i);root.update()
            t=checked_timing(o,2);require(w.INTERVAL==t['interval_ms'],'window interval')
            for j in (0,len(o['paths'])//2,len(o['paths'])-1):
                w.index=j;w.draw();root.update();raw=BoundaryCatalog.frame(c,h,i,j)
                im=c.frame(h,i,j)
                if lane in COLOR_SOURCES:
                    src=raw.getchannel('R');rgb=c.palette;v=src.tobytes();width,height=src.size
                    expected=Image.frombytes('RGBA',src.size,bytes(k for y in range(height-1,-1,-1) for px in v[y*width:(y+1)*width] for k in (*rgb[px*3:px*3+3],0 if px==0 else 255)))
                    require(im.tobytes()==expected.tobytes(),'candidate independent mapping')
                else:require(im.tobytes()==raw.tobytes(),'unselected carrier changed')
                im=DisplayWindow.fitted(im);expected=Image.new('RGBA',(420,340),'#243648');expected.alpha_composite(im,(210-im.width//2,170-im.height//2));root.update_idletasks()
                x,y=w.canvas.winfo_rootx(),w.canvas.winfo_rooty();actual=ImageGrab.grab(bbox=(x,y,x+420,y+340)).convert('RGB')
                require(ImageChops.difference(actual,expected.convert('RGB')).getbbox() is None,'X11 mismatch')
            counts[label]=3
            w.select_option(i);w.toggle();deadline=time.monotonic()+3
            while w.index==0 and time.monotonic()<deadline:root.update();time.sleep(.001)
            require(w.index==1 and w.pending is not None,'timer progression');w.stop();timers[label]=t['interval_ms']
        summary = c.summary()
        return dict(schema='stoneage.pet.display-window.r2',frame_checks=counts,timer_intervals_ms=timers,
                    strict_playable=summary['strict_playable'],playable=summary['playable'],allow_bounded=c.allow_bounded,
                    candidate_color=True,user_selected_tick_ms=2,original_renderer_verified=False,
                    original_tick_ms_verified=False,private_pixels_published=False)
    finally:w.close()


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('r123','baseline','late_directory','hf74','r101'):p.add_argument(n,type=Path)
    p.add_argument('--allow-bounded',action='store_true')
    a=p.parse_args();c=DisplayCatalog(a.r123,a.baseline,a.late_directory,a.hf74,candidate_color=True,tick_ms=2,r101=a.r101,allow_bounded=a.allow_bounded)
    try:print(json.dumps(run(c),sort_keys=True))
    finally:c.close()
