"""Exercise every newly admitted boundary option in a real X11 preview window."""
import argparse
from collections import Counter
import json
from pathlib import Path
import time
import tkinter as tk
from PIL import Image, ImageChops, ImageGrab
from pet_visual_catalog_boundary import BoundaryCatalog, Window, require


def run(c):
    root=tk.Tk();root.geometry('+0+0');w=Window(root,c);root.update()
    counts=Counter();tested=set();timers=set()
    def compare(im):
        root.update_idletasks();expected=Image.new('RGBA',(420,340),'#243648')
        if im is not None:
            im=Window.fitted(im);expected.alpha_composite(im,(210-im.width//2,170-im.height//2))
        x,y=w.canvas.winfo_rootx(),w.canvas.winfo_rooty()
        actual=ImageGrab.grab(bbox=(x,y,x+420,y+340)).convert('RGB')
        require(ImageChops.difference(actual,expected.convert('RGB')).getbbox() is None,'X11 mismatch')
    try:
        for h in c.keys:
            for i,o in enumerate(c.records[h]['options']):
                if o['source']!='tw85_r10_boundary_residual':continue
                key=(o['position'],o['sequence_index']);require(key not in tested,'duplicate action');tested.add(key)
                grade=o['scope'];w.select_resource(h);w.select_option(i);root.update()
                n=len(o['paths'])
                for j in sorted({0,n//2,n-1}):
                    w.index=j;w.draw();root.update();compare(c.frame(h,i,j));counts[grade]+=1
                if grade not in timers and n>1:
                    w.select_option(i);w.toggle();deadline=time.monotonic()+3
                    while w.index!=1 and time.monotonic()<deadline:root.update();time.sleep(.002)
                    require(w.index==1 and w.pending is not None,'timer did not advance');compare(c.frame(h,i,1));w.stop();timers.add(grade)
        require(len(tested)==31 and len(timers)==2,'boundary coverage')
        w.toggle();require(w.pending is not None,'pending timer')
        missing=[h for h in c.keys if not c.records[h]['options']];require(len(missing)==4,'incomplete resources')
        for h in missing:
            w.select_resource(h);root.update()
            require(w.pending is None and w.photo is None and w.option is None,'stale state');compare(None)
            try:c.frame(h,0,0)
            except ValueError:pass
            else:raise ValueError('incomplete sequence played')
        summary = c.summary()
        require(summary['allow_bounded'] and summary['unresolved_resources'] == len(missing),
                'window and catalog coverage differ')
        return dict(schema='stoneage.pet.boundary-window.r1',boundary_actions=len(tested),window_frame_checks=dict(counts),timer_grades=sorted(timers),incomplete_resources_refused=len(missing),strict_playable=summary['strict_playable'],opt_in_playable=summary['playable'],private_pixels_published=False,original_renderer_verified=False)
    finally:w.close()


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('r123','baseline','late_directory','hf74'):p.add_argument(name,type=Path)
    a=p.parse_args();c=BoundaryCatalog(a.r123,a.baseline,a.late_directory,a.hf74,allow_bounded=True)
    try:print(json.dumps(run(c),sort_keys=True))
    finally:c.close()
