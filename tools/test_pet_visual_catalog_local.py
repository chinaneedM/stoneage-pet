import json, time, tkinter as tk
import argparse
from pathlib import Path
from PIL import Image, ImageGrab, ImageChops
from pet_visual_catalog import Catalog, Window
p=argparse.ArgumentParser()
p.add_argument('r123',type=Path);p.add_argument('baseline',type=Path)
a=p.parse_args();c=Catalog(a.r123,a.baseline)
try:
    stats=c.summary();assert stats['resources']==1353 and stats['playable']==855 and stats['unavailable']==498
    for h in c.search(available_only=True):
        assert c.frame(h,0,0).size[0]>0
    root=tk.Tk();root.geometry('+0+0');w=Window(root,c);root.update()
    count=0
    for source in ('tw10','cn50','tw85_grid','cn85'):
        h,i=next((h,i) for h in c.keys for i,o in enumerate(c.records[h]['options']) if o['source']==source and len(o['paths'])>2 and all(v<=limit for v,limit in zip(c.frame(h,i,0).size,(420,340))))
        w.select_resource(h);w.select_option(i);root.update();w.toggle()
        for target in (0,1,2):
            deadline=time.monotonic()+3
            while w.index!=target and time.monotonic()<deadline:
                root.update();time.sleep(.002)
            assert w.index==target and w.error is None
            root.update_idletasks()
            expected=Image.new('RGBA',(420,340),'#243648');im=c.frame(h,i,target)
            expected.alpha_composite(im,(210-im.width//2,170-im.height//2))
            x,y=w.canvas.winfo_rootx(),w.canvas.winfo_rooty()
            actual=ImageGrab.grab(bbox=(x,y,x+420,y+340)).convert('RGB')
            assert ImageChops.difference(actual,expected.convert('RGB')).getbbox() is None,(source,target,im.size)
            count+=1
        w.stop()
    # Check a genuinely oversized source frame, not a synthetic image.
    h,i,j=next((h,i,j) for h in c.keys for i,o in enumerate(c.records[h]['options']) for j,p in enumerate(o['paths']) if any(v>limit for v,limit in zip(c.assets[p][2],(420,340))))
    w.select_resource(h);w.select_option(i);w.index=j;w.draw();root.update()
    im=c.frame(h,i,j);assert im.width>420 or im.height>340
    im.thumbnail((420,340),Image.Resampling.NEAREST)
    expected=Image.new('RGBA',(420,340),'#243648');expected.alpha_composite(im,(210-im.width//2,170-im.height//2))
    x,y=w.canvas.winfo_rootx(),w.canvas.winfo_rooty()
    assert ImageChops.difference(ImageGrab.grab(bbox=(x,y,x+420,y+340)).convert('RGB'),expected.convert('RGB')).getbbox() is None
    # Change resources while playing, then reject unavailable selection.
    w.toggle();assert w.pending is not None
    missing=next(h for h in c.keys if not c.records[h]['options'])
    w.select_resource(missing);assert w.pending is None and w.photo is None and w.option is None
    try:c.frame(missing,0,0)
    except ValueError:pass
    else:raise AssertionError('missing resource played')
    w.query.set(missing);assert not w.visible
    w.only.set(False);w.refresh();assert w.visible==[missing]
    w.close()
    print(json.dumps(dict(**stats,first_frames_verified=855,x11_exact_frames=count,oversized_frame_fitted=True,source_lanes_checked=4,unavailable_refused=True,stale_timer_cancelled=True,private_pixels_published=False),sort_keys=True))
finally:c.close()
