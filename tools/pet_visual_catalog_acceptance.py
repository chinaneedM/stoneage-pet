"""Owner-local integrated Tk catalog acceptance; no screenshot or source pixels exported."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import time
from PIL import Image, ImageChops, ImageGrab
from pet_visual_catalog_display import DisplayCatalog, InspectionWindow, checked_timing
from pet_visual_catalog_boundary import BOUNDED_SCOPE, require
from pet_partial_frame_audit import VALID, MISSING, GEOMETRY, read_position
from pet_visual_catalog_launch import preflight


def representative_options(c):
    """One deterministic representative per source AND scope, preferring multi-frame."""
    choices=defaultdict(list)
    for h in sorted(c.records):
        for i,o in enumerate(c.records[h]['options']):
            require(len(o['paths'])>0,'empty playable option')
            choices[(o['source'],o['scope'])].append((h,i,len(o['paths'])))
    out={}
    for label,rows in sorted(choices.items()):
        multi=[r for r in rows if r[2]>1]
        candidates=multi or rows
        h,i,_=candidates[len(candidates)//2]
        out[label]=(h,i)
    return out


def compare_canvas(canvas,im):
    """Independent screen capture against the decoded preview, not original renderer."""
    canvas.update_idletasks()
    width,height=canvas.winfo_width(),canvas.winfo_height()
    require((width,height)==(420,340) and canvas.winfo_viewable(),'canvas not fully mapped')
    expected=Image.new('RGBA',(width,height),'#243648')
    if im is not None:
        im=im.copy();im.thumbnail((width,height),Image.Resampling.NEAREST)
        expected.alpha_composite(im,(210-im.width//2,170-im.height//2))
    x,y=canvas.winfo_rootx(),canvas.winfo_rooty()
    actual=ImageGrab.grab(bbox=(x,y,x+width,y+height)).convert('RGB')
    require(actual.size==expected.size and
            ImageChops.difference(actual,expected.convert('RGB')).getbbox() is None,
            'actual window framebuffer mismatch')


def exercise(c, *, framebuffer=False):
    import tkinter as tk
    root=tk.Tk()
    try:
        root.geometry('+0+0')
        w=InspectionWindow(root,c);root.update()
        checks=Counter();timers=Counter();partial=Counter()
        samples=representative_options(c)
        require(bool(samples),'no playable source')
        def verify(canvas,im):
            root.update()
            require(len(canvas.find_all())==(0 if im is None else 1),'canvas object count')
            if framebuffer:compare_canvas(canvas,im)
        for (source,scope),(h,i) in samples.items():
            label=source+' | '+scope
            o=c.records[h]['options'][i];n=len(o['paths'])
            w.select_resource(h);w.select_option(i)
            require(w.h==h and w.option==i and w.INTERVAL==checked_timing(o,c.tick_ms)['interval_ms'],
                    'selected source/timing mismatch')
            for j in sorted({0,n//2,n-1}):
                w.index=j;w.draw()
                verify(w.canvas,c.frame(h,i,j));checks[label]+=1
            if n>1:
                w.select_option(i);w.toggle()
                deadline=time.monotonic()+3
                while w.index==0 and time.monotonic()<deadline:
                    root.update();time.sleep(.001)
                require(w.index==1 and w.pending is not None,'timer did not progress')
                w.stop();timers[label]=w.INTERVAL
            # Search must invalidate old selection and playback, without substituting.
            w.query.set('NO_SUCH_PET_9a8e0f')
            root.update()
            require(w.h is None and w.option is None and w.pending is None and w.photo is None,
                    'stale state after search')
            verify(w.canvas,None)
            w.query.set('')
        w.only.set(False);w.refresh()
        for h,gid in sorted(w.partial_targets.items()):
            require(h in w.visible and not c.records[h]['options'],'partial resource omitted')
            w.select_resource(h);root.update()
            require(str(w.partial_button.cget('state'))=='normal','partial inspector unavailable')
            inspector=w.open_partial()
            for i,f in enumerate(inspector.row['frames']):
                inspector.show(i)
                expected=read_position(c,inspector.plan,i)
                require((expected is not None)==(f['status']==VALID),'partial status mismatch')
                verify(inspector.canvas,expected);partial[f['status']]+=1
            require(w.option is None and w.pending is None,'partial resource became playable')
            w.query.set('NO_SUCH_PET_9a8e0f');root.update()
            require(w.partial_popup is None and w.h is None,'stale partial window')
            w.query.set('')
        return dict(schema='stoneage.pet.integrated-catalog-window.r1',
                    source_scope_frame_checks=dict(checks),timer_intervals_ms=dict(timers),
                    partial_position_checks=dict(partial),framebuffer_compared=framebuffer,
                    original_renderer_verified=False,original_tick_ms_verified=False,
                    private_pixels_published=False,official_species_count=None)
    finally:root.destroy()


def verify_full_census(c,result):
    summary=c.summary()
    require(summary['resources']==1353 and summary['strict_playable']==1342,
            'full catalog census drift')
    require(summary['playable']==(1349 if c.allow_bounded else 1342) and
            summary['options']==(31024 if c.allow_bounded else 31017),'catalog option census drift')
    require(result['partial_position_checks']=={VALID:60,MISSING:17,GEOMETRY:2},'partial census drift')
    observed={k.split(' | ',1)[0] for k in result['source_scope_frame_checks']}
    require(observed==set(summary['source_options']),'missing source lane')
    require(any(k.endswith(' | '+BOUNDED_SCOPE) for k in result['source_scope_frame_checks'])==c.allow_bounded,
            'bounded preview policy drift')
    return dict(resources=summary['resources'],playable=summary['playable'],options=summary['options'],
                candidate_color=c.candidate_color,allow_bounded=c.allow_bounded,user_selected_tick_ms=c.tick_ms)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('r123','baseline','late_directory','hf74'):p.add_argument(n,type=Path)
    p.add_argument('--candidate-color',action='store_true')
    p.add_argument('--allow-bounded',action='store_true')
    p.add_argument('--r101',type=Path);p.add_argument('--tw10-tick-ms',type=int)
    p.add_argument('--framebuffer',action='store_true')
    a=p.parse_args()
    q=preflight(a.r123,a.baseline,a.late_directory,a.hf74,r101=a.r101,tick_ms=a.tw10_tick_ms)
    if not q['ready_for_verified_load']:
        print(json.dumps(q,sort_keys=True));return 2
    c=DisplayCatalog(a.r123,a.baseline,a.late_directory,a.hf74,candidate_color=a.candidate_color,
                     tick_ms=a.tw10_tick_ms,r101=a.r101,allow_bounded=a.allow_bounded)
    try:
        result=exercise(c,framebuffer=a.framebuffer)
        result['catalog']=verify_full_census(c,result)
        result['verified_private_catalog_loaded']=True
        result['platform']=__import__('platform').system()
        print(json.dumps(result,sort_keys=True))
    finally:c.close()
    return 0


if __name__=='__main__':raise SystemExit(main())
