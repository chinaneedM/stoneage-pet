"""Opt-in candidate color and TW10 source-countdown visual preview."""
import argparse
from hashlib import sha1
import json
from pathlib import Path
from pet_visual_catalog_boundary import BoundaryCatalog, Window, require
from pet_display_source_audit import palette_audit, candidate_image
from stoneage_pet_preview_timing import preview_timing, R101_RECEIPT_BLOB

COLOR_SOURCES={'tw85_r8','tw85_r9','tw85_r10','tw85_r9_residual','tw85_r10_residual','tw85_r10_boundary_residual'}


def checked_timing(o,tick_ms=None):
    plan=dict(o)
    if o['source']=='tw10' and o['scope']=='FULL_TW10_SEQUENCE':
        plan['scope']='FULL_TW10_SOURCE_SEQUENCE'
    return preview_timing(plan,fixed_ms=100,tw10_tick_ms=tick_ms)


class DisplayCatalog(BoundaryCatalog):
    def __init__(self,*args,candidate_color=False,tick_ms=None,r101=None,**kwargs):
        require(type(candidate_color) is bool,'display policy')
        if tick_ms is not None:
            require(type(tick_ms) is int and 1<=tick_ms<=250 and r101 is not None,'explicit tick and receipt required')
            raw=r101.read_bytes()
            require(sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==R101_RECEIPT_BLOB,'R101 identity')
            d=json.loads(raw)['compiled_contract']
            require(d['positive_frame_count_ticks']=='max(1, floor(duration / (16 * frame_count)))' and d['tick_milliseconds_proven'] is False,'R101 contract')
        self.candidate_color=candidate_color;self.tick_ms=tick_ms;self.palette=None
        super().__init__(*args,**kwargs)
        try:
            if candidate_color:
                self.palette=palette_audit(self.residual_dir,return_palette=True)[1]
            for r in self.records.values():
                for o in r['options']:checked_timing(o,self.tick_ms)
        except BaseException:
            self.close();raise

    def frame(self,h,option,index):
        im=super().frame(h,option,index)
        o=self.records[h]['options'][option]
        if self.candidate_color and o['source'] in COLOR_SOURCES:
            return candidate_image(im,self.palette)
        return im


class DisplayWindow(Window):
    def __init__(self,root,catalog):
        super().__init__(root,catalog)
        for widget in root.winfo_children():
            if widget.winfo_class()=='TLabel' and str(widget.cget('text')).startswith('100ms/帧'):
                widget.configure(text='来源合格时使用TW10倒计数×自选tick；其余100ms/帧。候选配色非原版渲染。')

    def draw(self):
        super().draw()
        o=self.catalog.records[self.h]['options'][self.option]
        t=checked_timing(o,self.catalog.tick_ms);self.INTERVAL=t['interval_ms']
        suffix=' | '+t['mode']+' '+str(self.INTERVAL)+'ms'
        if self.catalog.candidate_color and o['source'] in COLOR_SOURCES:
            suffix+=' | 候选配色/上下翻转/0透明，非原版渲染'
        self.status.set(self.status.get()+suffix)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('r123','baseline','late_directory','hf74'):p.add_argument(n,type=Path)
    p.add_argument('--candidate-color',action='store_true');p.add_argument('--allow-bounded',action='store_true')
    p.add_argument('--tw10-tick-ms',type=int);p.add_argument('--r101',type=Path)
    a=p.parse_args();c=DisplayCatalog(a.r123,a.baseline,a.late_directory,a.hf74,candidate_color=a.candidate_color,tick_ms=a.tw10_tick_ms,r101=a.r101,allow_bounded=a.allow_bounded)
    try:
        import tkinter as tk
        root=tk.Tk();DisplayWindow(root,c);root.mainloop()
    finally:c.close()


if __name__=='__main__':main()
