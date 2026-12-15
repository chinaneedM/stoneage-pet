"""Opt-in candidate color and TW10 source-countdown visual preview."""
import argparse
import json
from pathlib import Path
from pet_visual_catalog_boundary import BoundaryCatalog, Window, require
from pet_visual_catalog_pairs import PAIR_SOURCES, pair_reference, read_pair
from pet_display_source_audit import palette_audit, candidate_image, verify_r101
from stoneage_pet_preview_timing import preview_timing
from pet_visual_catalog_relation_query import RelationIndex, read_receipt, describe
from pet_visual_catalog_partial import PartialWindow, targets, partial_plan
from pet_visual_catalog_launch import preflight

COLOR_SOURCES=PAIR_SOURCES | {'tw85_r8','tw85_r9','tw85_r10','tw85_r9_residual','tw85_r10_residual','tw85_r10_boundary_residual'}

# Exact currently pinned PC-carrier lanes, not an official-release certification.
# Do not accept a new lane merely because its label begins with "tw" or "cn".
PC_CARRIER_LANES=frozenset({
    'tw10','cn50','cn85','tw85_grid','tw85_r4','tw85_r6','tw85_r7',
    'tw85_r8','tw85_r9','tw85_r10','tw85_r9_residual','tw85_r10_residual',
    'tw85_r10_boundary_residual',
})


def require_pc_carrier(option):
    source=option.get('source')
    require(type(source) is str and source in PC_CARRIER_LANES,
            'unadmitted PC carrier lane')
    return source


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
            verify_r101(r101)
        self.candidate_color=candidate_color;self.tick_ms=tick_ms;self.palette=None
        super().__init__(*args,**kwargs)
        try:
            if candidate_color:
                self.palette=palette_audit(self.residual_dir,return_palette=True,catalog=self)[1]
            self.relation_index=RelationIndex(read_receipt(),self.hf74,self.records)
            for r in self.records.values():
                for o in r['options']:
                    require_pc_carrier(o)
                    checked_timing(o,self.tick_ms)
        except BaseException:
            self.close();raise

    def frame(self,h,option,index):
        require(h in self.records,'unknown resource')
        choices=self.records[h]['options']
        require(type(option) is int and 0<=option<len(choices),'option unavailable')
        o=choices[option]
        require_pc_carrier(o)
        im=super().frame(h,option,index)
        if self.candidate_color and o['source'] in PAIR_SOURCES:
            ref = pair_reference(self.late, h, o, index)
            return read_pair(self.late, ref, im)[0]
        if self.candidate_color and o['source'] in COLOR_SOURCES:
            return candidate_image(im,self.palette)
        return im


class DisplayWindow(Window):
    def __init__(self,root,catalog):
        super().__init__(root,catalog)
        for widget in root.winfo_children():
            if widget.winfo_class()=='TLabel' and str(widget.cget('text')).startswith('100ms/帧'):
                widget.configure(text='来源合格时使用TW10倒计数×自选tick；其余100ms/帧。候选配色非原版渲染。PC保存载体候选，非官服认证。')

    def frame_status(self,o):
        t=checked_timing(o,self.catalog.tick_ms);self.INTERVAL=t['interval_ms']
        suffix=' | '+t['mode']+' '+str(self.INTERVAL)+'ms'
        if self.catalog.candidate_color and o['source'] in COLOR_SOURCES:
            suffix+=' | 候选配色/上下翻转/0透明，非原版渲染'
        return super().frame_status(o)+suffix


class RelationWindow(DisplayWindow):
    """Keep relationship metadata separate from selected source action and pixels."""
    def __init__(self,root,catalog):
        import tkinter as tk
        from tkinter import ttk
        self.relation_text=None
        super().__init__(root,catalog)
        panel=ttk.LabelFrame(root,text='直接外观关系（原记录不合并）')
        panel.grid(row=6,column=0,columnspan=2,sticky='ew')
        panel.columnconfigure(0,weight=1)
        self.relation_text=tk.Text(panel,height=8,wrap='word',state='disabled')
        scrollbar=ttk.Scrollbar(panel,orient='vertical',command=self.relation_text.yview)
        self.relation_text.configure(yscrollcommand=scrollbar.set)
        self.relation_text.grid(row=0,column=0,sticky='ew')
        scrollbar.grid(row=0,column=1,sticky='ns')
        self._relation_text('选择资源后查看直接关系；不自动切换来源。')

    def _relation_text(self,message):
        if self.relation_text is not None:
            self.relation_text.configure(state='normal')
            self.relation_text.delete('1.0','end')
            self.relation_text.insert('1.0',message)
            self.relation_text.configure(state='disabled')

    def refresh(self):
        super().refresh()
        self._relation_text('选择资源后查看直接关系；不自动切换来源。')

    def select_resource(self,h):
        super().select_resource(h)
        labels=list(self.options['values'])
        self.options['values']=[label+' | '+o['scope']
                                for label,o in zip(labels,self.catalog.records[h]['options'])]
        self._relation_text(describe(self.catalog.relation_index.lookup(h)))


class InspectionWindow(RelationWindow):
    """A separate manual inspector; no partial positions enter catalog options."""
    def __init__(self,root,catalog):
        from tkinter import ttk
        self.partial_popup=None
        self.partial_button=None
        self.partial_targets=targets(catalog)
        super().__init__(root,catalog)
        self.partial_button=ttk.Button(root,text='逐帧查阅残缺来源（非播放）',command=self.open_partial,state='disabled')
        self.partial_button.grid(row=7,column=0,columnspan=2,sticky='ew')

    def _close_partial(self):
        popup,self.partial_popup=self.partial_popup,None
        if popup is not None and popup.winfo_exists():popup.destroy()

    def refresh(self):
        self._close_partial()
        super().refresh()
        if self.partial_button is not None:self.partial_button.configure(state='disabled')

    def select_resource(self,h):
        self._close_partial()
        super().select_resource(h)
        if self.partial_button is not None:
            self.partial_button.configure(state='normal' if h in self.partial_targets else 'disabled')

    def open_partial(self):
        import tkinter as tk
        require(self.h in self.partial_targets,'no partial source for selection')
        self.stop()
        self._close_partial()
        gid=self.partial_targets[self.h]
        plan=partial_plan(self.catalog,gid,self.catalog.hf74[gid],self.catalog.records[self.h]['graphics'])
        popup=tk.Toplevel(self.root);self.partial_popup=popup
        try:
            inspector=PartialWindow(popup,self.catalog,plan)
        except BaseException:
            self._close_partial()
            raise
        popup.protocol('WM_DELETE_WINDOW',self._close_partial)
        return inspector


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('r123','baseline','late_directory','hf74'):p.add_argument(n,type=Path)
    p.add_argument('--candidate-color',action='store_true',
                   help='使用 R4/R6/R7 逐帧核对的候选彩图和 R8/R9/R10 候选映射')
    p.add_argument('--allow-bounded',action='store_true')
    p.add_argument('--tw10-tick-ms',type=int);p.add_argument('--r101',type=Path)
    p.add_argument('--preflight-only',action='store_true')
    a=p.parse_args()
    report=preflight(a.r123,a.baseline,a.late_directory,a.hf74,r101=a.r101,tick_ms=a.tw10_tick_ms)
    if a.preflight_only or not report['ready_for_verified_load']:
        print(json.dumps(report,ensure_ascii=True,sort_keys=True,indent=2))
        return 0 if report['ready_for_verified_load'] else 2
    c=DisplayCatalog(a.r123,a.baseline,a.late_directory,a.hf74,candidate_color=a.candidate_color,tick_ms=a.tw10_tick_ms,r101=a.r101,allow_bounded=a.allow_bounded)
    try:
        import tkinter as tk
        root=tk.Tk();InspectionWindow(root,c);root.mainloop()
    finally:c.close()


if __name__=='__main__':raise SystemExit(main())
