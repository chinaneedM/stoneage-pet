"""Owner-local visual catalog. No gameplay fields, private exports or species claims."""
import argparse
from collections import Counter
from hashlib import sha256, file_digest
from io import BytesIO
import json
from pathlib import Path
import zipfile
from PIL import Image
from pet_r123_visual_equivalence import PIN, BASELINE, INDEXES, require

def option_seal(resource, option):
    """Bind a loaded option to its exact resource and receipt-derived fields."""
    raw=json.dumps([resource,option],ensure_ascii=True,sort_keys=True,
                   separators=(',',':'),allow_nan=False).encode('ascii')
    return sha256(raw).hexdigest()


class Catalog:
    def __init__(self, archive, baseline):
        with archive.open('rb') as f:
            require(archive.stat().st_size == 194908192 and file_digest(f,'sha256').hexdigest()==PIN,'private archive identity')
        raw=baseline.read_bytes()
        require(sha256(raw).hexdigest()==BASELINE,'baseline identity')
        groups=json.loads(raw)['resource_dossiers']
        self.records={h:dict(names=set(g['labels']),graphics=set(g['graphic_numbers']),options=[],baseline=True) for h,g in groups.items()}
        self.z=zipfile.ZipFile(archive)
        self.assets={}
        self._r123_admissions=set()
        self._practice_tw10={}
        try:
            require(len(self.z.infolist())==len(set(self.z.namelist()))==49414,'archive inventory')
            self._load()
        except BaseException:
            self.close()
            raise

    def close(self):
        self.z.close()

    def _load(self):
        members=set(self.z.namelist())
        for source,filename in INDEXES.items():
            doc=json.loads(self.z.read(filename))
            for key,a in doc['assets'].items():
                key=a.get('output',key)
                meta=(a['sha256'],a.get('pixel_sha256',a.get('decoded_pixel_sha256')),tuple(a['size']),a['mode'])
                require(key not in self.assets or self.assets[key]==meta,'asset metadata mismatch')
                self.assets[key]=meta
            for position,row in enumerate(doc['rows']):
                if source=='tw10':
                    g,h=row['graphic'],row['spr_sha256']
                    seqs=[(s,[f'images/{b}.png' for b in s['frames']],s['source_fields']) for s in row['sequences']]
                else:
                    p=row.get('preview')
                    if not p:
                        continue
                    g,h=p['graphic'],p['spr_sha256']
                    if source=='tw85_grid':
                        s=p['sequence'];seqs=[(s,s['output_paths'],s['source_fields'])]
                    else:
                        seqs=[(p,[f['path'] for f in p['frames']],[f['source_frame_fields'] for f in p['frames']])]
                require(len(h)==64 and all(c in '0123456789abcdef' for c in h),'resource fingerprint')
                rec=self.records.setdefault(h,dict(names=set(),graphics=set(),options=[],baseline=False))
                if rec['baseline']:
                    require(g in rec['graphics'],'baseline graphic mismatch')
                rec['names'].add(row['name']);rec['graphics'].add(g)
                for sequence_index,(seq,paths,fields) in enumerate(seqs):
                    require(len(paths)==len(fields)>0 and all(p in members and p in self.assets for p in paths),'unqualified frames')
                    option=dict(source=source,position=position,name=row['name'],graphic=g,
                        action=seq['action'],direction=seq['direction'],duration_raw=seq['duration_raw'],
                        paths=tuple(paths),scope='FULL_TW10_SEQUENCE' if source=='tw10' else 'PRESERVED_PREVIEW')
                    seal=option_seal(h,option)
                    self._r123_admissions.add(seal)
                    if source=='tw10':
                        key=(row['id'],g,h,sequence_index)
                        require(key not in self._practice_tw10,'duplicate TW10 practice source binding')
                        self._practice_tw10[key]=seal
                    rec['options'].append(option)
        for r in self.records.values():
            r['names']=tuple(sorted(r['names']));r['graphics']=tuple(sorted(r['graphics']))
        self.keys=sorted(self.records,key=lambda h:(not bool(self.records[h]['options']),self.records[h]['names'],h))

    def practice_option(self,binding,graphic):
        """Select one exact admitted practice source; never substitute a carrier."""
        require(isinstance(binding,dict) and set(binding)=={'source','source_id','spr_sha256','sequence_index'},'invalid practice binding')
        h=binding['spr_sha256'];source=binding['source'];sid=binding['source_id'];seq=binding['sequence_index']
        require(isinstance(h,str) and isinstance(sid,str) and type(seq) is int and seq>=0 and type(graphic) is int,'invalid practice identity')
        require(h in self.records,'practice resource unavailable')
        options=self.records[h]['options']
        matches=[]
        if source=='tw10':
            seal=self._practice_tw10.get((sid,graphic,h,seq))
            if seal is not None:
                matches=[i for i,o in enumerate(options) if o['source']=='tw10' and option_seal(h,o)==seal and seal in self._r123_admissions]
        elif source=='hf74':
            for i,o in enumerate(options):
                p=o.get('late_plan')
                if not isinstance(p,dict) or o['scope']!='TW85_STRICT_GRAYSCALE_SEQUENCE':
                    continue
                if o['graphic']==graphic and all(p.get(k)==v for k,v in {**binding,'graphic':graphic}.items()):
                    matches.append(i)
        require(len(matches)==1,'exact practice source unavailable or ambiguous')
        return matches[0]

    def search(self, query='', available_only=False):
        query=query.strip().casefold()
        return [h for h in self.keys if (not available_only or self.records[h]['options']) and
                (not query or query in h or any(query in n.casefold() for n in self.records[h]['names']) or
                 any(query==str(g) for g in self.records[h]['graphics']))]

    def frame(self,h,option,index):
        require(h in self.records,'unknown resource')
        choices=self.records[h]['options']
        require(type(option) is int and 0<=option<len(choices),'option unavailable')
        paths=choices[option]['paths']
        require(type(index) is int and 0<=index<len(paths),'frame range')
        require(option_seal(h,choices[option]) in self._r123_admissions,'R123 option receipt binding')
        p=paths[index];raw=self.z.read(p)
        with Image.open(BytesIO(raw)) as im:
            im.load()
            actual=(sha256(raw).hexdigest(),sha256(im.tobytes()).hexdigest(),im.size,im.mode)
            require(actual==self.assets[p],'frame fingerprint')
            return im.convert('RGBA')

    def summary(self):
        return dict(resources=len(self.records),playable=sum(bool(r['options']) for r in self.records.values()),
                    unavailable=sum(not r['options'] for r in self.records.values()),
                    extra_candidates=sum(not r['baseline'] for r in self.records.values()),
                    options=sum(len(r['options']) for r in self.records.values()),
                    source_options=dict(Counter(o['source'] for r in self.records.values() for o in r['options'])),
                    gameplay_fields_required=False,official_species_count=None)


class Window:
    INTERVAL=100  # explicit modern preview, not original clock
    def __init__(self,root,catalog):
        import tkinter as tk
        from tkinter import ttk
        self.root,self.catalog=root,catalog
        self.pending=None;self.h=None;self.option=None;self.index=0;self.photo=None;self.error=None
        self.query=tk.StringVar();self.only=tk.BooleanVar(value=True)
        self.status=tk.StringVar(value='选择资源和来源动作；预览非原版计时')
        self.list=tk.Listbox(root,exportselection=False,width=48,height=20)
        self.list.grid(row=1,column=0,rowspan=5,sticky='nsew')
        entry=ttk.Entry(root,textvariable=self.query);entry.grid(row=0,column=0,sticky='ew')
        ttk.Checkbutton(root,text='仅有可播放画面',variable=self.only,command=self.refresh).grid(row=0,column=1)
        self.options=ttk.Combobox(root,state='readonly',width=60);self.options.grid(row=1,column=1,sticky='ew')
        self.canvas=tk.Canvas(root,width=420,height=340,bg='#243648',highlightthickness=0);self.canvas.grid(row=2,column=1)
        self.play_button=ttk.Button(root,text='播放 / 暂停',command=self.toggle);self.play_button.grid(row=3,column=1)
        ttk.Label(root,textvariable=self.status,wraplength=420).grid(row=4,column=1)
        ttk.Label(root,text='100ms/帧居中预览，大图缩放；非原版计时、调色或战斗动作映射').grid(row=5,column=1)
        root.title('石器时代 · 原版宠物外观资源目录');root.columnconfigure(0,weight=1);root.columnconfigure(1,weight=1)
        self.query.trace_add('write',lambda *_:self.refresh())
        self.list.bind('<<ListboxSelect>>',self.selected)
        self.options.bind('<<ComboboxSelected>>',lambda _:self.select_option(self.options.current()))
        root.protocol('WM_DELETE_WINDOW',self.close)
        self.refresh()

    def stop(self):
        if self.pending is not None:
            self.root.after_cancel(self.pending);self.pending=None

    def refresh(self):
        self.stop();self.h=None;self.option=None;self.photo=None;self.canvas.delete('all')
        self.error=None;self.index=0
        self.options.set('');self.options['values']=();self.list.delete(0,'end')
        self.visible=self.catalog.search(self.query.get(),self.only.get())
        for h in self.visible:
            r=self.catalog.records[h]
            self.list.insert('end',(' / '.join(r['names']) or '未命名')+' | '+','.join(map(str,r['graphics']))+' | '+h[:8])
        self.status.set(f'{len(self.visible)} 组资源（不是宠物总数）')

    def selected(self,_=None):
        if self.list.curselection():self.select_resource(self.visible[self.list.curselection()[0]])

    def select_resource(self,h):
        self.stop();self.h=h;self.option=None;self.index=0;self.photo=None;self.canvas.delete('all');self.options.set('')
        self.error=None
        r=self.catalog.records[h]
        self.options['values']=[f"{o['source']} #{o['position']} {o['name']} 图{o['graphic']} 动作{o['action']} 方向{o['direction']} ({len(o['paths'])}帧)" for o in r['options']]
        self.status.set(f'{h[:16]} | {len(r["options"])} 个来源动作；请选择' if r['options'] else f'{h[:16]} | 当前无可验证画面，不替代资源')

    def select_option(self,option):
        self.stop();require(self.h is not None and type(option) is int and 0<=option<len(self.catalog.records[self.h]['options']),'option unavailable')
        self.option=option;self.index=0;self.draw()

    @staticmethod
    def fitted(im):
        result=im.copy()
        result.thumbnail((420,340),Image.Resampling.NEAREST)
        return result

    def frame_status(self,o):
        return f'{o["source"]} {o["scope"]} | {self.index+1}/{len(o["paths"])} | duration_raw={o["duration_raw"]}'

    def draw(self):
        from PIL import ImageTk
        try:
            im=self.fitted(self.catalog.frame(self.h,self.option,self.index))
            status=self.frame_status(self.catalog.records[self.h]['options'][self.option])
            self.photo=ImageTk.PhotoImage(im,master=self.root)
            self.canvas.delete('all');self.canvas.create_image(210,170,image=self.photo)
            self.status.set(status)
            self.error=None
        except Exception as e:
            # Do not let Play skip a failed frame. Re-selecting an action
            # starts verification at its first frame, including after a timer error.
            self.stop()
            self.error=e
            self.option=None
            self.index=0
            self.options.set('')
            self.photo=None
            self.canvas.delete('all')
            self.status.set('画面验证失败，请重新选择动作。'+str(e))
            raise

    def tick(self):
        self.pending=None
        if self.option is None:return
        self.index=(self.index+1)%len(self.catalog.records[self.h]['options'][self.option]['paths'])
        self.draw();self.pending=self.root.after(self.INTERVAL,self.tick)

    def toggle(self):
        if self.pending is not None:self.stop()
        elif self.option is not None:self.pending=self.root.after(self.INTERVAL,self.tick)

    def close(self):
        self.stop();self.root.destroy()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('r123',type=Path);p.add_argument('baseline',type=Path);p.add_argument('--audit',action='store_true')
    a=p.parse_args();c=Catalog(a.r123,a.baseline)
    try:
        if a.audit:
            print(json.dumps(c.summary(),sort_keys=True));return
        import tkinter as tk
        root=tk.Tk();Window(root,c);root.mainloop()
    finally:c.close()


if __name__=='__main__':main()
