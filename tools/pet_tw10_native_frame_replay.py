"""Bounded TW10 native x86 replay of real SPR records and original ADRN metadata.

Only authenticated original selector, duration normalizer, bitmap-offset helper,
and bounded render dispatch paths run in Unicorn. Sound and final special
rectangle draw endpoints are intercepted, not played or drawn. No original bytes are included in the output.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import zipfile

from pet_tw10_battle_selector_source import MEMBERS, ARCHIVE_SHA, require, sha
from pet_tw10_battle_asset_join import RD

BASE=0x400000
OBJ=0x200000
ANIMS=0x300000
FRAMES=0x310000
PTR=0x350000
STACK=0x200ff00
HALT=0x2010000
TABLE=0x1156cf0
ADRN=0x74bee0
SOUND=0x446390
SENTINEL=0xffffffff
GROUPS=(100102,100297,100410)
WINDOWS=((0x43c380,0x43c5b8),(0x40e995,0x40e9c4),
         (0x40e4e0,0x40e528),(0x441010,0x44106b),
         (0x40e690,0x40e6a6),(0x40e725,0x40e72b),
         (0x4406c0,0x4406cd),(0x440689,0x4406ac),(0x440b20,0x440ba8),
         (0x4409a3,0x440a66))
PINS={**MEMBERS,'source/data/adrn_1.bin':RD['source/data/adrn_1.bin']}


def load_inputs(args):
    if args.archive:
        with args.archive.open('rb') as f:
            require(hashlib.file_digest(f,'sha256').hexdigest()==ARCHIVE_SHA,'archive hash')
        with zipfile.ZipFile(args.archive) as z:
            require(len(z.infolist())==379 and z.testzip() is None,'ZIP CRC')
            data={n:z.read(n) for n in PINS}
    else:
        data={n:(args.source_dir/n.removeprefix('source/')).read_bytes() for n in PINS}
    for name,b in data.items():
        require((len(b),sha(b))==PINS[name],name+' fingerprint')
    return data


def parse_groups(index,spr):
    out={}
    rows=list(struct.iter_unpack('<IIH2x',index))
    for j,(g,off,n) in enumerate(rows):
        if g not in GROUPS: continue
        start=off; records=[]
        limit=rows[j+1][1] if j+1<len(rows) else len(spr)
        for _ in range(n):
            begin=off
            d,a,t,c=struct.unpack_from('<HHII',spr,off); off+=12
            require(c>0 and off+10*c<=limit,'frame extent')
            f=list(struct.iter_unpack('<IhhH',spr[off:off+10*c])); off+=10*c
            records.append(dict(direction=d,action=a,duration=t,frames=f,sha256=sha(spr[begin:off])))
        require(off==limit,'group extent')
        require(len({(x['direction'],x['action']) for x in records})==n,'duplicate pair')
        out[g]=dict(records=records,sha256=sha(spr[start:off]))
    require(set(out)==set(GROUPS),'target groups')
    return out


def source_metadata(raw, groups):
    ids={f[0] for g in groups.values() for row in g['records'] for f in row['frames'] if f[0]!=SENTINEL}
    found={}
    for i in range(0,len(raw),80):
        b=struct.unpack_from('<I',raw,i)[0]
        if b in ids:
            require(b not in found and b<130000,'ADRN identity')
            found[b]=raw[i:i+80]
    require(set(found)==ids,'ADRN coverage')
    return found


def pair(records,d,a):
    return next((i for i,r in enumerate(records) if (r['direction'],r['action'])==(d,a)),0)


def offsets(meta,bitmap):
    return (0,0) if bitmap==SENTINEL else (struct.unpack_from('<h',meta[bitmap],12)[0],struct.unpack_from('<h',meta[bitmap],16)[0])


class Native:
    def __init__(self,exe,meta):
        import unicorn as uni
        import unicorn.x86_const as reg
        self.uni=uni; self.reg=reg
        self.u=uni.Uc(uni.UC_ARCH_X86,uni.UC_MODE_32)
        self.pages=set(); self.sound=[]; self.helper=[]; self.special_draw=[]; self.allowed=set(); self.stop=None
        self.map(BASE,0x70000)
        self.u.mem_write(BASE,exe)
        for start,size in ((OBJ,0x1000),(ANIMS,0x1000),(FRAMES,0x40000),(PTR,0x1000),
                           (STACK-0xff00,0x11000),(TABLE,0x8000),(0x181de60,0x100),
                           (0x1813e38,0x100)):
            self.map(start,size)
        for b,row in meta.items():
            loc=ADRN+b*80; self.map(loc,80); self.u.mem_write(loc,row)
        self.u.hook_add(uni.UC_HOOK_CODE,self.hook)

    def map(self,address,size):
        for p in range(address&~4095,(address+size+4095)&~4095,4096):
            if p not in self.pages:
                self.u.mem_map(p,4096); self.pages.add(p)

    def word(self,address):
        return struct.unpack('<I',self.u.mem_read(address,4))[0]

    def signed(self,address):
        return struct.unpack('<i',self.u.mem_read(address,4))[0]

    def put(self,address,value):
        self.u.mem_write(address,struct.pack('<I',value&0xffffffff))

    def reg_read(self,name):
        return self.u.reg_read(getattr(self.reg,'UC_X86_REG_'+name))

    def reg_write(self,name,value):
        self.u.reg_write(getattr(self.reg,'UC_X86_REG_'+name),value&0xffffffff)

    def hook(self,u,address,size,data):
        if address==self.stop:
            u.emu_stop(); return
        if address==SOUND and 'selector' in self.allowed:
            sp=self.reg_read('ESP'); ret,n,x,y=struct.unpack('<IIII',u.mem_read(sp,16))
            self.sound.append([n,x,y,self.word(getattr(self,'selector_actor',OBJ)+0x80)])
            self.reg_write('EAX',0); self.reg_write('ESP',sp+4); self.reg_write('EIP',ret)
            return
        if address==0x40a070 and 'render_dispatch' in self.allowed:
            sp=self.reg_read('ESP'); ret,rect,flag,mode=struct.unpack('<IIII',u.mem_read(sp,16))
            self.special_draw.append(dict(rect=list(struct.unpack('<iiii',u.mem_read(rect,16))),flag=flag,mode=mode))
            self.reg_write('EAX',0); self.reg_write('ESP',sp+4); self.reg_write('EIP',ret)
            return
        w={'selector':WINDOWS[:1]+WINDOWS[2:3],
           'normalize':WINDOWS[1:2],
           'forced_cache_probe':WINDOWS[3:7],
           'render_dispatch':WINDOWS[7:9],
           'actor_queue':WINDOWS[9:],
           'marker_gate':((0x4374a2,0x4374ae),),
           'marker_clear':((0x43783e,0x437844),),
           # Exact contiguous original predecessors + their direct selector call,
           # independently located by #857. These are slices, not full states.
           'battle_selector_handoff':((0x436738,0x436754),(0x43745f,0x43746e),
                                      (0x43abeb,0x43abff),(0x43b47e,0x43b492)),
           # State 2 direct, no-helper path. The other branches are stops,
           # not silently stubbed calls or executed gameplay.
           'state2_no_helper':((0x43732e,0x43735b),(0x437420,0x437428),
                               (0x43745f,0x43746e)),
           'state2_coordinate_helper':((0x43fe10,0x43fed3),),
           # Only the branch with the optional object/stream helpers bypassed.
           'state2_coordinate_path':((0x43732e,0x4373b6),(0x4373c3,0x4373d4),
                                     (0x4373d9,0x437428),(0x43745f,0x43746e)),
           # Actual object helper continuation after the allocator returns.
           # No allocator invocation or jump-table bytes are executed.
           'state2_object_init':((0x43359d,0x43361d),),
           # Original stream look-ahead wrapper only; parser entry is a
           # controlled stop, never admitted to this execution window.
           'state2_stream_wrapper':((0x43b700,0x43b72f),),
           'state2_stream_parser':((0x435f30,0x435fb1),),
           'state2_stream_call':((0x4373d4,0x4373d9),),
           # Original B callback ordinary/control ring copies and U flag.
           # P/A formatted-reader call paths are deliberately not admitted.
           'battle_receive_copy':((0x432c70,0x432cbe),(0x432ce2,0x432ce6),
                                  (0x432d25,0x432d73)),
           # Original consumer copy slice; stop before unrelated UI code.
           'battle_receive_consume':((0x404f54,0x404fa3),),
           'battle_command_preparation':((0x436410,0x436502),),
           'battle_first_command_helper':((0x4362f0,0x4362f5),(0x4370b0,0x4370de)),
           'battle_first_table_and_reader':((0x4362cd,0x4362f0),(0x4362f5,0x43631b)),
           'battle_d_handler_probe':((0x436607,0x436754),),
           # Only direct, decoded successors of the D selector return. Stop
           # at common processing, any nested call or any earlier reader.
           'battle_d_return':((0x436754,0x436ee9),),
           # Independent index-1 controls. No implicit D continuation.
           'battle_outer_control':((0x436d65,0x436dbd),),
           'battle_registration_prefix':((0x43b730,0x43b7f2),),
           'battle_outer_prefix':((0x4362b0,0x4362cd),),
           'battle_outer_helper':((0x436110,0x436230),),
           # Separate synthetic shared-entry controls. Never call the next
           # helper or the later queue/sort operations.
           'battle_common_link':((0x436ee9,0x436f28),(0x436f30,0x436f3b)),
           'battle_d_object_helper_entry':((0x433590,0x43359d),),
           'battle_d_allocator':((0x4010a0,0x401167),),
           'battle_d_recalc':((0x433af0,0x433d00),)}
        require(any(lo<=address and address+size<=hi for k in self.allowed for lo,hi in w[k]),'instruction escape '+hex(address))
        if address==0x40e4e0:
            sp=self.reg_read('ESP')
            self.helper.append([self.word(sp+4),self.word(getattr(self,'selector_actor',OBJ)+0x14c)])

    def run(self,start,end,allowed,limit=4000):
        self.allowed=set(allowed); self.stop=end
        self.u.emu_start(start,end,count=limit)
        require(self.reg_read('EIP')==end,'instruction budget/stop '+hex(start))

    def normalize(self,duration,n):
        self.u.mem_write(ANIMS,struct.pack('<HHIII',0,0,duration,n,FRAMES))
        self.put(PTR,ANIMS)
        for reg,val in [('ESI',PTR),('EDI',0),('EDX',ANIMS)]: self.reg_write(reg,val)
        self.run(0x40e995,0x40e9c4,['normalize'],100)
        result=self.word(ANIMS+4)
        require(result==max(1,duration//(16*n)),'native duration mismatch')
        return result

    def install_group(self,g,records,ticks):
        self.u.mem_write(TABLE+(g-100000)*8,struct.pack('<H2xI',len(records),ANIMS))
        p=FRAMES
        for i,(r,t) in enumerate(zip(records,ticks)):
            fs=r['frames']
            self.u.mem_write(ANIMS+16*i,struct.pack('<HHIII',r['direction'],r['action'],t,len(fs),p))
            for b,x,y,w in fs:
                self.u.mem_write(p,struct.pack('<IhhHH',b,x,y,w,0)); p+=12
        require(p<FRAMES+0x40000,'expanded group memory')

    def reset(self,g,d,a):
        self.u.mem_write(OBJ,bytes(0x1000))
        for k,v in {0x18:320,0x1c:240,0x80:7777,0x124:g,0x128:0,0x12c:a,0x134:d}.items():
            self.put(OBJ+k,v)

    def selector_call(self,speed,once,*,actor=OBJ,stack=STACK):
        # Controlled call only. A real caller uses selector_from_stack directly.
        self.u.mem_write(stack,struct.pack('<IIII',HALT,actor,speed,once))
        self.reg_write('ESP',stack)
        return self.selector_from_stack(actor,HALT)

    def selector_from_stack(self,actor,ret):
        sp=self.reg_read('ESP')
        require((self.word(sp),self.word(sp+4))==(ret,actor),'selector stack identity')
        saved={k:self.reg_read(k) for k in ('ESI','EBX','EDI','EBP')}
        previous=getattr(self,'selector_actor',OBJ)
        self.selector_actor=actor
        self.sound=[]; self.helper=[]
        try:
            self.run(0x43c380,ret,['selector'])
        finally:
            self.selector_actor=previous
        require(self.reg_read('ESP')==sp+4 and all(self.reg_read(k)==v for k,v in saved.items()),
                'selector return stack/registers')
        return dict(bitmap=self.word(actor+0x80),index=self.word(actor+0x13c),
                    countdown=self.word(actor+0x140),marker=self.word(actor+0x14c),
                    x=self.signed(actor+0x144),y=self.signed(actor+0x148),
                    ret=self.reg_read('EAX'),sound=self.sound[:],helper=self.helper[:])

    def marker_gate(self):
        self.reg_write('ESI',OBJ); self.reg_write('EBP',0)
        # The two possible exits are selected by the original comparison.
        # The expected exit is outside the admitted block. Any other exit fails closed.
        self.run(0x4374a2,0x4374ae if self.word(OBJ+0x14c) else 0x43b4b8,['marker_gate'],10)
        return self.reg_read('EIP')

    def clear_marker(self):
        self.reg_write('ESI',OBJ); self.reg_write('EBP',0)
        self.run(0x43783e,0x437844,['marker_clear'],2)
        require(self.word(OBJ+0x14c)==0,'native marker clear')

    def forced_cache_probe(self,warm=False):
        # Deliberately enter the normal-bitmap subpath, bypassing its high-bit gate.
        # This is a negative diagnostic, NOT the sentinel's normal dispatch.
        # 0xffffffff*8 wraps to the dword immediately before the table.
        self.put(0x181de60,int(warm))
        self.reg_write('ESI',SENTINEL); self.reg_write('ESP',STACK)
        stop=0x4406cd if warm else 0x440745
        self.run(0x4406c0,stop,['forced_cache_probe'],100)
        return dict(cache_word=int(warm),return_eax=self.reg_read('EAX'),
                    exit_va=hex(self.reg_read('EIP')),draw_continuation=warm,forced_entry=True)

    def actor_queue(self):
        # Original object-to-draw-queue insertion branch. Controlled empty queue;
        # EAX is the object, EDI is original constant 1. No actual draw surface.
        self.put(0x1813e30,0)
        queue,order=OBJ+0x900,OBJ+0xa00
        self.u.mem_write(queue,bytes(20)); self.u.mem_write(order,bytes(4))
        for k,v in [('EAX',OBJ),('ECX',queue),('ESI',order),('EDI',1)]: self.reg_write(k,v)
        self.run(0x4409a3,0x440a66,['actor_queue'],100)
        n=struct.unpack('<H',self.u.mem_read(0x1813e30,2))[0]
        require(n in (0,1),'queue count')
        raw=bytes(self.u.mem_read(queue,20))
        result=dict(queued=bool(n),entry=list(struct.unpack('<iiIII',raw)) if n else None)
        require(n or raw==bytes(20),'skipped queue changed')
        return result

    def render_dispatch(self,bitmap):
        self.special_draw=[]
        # Two packed draw coordinates in synthetic queue memory; actual draw call intercepted.
        self.u.mem_write(OBJ+0x800,struct.pack('<II',0x000a0014,0x001e0028))
        self.reg_write('EDI',OBJ+0x800); self.reg_write('ESI',bitmap); self.reg_write('ESP',STACK)
        end=0x440745 if bitmap&0x80000000 else 0x4406ac
        self.run(0x440689,end,['render_dispatch'],100)
        expected=[dict(rect=[10,30,20,40],flag=SENTINEL,mode=0)] if bitmap==SENTINEL else []
        require(self.special_draw==expected,'render dispatch mismatch')
        return dict(bitmap=bitmap,exit_va=hex(self.reg_read('EIP')),special_draw_calls=self.special_draw[:])


def reference_call(state,frames,tick,meta,speed,once):
    s=state.copy(); s.update(ret=0,sound=[],helper=[])
    if s['countdown']:
        s['countdown']-=1; return s
    interval=speed or tick
    s['countdown']=interval
    if s['index']>=len(frames):
        if once:
            s.update(countdown=255,ret=1); return s
        s['index']=0
    b,x,y,w=frames[s['index']]
    if 0<w<10000: s['sound']=[[w,320,240,s['bitmap']]]
    if w>=10000: s['marker']=w
    s['helper']=[[b,s['marker']]]
    ox,oy=offsets(meta,b)
    s.update(bitmap=b,x=x+ox,y=y+oy,index=s['index']+1,countdown=interval-1)
    return s


def run_case(machine,g,records,ticks,meta,d,a,once=1,speed=0,limit=None):
    index=pair(records,d,a); row=records[index]; frames=row['frames']; tick=ticks[index]
    machine.reset(g,d,a)
    reference=dict(bitmap=7777,index=0,countdown=0,marker=0,x=0,y=0,ret=0,sound=[],helper=[])
    trace=[]; calls=[]; gates=[]; native_markers=[]; queue_trace=[]
    total=limit or (speed or tick)*len(frames)+1
    for number in range(1,total+1):
        want=reference_call(reference,frames,tick,meta,speed,once)
        got=machine.selector_call(speed,once)
        require(got==want,'source replay mismatch '+str((g,d,a,number,got,want)))
        if got['helper'] or got['ret']:
            trace.append(dict(call=number,**got))
        if got['helper']:
            q=machine.actor_queue()
            expected=dict(queued=got['bitmap']!=SENTINEL,entry=None if got['bitmap']==SENTINEL else [320+got['x'],240+got['y'],got['bitmap'],OBJ,0])
            require(q==expected,'original actor queue mismatch '+str((g,d,a,number,q,expected)))
            queue_trace.append(dict(call=number,bitmap=got['bitmap'],**q))
        if got['sound']: calls.extend([[number,*x] for x in got['sound']])
        if not got['ret']:
            gate=machine.marker_gate()
            require(gate==(0x4374ae if got['marker'] else 0x43b4b8),'native marker gate')
            gates.append(bool(got['marker']))
        if got['marker']:
            native_markers.append([number,got['marker']])
            # Invoke only the observed consumer clear instruction, not the intervening battle logic.
            machine.clear_marker(); want['marker']=0
        reference=want
    require(bool(reference['ret'])==bool(once and limit is None),'completion')
    return dict(graphic=g,direction=d,action=a,selected_sequence=index,segment_sha256=row['sha256'],
                source_countdown=tick,speed_override=speed,once=once,calls=total,
                selected_positions=sum(bool(x['helper']) for x in trace),
                sound_calls=calls,marker_calls=native_markers,marker_gate_true=sum(gates),
                final=reference,trace=trace,queue_trace=queue_trace)


def replay(data):
    exe=data['source/sa_3.exe']
    groups=parse_groups(data['source/data/spradrn_1.bin'],data['source/data/spr_1.bin'])
    meta=source_metadata(data['source/data/adrn_1.bin'],groups)
    native=Native(exe,meta)
    cases=[]; norm_count=0
    for g in GROUPS:
        records=groups[g]['records']
        ticks=[native.normalize(r['duration'],len(r['frames'])) for r in records]
        norm_count+=len(ticks)
        native.install_group(g,records,ticks)
        if g==100297:
            for d in range(8): cases.append(run_case(native,g,records,ticks,meta,d,0))
            cases.append(run_case(native,g,records,ticks,meta,0,0,once=0,limit=49))
            cases.append(run_case(native,g,records,ticks,meta,0,0,speed=1))
            cases.append(run_case(native,g,records,ticks,meta,99,99))
        elif g==100102:
            for a in (10,8): cases.append(run_case(native,g,records,ticks,meta,6,a))
        else:
            cases.append(run_case(native,g,records,ticks,meta,0,0))
    require(len(cases)==14 and norm_count==264,'case coverage')
    # Independent boundary probes after real frame-to-queue comparisons.
    queue_boundaries=[]
    for bitmap,state,flags,expected in [(SENTINEL,0,0,False),(0,0,0,False),(99,0,0,False),(100,0,0,True),
                                        (0xfffffffe,0,0,True),(109539,1,0,False),(109539,0,2,False),(109539,0,0,True)]:
        native.reset(100297,0,0)
        native.put(OBJ+0x80,bitmap); native.put(OBJ+0x24,state); native.put(OBJ+0x84,flags)
        q=native.actor_queue(); require(q['queued']==expected,'queue boundary')
        queue_boundaries.append(dict(bitmap=bitmap,state=state,flags=flags,**q))
    cold=native.forced_cache_probe(False)
    warm=native.forced_cache_probe(True)
    dispatch=[native.render_dispatch(x) for x in (109539,0x80000000,SENTINEL)]
    return dict(schema='stoneage.pet.tw10.native-frame-replay.r1',inputs={n:dict(bytes=len(b),sha256=sha(b)) for n,b in data.items()},
                group_hashes={str(g):v['sha256'] for g,v in groups.items()},normalized_headers=norm_count,
                adr_records=len(meta),cases=cases,forced_cold_cache_probe=cold,forced_warm_pre_table_word_probe=warm,actual_render_dispatch=dispatch,actor_queue_boundaries=queue_boundaries,
                actual_actor_queue_replays=sum(len(c['queue_trace']) for c in cases),
                actual_actor_queue_skips=sum(not q['queued'] for c in cases for q in c['queue_trace']),
                source_windows=[dict(start_va=s,end_va_exclusive=e,sha256=sha(exe[s-BASE:e-BASE])) for s,e in WINDOWS],
                original_x86_bounded_execution=True,original_loader_full_execution=False,
                sound_endpoint_intercepted=True,special_draw_endpoint_intercepted=True,actual_sound_playback=False,actual_screen_draw=False,
                marker_consumer_full_execution=False,original_tick_milliseconds_verified=False,
                same_deployment_recovered25=False,official_pet_identity_verified=False,npc_locked=True)


def main():
    p=argparse.ArgumentParser()
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument('--archive',type=Path); g.add_argument('--source-dir',type=Path)
    p.add_argument('--write',type=Path,required=True)
    args=p.parse_args()
    report=replay(load_inputs(args))
    args.write.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print('TW10_NATIVE_FRAME_REPLAY_PASS',len(report['cases']),report['normalized_headers'],report['adr_records'])
    print('ACTOR_QUEUE',report['actual_actor_queue_replays'],report['actual_actor_queue_skips'],report['actor_queue_boundaries'])
    print('RENDER_DISPATCH',report['actual_render_dispatch'])
    print('FORCED_COLD_CACHE',report['forced_cold_cache_probe'],'FORCED_WARM_PRE_TABLE',report['forced_warm_pre_table_word_probe'])


if __name__=='__main__':
    main()
