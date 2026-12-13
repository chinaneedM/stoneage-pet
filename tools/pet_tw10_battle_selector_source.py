"""Reproduce derived TW10 battle selector evidence from the private P3H ZIP.

No original bytes are output. Original x86 is inspected, not executed here.
The recovered25 offline pet and TW10 resource are distinct source carriers.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import zipfile

ARCHIVE_SHA = '3a4854adaebef056332cdbd7b1dc1c130c571b11704e3f199f53d03aa31cba24'
MEMBERS = {
    'source/sa_3.exe': (425984, 'cdab9ea049a98bbc96ce93eeaa8b63c688f0c0f0ad8b3183e79d75e47621441a'),
    'source/data/spradrn_1.bin': (5568, '275b64ff55667aec633a7e82e09d65c84141380521f0f2e64c9a28e0d3aa6c25'),
    'source/data/spr_1.bin': (2889630, '53d5b2d40453a30fd1569637ebf0db7b3010542b00970ec83af0295a3b3ae31a'),
}
WINDOWS = (
    (0x4362f0,0x436312),(0x436410,0x436502),(0x436532,0x43653d),
    (0x4368f6,0x436929),(0x436fec,0x4370a9),(0x4370b0,0x4370de),
    (0x437120,0x43715d),(0x437229,0x43732e),(0x43732e,0x4373ae),
    (0x43745f,0x4374bd),(0x437591,0x43766a),(0x437812,0x437844),
    (0x437b81,0x437c10),(0x43abe2,0x43ac14),(0x43b3ef,0x43b4c0),
    (0x43b4c0,0x43b700),(0x40ea1f,0x40ea84),(0x43c508,0x43c5b1),
    (0x40e4e0,0x40e528),(0x446390,0x4463d0),(0x45c9cc,0x45c9ec),
)

def sha(b):
    return hashlib.sha256(b).hexdigest()


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def parse_spr(index, spr):
    require(len(index)%12 == 0, 'index stride')
    rows = list(struct.iter_unpack('<IIH2x', index))
    require(bool(rows) and rows[0][1] == 0, 'first offset')
    require(len({g for g,_,_ in rows}) == len(rows), 'duplicate graphic')
    totals = Counter(); holes = Counter(); words = Counter(); hole_groups = set()
    target = []; examples = {}; pairs = set()
    for k,(g,off,count) in enumerate(rows):
        limit = rows[k+1][1] if k+1 < len(rows) else len(spr)
        require(off < limit <= len(spr), 'group extent')
        for i in range(count):
            start = off
            require(off+12 <= limit, 'header extent')
            d,a,t,n = struct.unpack_from('<HHII',spr,off); off += 12
            require(n > 0 and off+10*n <= limit, 'frame extent')
            frame = list(struct.iter_unpack('<IhhH',spr[off:off+10*n])); off += 10*n
            totals['headers'] += 1; totals['frames'] += n
            h = [(j,f) for j,f in enumerate(frame) if f[0]==0xffffffff]
            if h:
                kind = 'all' if len(h)==n else 'mixed'
                holes[kind+'_headers'] += 1; holes[kind+'_positions'] += len(h)
                hole_groups.add(g); words.update(f[-1] for _,f in h)
                holes['headers_with_marker_on_sentinel'] += int(any(f[-1]>=10000 for _,f in h))
                examples.setdefault(kind,dict(graphic=g,sequence=i,direction=d,action=a,
                    frame_count=n,sentinel_positions=[j for j,_ in h],
                    nonzero_sentinel_words=[[j,f[-1]] for j,f in h if f[-1]]))
            if g==100297:
                require((d,a) not in pairs, 'target duplicate direction/action')
                pairs.add((d,a))
                target.append(dict(sequence=i,direction=d,action=a,duration_raw=t,frames=n,
                    countdown=max(1,t//(16*n)),sentinel_positions=[j for j,_ in h],
                    nonzero_words=[[j,f[-1]] for j,f in enumerate(frame) if f[-1]],
                    segment_sha256=sha(spr[start:off])))
        require(off == limit, 'group does not partition source')
    return dict(groups=len(rows),**totals,sentinel=dict(affected_groups=len(hole_groups),
        **holes,word_counts={str(k):v for k,v in sorted(words.items())},examples=examples),
        target=dict(graphic=100297,headers=len(target),frames=sum(x['frames'] for x in target),
            rows_sha256=sha(json.dumps(target,sort_keys=True,separators=(',',':')).encode()),
            action_counts={str(k):v for k,v in sorted(Counter(x['action'] for x in target).items())},
            attack_rows=[x for x in target if x['action']==0]))


def native_tables(exe):
    # Exact admitted PE has RVA == file offset for all selected text/data windows.
    def u32(va): return struct.unpack_from('<I',exe,va-0x400000)[0]
    def u8(va): return exe[va-0x400000]
    def call(va):
        require(u8(va)==0xe8,'expected direct call')
        return va+5+struct.unpack_from('<i',exe,va-0x400000+1)[0]
    command = {ch:u32(0x436fec+4*u8(0x437050+ord(ch)-2)) for ch in 'HIDB'}
    states = {str(i):u32(0x43b4c0+4*u8(0x43b604+i)) for i in (0,1,2,3,10,11,250,251)}
    calls = {hex(va):call(va) for va in (0x4362f0,0x436410,0x4368f6,0x43724f,
        0x43737e,0x437469,0x43781a,0x437c02,0x43abfa,0x43b48d,0x43c52f,0x43c566)}
    require(command=={'H':0x436532,'I':0x436502,'D':0x436607,'B':0x4368b9},'command dispatch')
    require(states['2']==0x43732e and states['10']==0x437b0b,'state dispatch')
    require(calls['0x437469']==calls['0x437c02']==0x43c380,'selector call')
    require(calls['0x43c52f']==0x446390 and calls['0x43c566']==0x40e4e0,'frame dispatch')
    return dict(command_dispatch_va=command,state_dispatch_va=states,direct_calls_va=calls,
        direction_table=list(exe[0x5c9cc:0x5c9ec]),
        windows=[dict(start_va=x,end_va_exclusive=y,sha256=sha(exe[x-0x400000:y-0x400000])) for x,y in WINDOWS])


def replay(archive):
    p=Path(archive)
    with p.open('rb') as f: require(hashlib.file_digest(f,'sha256').hexdigest()==ARCHIVE_SHA,'archive hash')
    with zipfile.ZipFile(p) as z:
        require(len(z.infolist())==379 and z.testzip() is None,'ZIP inventory/CRC')
        data=[]
        for name,(size,digest) in MEMBERS.items():
            b=z.read(name); require(len(b)==size and sha(b)==digest,'member hash: '+name); data.append(b)
    result=dict(schema='stoneage.pet.tw10.battle-selector-source.r1',archive_sha256=ARCHIVE_SHA,
        archive_bytes=p.stat().st_size,archive_members=379,archive_crc_verified=True,
        members={name:dict(bytes=size,sha256=digest) for name,(size,digest) in MEMBERS.items()},
        native=native_tables(data[0]),spr=parse_spr(data[1],data[2]),
        original_instruction_execution=False,original_game_playback=False,
        recovered25_same_deployment_verified=False,official_pet_identity_verified=False,
        original_tick_milliseconds_verified=False,original_sentinel_render_verified=False,
        npc_locked=True)
    require((result['spr']['groups'],result['spr']['headers'],result['spr']['frames'])==(464,39065,242085),'source census')
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('archive'); p.add_argument('--verify',type=Path); args=p.parse_args()
    report=replay(args.archive)
    if args.verify:
        require(report==json.loads(args.verify.read_text()),'receipt mismatch')
        print('TW10_BATTLE_SELECTOR_SOURCE_PASS')
    else:
        print(json.dumps(report,sort_keys=True,indent=2))
