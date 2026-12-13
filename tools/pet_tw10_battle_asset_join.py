"""Recheck original TW10 frame data and indexed RD pixels against private R123.

Emits only derived metadata and hashes. No PNG, palette, RD or EXE is exported.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import zipfile
from collections import Counter

if __package__:
    from .pet_tw10_battle_selector_source import ARCHIVE_SHA, MEMBERS, require, sha
else:
    from pet_tw10_battle_selector_source import ARCHIVE_SHA, MEMBERS, require, sha

R123_SHA = '0ef83c9b85ca009aa7624492060c26ef33c948d1858cb8dd839a2929e84ea7d5'
R66 = 'R66-tw10-all-actions-fields.json'
R66_SHA = '26456efa5980dcb677b50b14ff0926a776c9b31783d395d72f77cd4274425436'
RD = {
    'source/data/adrn_1.bin': (10079680,'47254c0ff904d363fb5c3c5297edf553c8eaf24cd933f346d8ce7aabed4155c8'),
    'source/data/real_1.bin': (315842228,'408e6ee05c83354349691937da2ad8f7488ac10f65f07e6681b7d92cb1c9ed13'),
}


def decode(block):
    # Separate parser of the accepted legacy format, not an original runtime decoder.
    require(len(block)>=16 and block[:2]==b'RD','RD header')
    flag=block[2]; w,h,_=struct.unpack_from('<iiI',block,4)
    require(w>0 and h>0 and w*h<=16000000,'RD geometry')
    payload=block[16:]; out=bytearray(); pos=0
    if flag==0:
        require(len(payload)>=w*h,'short raw RD'); return w,h,payload[:w*h]
    require(flag==1,'unsupported RD flag')
    while pos<len(payload):
        c=payload[pos]; pos+=1; f=c>>4; base=f&~3; m=f-base
        require(base in (0,8,12) and m<3,'RLE family')
        v=0
        if base==8:
            require(pos<len(payload),'RLE value'); v=payload[pos]; pos+=1
        require(pos+m<=len(payload),'RLE count')
        n=c&15
        for _ in range(m): n=(n<<8)|payload[pos]; pos+=1
        require(len(out)+n<=w*h,'RLE overflow')
        if base==0:
            require(pos+n<=len(payload),'RLE literal'); out.extend(payload[pos:pos+n]); pos+=n
        else: out.extend(bytes([v])*n)
    require(len(out)==w*h,'RLE length')
    return w,h,bytes(out)


def flip(pixels,w,h):
    return b''.join(pixels[y*w:(y+1)*w] for y in reversed(range(h)))


def digest_rows(rows):
    return sha(json.dumps(rows,separators=(',',':')).encode())


def replay(original,private):
    from PIL import Image
    for path,digest in ((original,ARCHIVE_SHA),(private,R123_SHA)):
        with Path(path).open('rb') as f:
            require(hashlib.file_digest(f,'sha256').hexdigest()==digest,'archive hash')
    with zipfile.ZipFile(original) as a, zipfile.ZipFile(private) as z:
        require(len(a.infolist())==379 and a.testzip() is None,'original ZIP CRC')
        require(len(z.infolist())==49414 and z.testzip() is None,'R123 ZIP CRC')
        def member(name,info):
            b=a.read(name); require((len(b),sha(b))==info,'original member '+name); return b
        ai=member('source/data/spradrn_1.bin',MEMBERS['source/data/spradrn_1.bin'])
        spr=member('source/data/spr_1.bin',MEMBERS['source/data/spr_1.bin'])
        idx,real=(member(n,info) for n,info in RD.items())
        require(len(ai)%12==0 and len(idx)%80==0,'source index stride')
        raw=z.read(R66); require(sha(raw)==R66_SHA,'R66 member hash'); r66_bytes=len(raw); j=json.loads(raw)
        row,=[r for r in j['rows'] if r['graphic']==100297]
        _,off,count=next(x for x in struct.iter_unpack('<IIH2x',ai) if x[0]==100297)
        start=off; ids=[]; attack=[]
        require(count==len(row['sequences'])==56,'source sequence count')
        for i in range(count):
            d,ac,t,n=struct.unpack_from('<HHII',spr,off); off+=12
            f=list(struct.iter_unpack('<IhhH',spr[off:off+10*n])); off+=10*n
            s=row['sequences'][i]
            require((s['direction'],s['action'],s['duration_raw'])==(d,ac,t),'source header')
            require(s['frames']==[x[0] for x in f] and s['source_fields']==[list(x[1:]) for x in f],'source frame')
            ids.extend(x[0] for x in f)
            if ac==0: attack.extend(x[0] for x in f)
        group=sha(spr[start:off]); require(group==row['spr_sha256'],'source group digest')
        unique=set(ids); attacks=set(attack); records={}
        for offi in range(0,len(idx),80):
            bm,adder,size,_,_,w,h=struct.unpack_from('<IIIiiii',idx,offi)
            if bm in unique:
                require(bm not in records,'duplicate ADRN bitmap')
                records[bm]=(adder,size,w,h,sha(idx[offi:offi+80]))
        require(set(records)==unique,'missing ADRN bitmap')
        rows=[]; flags=Counter(); orientation=Counter()
        for bm in sorted(records):
            adder,size,w,h,idxsha=records[bm]; block=real[adder:adder+size]
            require(len(block)==size,'RD block extent')
            ww,hh,pix=decode(block); require((w,h)==(ww,hh),'RD/ADRN dimensions')
            flags[str(block[2])]+=1
            name=f'images/{bm}.png'; v=j['assets'][name]; raw=z.read(name)
            with Image.open(io.BytesIO(raw)) as im:
                im.load(); png=im.tobytes()
                require(list(im.size)==v['size'] and im.mode==v['mode']=='P' and im.size==(w,h),'PNG geometry/mode')
            require(sha(raw)==v['sha256'] and sha(png)==v['pixel_sha256'],'PNG receipt hash')
            flipped=flip(pix,w,h)
            match='both' if pix==png and flipped==png else 'direct' if pix==png else 'vertical_flip' if flipped==png else 'none'
            require(match!='none','RD/PNG pixel mismatch')
            orientation[match]+=1
            rows.append([bm,idxsha,sha(block),sha(pix),sha(raw),sha(png),w,h,block[2],match,bm in attacks])
        require((len(ids),len(unique),len(attack),len(attacks))==(1032,232,64,64),'source totals')
        return dict(schema='stoneage.pet.tw10.battle-asset-join.r1',original_archive_sha256=ARCHIVE_SHA,
            private_archive_sha256=R123_SHA,private_archive_members=49414,private_archive_crc_verified=True,
            r66_member=R66,r66_member_bytes=r66_bytes,r66_member_sha256=R66_SHA,
            original_rd_members={n:dict(bytes=i[0],sha256=i[1]) for n,i in RD.items()},
            graphic=100297,source_group_sha256=group,source_group_bytes=off-start,
            r66_row_id=row['id'],r66_album_name=row['name'],source_header_matches=count,
            source_frame_field_matches=len(ids),unique_png_matches=len(rows),attack_frame_positions=len(attack),
            unique_attack_png_matches=len(attacks),rd_flags=dict(flags),indexed_pixel_orientation=dict(orientation),
            row_digest_sha256=digest_rows(rows),attack_row_digest_sha256=digest_rows([r for r in rows if r[-1]]),
            digest_row_fields=['bitmap','adrn_record_sha256','rd_block_sha256','rd_decoded_sha256','png_sha256','png_indexed_pixel_sha256','width','height','rd_flag','match','attack_member'],
            first_row=rows[0],last_row=rows[-1],original_palette_verified=False,original_game_playback=False,
            original_instruction_execution=False,official_pet_identity_verified=False,
            recovered25_same_deployment_verified=False,private_pixels_published=False,npc_locked=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('original'); p.add_argument('private'); p.add_argument('--verify',type=Path); args=p.parse_args()
    report=replay(args.original,args.private)
    if args.verify:
        require(report==json.loads(args.verify.read_text()),'receipt mismatch'); print('TW10_BATTLE_ASSET_JOIN_PASS')
    else: print(json.dumps(report,sort_keys=True,indent=2,ensure_ascii=False))
