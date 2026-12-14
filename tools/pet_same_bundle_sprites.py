"""Structural same-bundle recovered25 SPR/ADRN/REAL join.

Read verified preservation inputs transiently; report aggregate counts only.
A same-bundle association is not proof of original official deployment,
original rendering, native action semantics, timing, or palette.
"""
from collections import Counter, defaultdict
from pathlib import Path
import hashlib
import struct

from tools.stoneage_spr_probe import load_spreadrn, SENTINEL_BITMAP
from tools.stoneage_tw10_resource_metadata import parse_adrn_record


def unique_file(root, name):
    paths=[p for p in Path(root).rglob("*") if p.is_file() and p.name.lower()==name]
    if len(paths)!=1:
        raise ValueError("missing or ambiguous recovered client resource: "+name)
    return paths[0]


class SameBundleSprites:
    def __init__(self,client_root,adrn_path):
        index=unique_file(client_root,"spradrn_5.bin")
        spr=unique_file(client_root,"spr_5.bin")
        real=unique_file(client_root,"real_15.bin")
        if Path(adrn_path).resolve()!=unique_file(client_root,"adrn_15.bin").resolve():
            raise ValueError("ADRN path outside admitted client resource set")
        rows,remainder=load_spreadrn(index)
        if remainder:
            raise ValueError("non-integral SPR index")
        self.spr=spr.read_bytes()
        self.real=real
        self.real_size=real.stat().st_size
        self.groups=defaultdict(list)
        offsets=sorted({r["offset"] for r in rows}|{len(self.spr)})
        ends=dict(zip(offsets,offsets[1:]))
        for row in rows:
            self.groups[row["spr_no"]].append((row,ends.get(row["offset"])))
        raw=Path(adrn_path).read_bytes()
        if len(raw)%80:
            raise ValueError("non-integral ADRN index")
        self.bitmaps=defaultdict(list)
        for i in range(0,len(raw),80):
            row=parse_adrn_record(raw[i:i+80])
            self.bitmaps[row["bitmapno"]].append(row)

    def inspect(self,graphic):
        groups=self.groups.get(graphic,())
        if not groups:
            return {"status":"absent"}
        if len(groups)!=1:
            return {"status":"ambiguous_group"}
        row,end=groups[0]
        cursor=row["offset"]
        start=cursor
        if end is None or not 0<=start<end<=len(self.spr):
            return {"status":"bad_span"}
        counts=Counter()
        pairs=set()
        bitmaps=set()
        for _ in range(row["anim_size"]):
            if cursor+12>end:
                return {"status":"bad_header"}
            direction,action,duration,n=struct.unpack_from("<HHII",self.spr,cursor)
            cursor+=12
            if cursor+10*n>end:
                return {"status":"bad_frames"}
            pairs.add((direction,action))
            counts["headers"]+=1
            for _ in range(n):
                bitmap,_,_,_=struct.unpack_from("<IhhH",self.spr,cursor)
                cursor+=10
                counts["frames"]+=1
                if bitmap==SENTINEL_BITMAP:
                    counts["sentinels"]+=1
                else:
                    bitmaps.add(bitmap)
        counts["pairs"]=len(pairs)
        with self.real.open("rb") as handle:
            for bitmap in bitmaps:
                matches=self.bitmaps.get(bitmap,())
                if len(matches)!=1:
                    counts["unresolved"]+=1
                    continue
                meta=matches[0]
                off,size=meta["adder"],meta["size"]
                if size<2 or off+size>self.real_size:
                    counts["invalid_rd_span"]+=1
                    continue
                handle.seek(off)
                if handle.read(2)!=b"RD":
                    counts["invalid_rd_magic"]+=1
                    continue
                counts["rd_joined"]+=1
        return {"status":"parsed","counts":dict(counts),
                "group_sha256":hashlib.sha256(self.spr[start:cursor]).hexdigest(),
                "trailing_bytes":end-cursor}

    def census(self,cases):
        graphics={g for _,_,g in cases}
        counts=Counter()
        for graphic in sorted(graphics):
            row=self.inspect(graphic)
            counts[row["status"]]+=1
            if row["status"]=="parsed":
                c=row["counts"]
                counts["fully_rd_joined"]+=int(c.get("rd_joined",0)>0 and not any(
                    c.get(k,0) for k in ("unresolved","invalid_rd_span","invalid_rd_magic")))
        assert sum(counts[k] for k in ("absent","ambiguous_group","bad_span","bad_header","bad_frames","parsed"))==len(graphics)
        return dict(counts)
