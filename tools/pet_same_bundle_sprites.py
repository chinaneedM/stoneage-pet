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
from tools.stoneage_rd_codec import decode_rd_block, parse_rd_header, RDDecodeError
from tools.stoneage_private_scene_graphic_join_r1 import authenticate, ADRN_SIZE, ADRN_SHA, REAL_SIZE, REAL_SHA


def unique_file(root, name):
    paths=[p for p in Path(root).rglob("*") if p.is_file() and p.name.lower()==name]
    if len(paths)!=1:
        raise ValueError("missing or ambiguous recovered client resource: "+name)
    return paths[0]


class SameBundleSprites:
    def __init__(self,client_root,adrn_path):
        index=unique_file(client_root,"spradrn_5.bin")
        # Search the admitted client root, not arbitrary other deployments.
        # Index presence is independent of the corresponding SPR payload.
        candidates=[p for p in Path(client_root).rglob("*")
                    if p.is_file() and p.name.lower()=="spr_4.bin"]
        self.payload_status=("present" if len(candidates)==1 else
                             "missing" if not candidates else "ambiguous")
        self.payload_matches=len(candidates)
        spr=candidates[0] if len(candidates)==1 else None
        authenticate(index,10164,"5f13c956cf013e073298ab91667d3aaa17767b26ba94d696514726950ce94de6")
        real=unique_file(client_root,"real_15.bin")
        if Path(adrn_path).resolve()!=unique_file(client_root,"adrn_15.bin").resolve():
            raise ValueError("ADRN path outside admitted client resource set")
        rows,remainder=load_spreadrn(index)
        if remainder:
            raise ValueError("non-integral SPR index")
        # Pinned inventory 78e8260e89928df76513799511d45c14a9e24dfc records
        # spradrn_5.bin alongside spr_4.bin, not spr_5.bin. Same-bundle
        # structural compatibility only; native file selection unproven.
        if spr is not None:
            authenticate(spr,5588120,"865b58860c7fe025850bf942f6ce6a5deb4464993ceeecbc20a034c99e159749")
        self.spr=spr.read_bytes() if spr is not None else None
        authenticate(Path(adrn_path),ADRN_SIZE,ADRN_SHA)
        authenticate(real,REAL_SIZE,REAL_SHA)
        self.real=real
        self.real_size=real.stat().st_size
        self.groups=defaultdict(list)
        assert len(rows)==847 and len({r["spr_no"] for r in rows})==841
        offsets=sorted({r["offset"] for r in rows}|({len(self.spr)} if self.spr is not None else set()))
        ends=dict(zip(offsets,offsets[1:]))
        for row in rows:
            self.groups[row["spr_no"]].append((row,ends.get(row["offset"])))
        # Without the sprite payload there is no frame-to-bitmap join.
        # Do not load a 234k-row ADRN table needlessly.
        self.bitmaps=defaultdict(list)
        if self.spr is None:
            return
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
        if self.spr is None:
            return {"status":"sprite_payload_"+self.payload_status}
        return self.inspect_occurrence(*groups[0])

    def inspect_occurrence(self,row,end):
        """Read one physical occurrence; no native duplicate selector assumed."""
        if self.spr is None:
            return {"status":"sprite_payload_"+self.payload_status}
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
        counts["unique_bitmaps"]=len(bitmaps)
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
                # Decode only bounded original indexed images, never a guessed palette.
                if size>16*1024*1024:
                    counts["decode_size_limit"]+=1
                    continue
                handle.seek(off)
                block=handle.read(size)
                try:
                    header=parse_rd_header(block)
                    w,h=header["width_s"],header["height_s"]
                    if w<=0 or h<=0:
                        counts["non_image"]+=1
                        continue
                    if w*h>8_000_000:
                        counts["decode_size_limit"]+=1
                        continue
                    if header["flag"] not in (0,1):
                        counts["unsupported_flag"]+=1
                        continue
                    header,pixels=decode_rd_block(block,authoritative_block_size=size)
                except RDDecodeError:
                    counts["decode_rejected"]+=1
                    continue
                if (w,h)!=(meta["width"],meta["height"]) or len(pixels)!=w*h:
                    counts["decode_geometry_mismatch"]+=1
                    continue
                counts["strict_indexed_decoded"]+=1
        return {"status":"parsed","counts":dict(counts),
                "group_sha256":hashlib.sha256(self.spr[start:cursor]).hexdigest(),
                "physical_segment_sha256":hashlib.sha256(self.spr[start:end]).hexdigest(),
                "trailing_bytes":end-cursor}

    def duplicate_occurrences(self,graphic,compatible_options):
        rows=self.groups.get(graphic,())
        if len(rows)<2:
            raise ValueError("graphic is not a duplicate")
        hashes={o[2] for o in compatible_options}
        result=[]
        for row,end in rows:
            local=self.inspect_occurrence(row,end)
            result.append({"index":row["index"],"offset":row["offset"],
                "animation_count":row["anim_size"],"coverage":self.coverage_class(local),
                "local":local,"exact_physical_segment_candidate_match":
                    local.get("physical_segment_sha256") in hashes})
        return result

    @staticmethod
    def coverage_class(row):
        """All referenced non-sentinel indexed images, not native playback."""
        if row["status"]!="parsed":
            return row["status"]
        c=row["counts"]
        unique=c["unique_bitmaps"]
        decoded=c.get("strict_indexed_decoded",0)
        if not unique:
            return "no_image_frames"
        if decoded==unique:
            return "all_referenced_bitmaps_decoded"
        if decoded:
            return "some_referenced_bitmaps_decoded"
        return "no_referenced_bitmaps_decoded"

    def coverage_routes(self,motion_index):
        """Keep same-bundle coverage and explicit compatible options separate.

        Coverage is by graphic, while every template and variant remains a
        separate reference. No fallback selection or native action mapping.
        """
        cases,refs=motion_index
        graphics={g for _,_,g in cases}
        rows={}
        for graphic in sorted(graphics):
            local=self.inspect(graphic)
            status=self.coverage_class(local)
            options=tuple(sorted(set(refs[graphic])))
            if not options:
                raise ValueError("missing explicit motion fallback options")
            rows[graphic]={"coverage":status,"local":local,
                "compatible_options":options,"selected_resource":None,
                "native_playback_verified":False}
            if status=="ambiguous_group":
                rows[graphic]["occurrences"]=self.duplicate_occurrences(graphic,options)
        return rows

    def census(self,cases,*,inspected=None):
        graphics={g for _,_,g in cases}
        counts=Counter()
        for graphic in sorted(graphics):
            row=self.inspect(graphic) if inspected is None else inspected[graphic]["local"]
            counts[row["status"]]+=1
            if row["status"]=="parsed":
                c=row["counts"]
                counts["strict_indexed_decoded_graphics"]+=int(c.get("strict_indexed_decoded",0)>0)
                counts["fully_rd_joined"]+=int(c.get("rd_joined",0)>0 and not any(
                    c.get(k,0) for k in ("unresolved","invalid_rd_span","invalid_rd_magic")))
        assert sum(counts[k] for k in ("absent","ambiguous_group","sprite_payload_missing",
            "sprite_payload_ambiguous","bad_span","bad_header","bad_frames","parsed"))==len(graphics)
        counts["index_present"]=sum(g in self.groups for g in graphics)
        counts["index_absent"]=len(graphics)-counts["index_present"]
        counts["sprite_payload_matches"]=self.payload_matches
        counts["strict_indexed_decoded_graphics"]+=0
        return dict(counts)
