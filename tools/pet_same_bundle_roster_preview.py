"""Explicit same-bundle indexed-frame preview for actual owned pets.

Raw indexed pixels stay in memory. No original palette, wall-clock timing,
battle-command/action mapping or native duplicate selection is inferred.
"""
from dataclasses import dataclass
import hashlib
import struct

from tools.pet_same_bundle_sprites import bounded_terminal_zero
from tools.stoneage_rd_codec import decode_rd_block,parse_rd_header,RDDecodeError
from tools.stoneage_spr_probe import SENTINEL_BITMAP
from tools.stoneage_singleplayer_persistence import encode_persistent_state
from tools.pet_source_visual_bridge import visual_roster


@dataclass(frozen=True)
class FramePlan:
    slot:int
    revision:int
    template_id:int
    variant_id:int
    graphic:int
    record_index:int
    segment_sha256:str
    sequence_index:int
    direction:int
    action:int
    raw_duration:int
    frames:tuple
    allow_bounded:bool


class SameBundleRosterPreview:
    def __init__(self,sprites,atlas,atlas_data,player,templates):
        self.sprites=sprites
        self.atlas=atlas
        self.atlas_data=atlas_data
        self.revision=0
        self.replace_roster(player,templates)

    def replace_roster(self,player,templates):
        before=encode_persistent_state(player)
        refs=visual_roster(self.atlas,self.atlas_data,player,templates)
        rows={r["slot"]:r["reference"] for r in refs}
        if encode_persistent_state(player)!=before:
            raise ValueError("preview altered authoritative roster")
        self.rows=rows
        self.revision+=1

    def _records(self,slot):
        if type(slot) is not int or slot not in self.rows:
            raise ValueError("preview slot is not owned")
        ref=self.rows[slot]
        return ref,self.sprites.groups.get(ref["graphic_id"],())

    def _sequences(self,row,end):
        raw=self.sprites.spr
        start=row["offset"]
        if raw is None or end is None or not 0<=start<end<=len(raw):
            raise ValueError("unavailable or malformed local sprite span")
        cursor=start
        sequences=[]
        for _ in range(row["anim_size"]):
            if cursor+12>end:
                raise ValueError("truncated local sequence header")
            direction,action,duration,n=struct.unpack_from("<HHII",raw,cursor)
            cursor+=12
            if cursor+10*n>end:
                raise ValueError("truncated local sequence frames")
            frames=tuple(struct.unpack_from("<IhhH",raw,cursor+10*i) for i in range(n))
            cursor+=10*n
            sequences.append((direction,action,duration,frames))
        return hashlib.sha256(raw[start:end]).hexdigest(),tuple(sequences)

    def sequence_options(self,slot):
        ref,records=self._records(slot)
        options=[]
        for row,end in records:
            digest,sequences=self._sequences(row,end)
            options.extend({"record_index":row["index"],"segment_sha256":digest,
                "sequence_index":i,"direction":d,"action":a,"raw_duration":t,
                "frame_count":len(frames)}
                for i,(d,a,t,frames) in enumerate(sequences))
        return tuple(options)

    def sequence_for_slot(self,*,slot,record_index,segment_sha256,sequence_index,allow_bounded=False):
        ref,records=self._records(slot)
        if type(record_index) is not int or type(sequence_index) is not int or type(allow_bounded) is not bool:
            raise ValueError("explicit typed sequence selection required")
        matches=[(r,e) for r,e in records if r["index"]==record_index]
        if len(matches)!=1:
            raise ValueError("no unique explicit local record")
        digest,sequences=self._sequences(*matches[0])
        if digest!=segment_sha256 or not 0<=sequence_index<len(sequences):
            raise ValueError("local sequence digest or index mismatch")
        d,a,t,frames=sequences[sequence_index]
        return FramePlan(slot,self.revision,ref["template_id"],ref["variant_id"],ref["graphic_id"],
            record_index,digest,sequence_index,d,a,t,frames,allow_bounded)

    def read_frame(self,plan,index):
        if not isinstance(plan,FramePlan) or plan.revision!=self.revision:
            raise ValueError("stale or invalid local preview plan")
        checked=self.sequence_for_slot(slot=plan.slot,record_index=plan.record_index,
            segment_sha256=plan.segment_sha256,sequence_index=plan.sequence_index,
            allow_bounded=plan.allow_bounded)
        if checked!=plan or type(index) is not int or not 0<=index<len(plan.frames):
            raise ValueError("local preview plan or frame changed")
        bitmap,x,y,sound=plan.frames[index]
        fields={"frame_index":index,"bitmap":bitmap,"x":x,"y":y,"sound_word":sound}
        if bitmap==SENTINEL_BITMAP:
            return {**fields,"grade":"sentinel_unmapped","pixel_indices":None}
        matches=self.sprites.bitmaps.get(bitmap,())
        if len(matches)!=1:
            raise ValueError("no unique local bitmap")
        meta=matches[0]
        off,size=meta["adder"],meta["size"]
        if not 16<=size<=16*1024*1024 or not 0<=off<=self.sprites.real_size-size:
            raise ValueError("local bitmap span outside bounds")
        with self.sprites.real.open("rb") as handle:
            handle.seek(off)
            block=handle.read(size)
        if len(block)!=size:
            raise ValueError("truncated local bitmap")
        header=parse_rd_header(block)
        w,h=header["width_s"],header["height_s"]
        if not (0<w and 0<h and w*h<=8_000_000) or (w,h)!=(meta["width"],meta["height"]):
            raise ValueError("local bitmap geometry mismatch")
        try:
            _,pixels=decode_rd_block(block,authoritative_block_size=size)
            grade="strict_indexed"
        except RDDecodeError:
            if not plan.allow_bounded:
                raise
            pixels=bounded_terminal_zero(block,meta)
            if pixels is None:
                raise
            grade="bounded_terminal_zero"
        if len(pixels)!=w*h:
            raise ValueError("local bitmap decoded length mismatch")
        return {**fields,"grade":grade,"width":w,"height":h,
                "bitmap_x":meta.get("xoff"),"bitmap_y":meta.get("yoff"),
                "pixel_indices":pixels}
