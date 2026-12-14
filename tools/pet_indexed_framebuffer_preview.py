"""Modern in-memory pet preview, deliberately not an original renderer.

Explicit RGB table, transparency, orientation and fixed preview interval.
Preserves source event metadata without interpreting native sound/markers.
No resource file or screenshot is written.
"""
from dataclasses import dataclass
import struct
import zlib


def grayscale_table():
    return bytes(v for i in range(256) for v in (i,i,i))


@dataclass(frozen=True)
class PreviewPolicy:
    width:int
    height:int
    palette:bytes
    transparent_index:int|None
    flip_vertical:bool
    interval_ms:int

    def __post_init__(self):
        if any(type(v) is not int or not 1<=v<=4096 for v in (self.width,self.height)):
            raise ValueError("invalid preview canvas")
        if self.width*self.height>4_000_000:
            raise ValueError("preview canvas exceeds limit")
        if type(self.palette) is not bytes or len(self.palette)!=768:
            raise ValueError("explicit 256-color RGB palette required")
        if self.transparent_index is not None and (type(self.transparent_index) is not int or not 0<=self.transparent_index<=255):
            raise ValueError("invalid preview transparency")
        if type(self.flip_vertical) is not bool or type(self.interval_ms) is not int or not 40<=self.interval_ms<=2000:
            raise ValueError("invalid explicit preview orientation or interval")


def compose_centered(frame,policy):
    """Centered preview only; source offsets remain metadata, not native positions."""
    canvas=bytearray(policy.width*policy.height*4)
    grade=frame["grade"]
    pixels=frame["pixel_indices"]
    if grade=="sentinel_unmapped":
        if pixels is not None:
            raise ValueError("sentinel must not carry pixels")
        return bytes(canvas)
    if grade not in ("strict_indexed","bounded_terminal_zero"):
        raise ValueError("unqualified preview image")
    w,h=frame["width"],frame["height"]
    if (type(w) is not int or type(h) is not int or not 0<w or not 0<h
            or type(pixels) is not bytes or w*h!=len(pixels) or w*h>8_000_000):
        raise ValueError("invalid indexed frame")
    x0=(policy.width-w)//2
    y0=(policy.height-h)//2
    colors=tuple(policy.palette[i*3:i*3+3]+b"\xff" for i in range(256))
    for y in range(max(0,-y0),min(h,policy.height-y0)):
        sy=h-1-y if policy.flip_vertical else y
        for x in range(max(0,-x0),min(w,policy.width-x0)):
            v=pixels[sy*w+x]
            if v!=policy.transparent_index:
                offset=((y+y0)*policy.width+x+x0)*4
                canvas[offset:offset+4]=colors[v]
    return bytes(canvas)


def _chunk(tag,payload):
    raw=tag+payload
    return struct.pack(">I",len(payload))+raw+struct.pack(">I",zlib.crc32(raw)&0xffffffff)


def rgba_png(canvas,policy):
    if type(canvas) is not bytes or len(canvas)!=4*policy.width*policy.height:
        raise ValueError("invalid RGBA framebuffer")
    stride=policy.width*4
    scan=b"".join(b"\0"+canvas[i:i+stride] for i in range(0,len(canvas),stride))
    ihdr=struct.pack(">IIBBBBB",policy.width,policy.height,8,6,0,0,0)
    return (b"\x89PNG\r\n\x1a\n"+_chunk(b"IHDR",ihdr)+
        _chunk(b"tEXt",b"Comment\0MODERN CENTERED PREVIEW; NOT ORIGINAL RENDERING")+
        _chunk(b"IDAT",zlib.compress(scan,6))+_chunk(b"IEND",b""))


class FramebufferPlayback:
    """Step or advance by explicit elapsed time; no native timer inferred."""
    def __init__(self,reader,plan,policy):
        if not plan.frames:
            raise ValueError("empty preview sequence")
        self.reader,self.plan,self.policy=reader,plan,policy
        self.index=0
        self.elapsed=0
        self.playing=False

    @property
    def interval_ms(self):
        """Effective playback interval; base previews retain their fixed policy."""
        return self.policy.interval_ms

    def current(self):
        frame=self.reader.read_frame(self.plan,self.index)
        canvas=compose_centered(frame,self.policy)
        # Source metadata is preserved separately from actual rendered pixels.
        event={k:v for k,v in frame.items() if k!="pixel_indices"}
        return {"index":self.index,"event":event,"rgba":canvas,
                "png":rgba_png(canvas,self.policy),"native_render_verified":False,
                "native_timing_verified":False}

    def step(self,delta=1):
        if type(delta) is not int:
            raise ValueError("integer preview step required")
        previous=self.index
        self.index=(self.index+delta)%len(self.plan.frames)
        try:
            view=self.current()
        except Exception:
            self.index=previous
            raise
        self.elapsed=0
        return view

    def play(self):
        view=self.current()
        self.playing=True
        return view

    def pause(self):
        self.playing=False

    def advance(self,elapsed_ms):
        if type(elapsed_ms) is not int or elapsed_ms<0:
            raise ValueError("invalid elapsed preview time")
        if not self.playing:
            return ()
        total=self.elapsed+elapsed_ms
        n,remainder=divmod(total,self.interval_ms)
        if n>256 or n*self.policy.width*self.policy.height*9>64*1024*1024:
            raise ValueError("bounded preview advance exceeded")
        previous=self.index
        frames=[]
        try:
            for _ in range(n):
                self.index=(self.index+1)%len(self.plan.frames)
                frames.append(self.current())
        except Exception:
            self.index=previous
            self.playing=False
            raise
        self.elapsed=remainder
        return tuple(frames)
