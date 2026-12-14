"""Explicit cross-carrier preview over existing authenticated private readers.

No original identity, native timing, palette or automatic resource substitution.
The stored PNG color is a source preview, not an original scene palette.
"""
from contextlib import contextmanager,ExitStack
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path

from tools.pet_indexed_framebuffer_preview import FramebufferPlayback,rgba_png
from tools.stoneage_pet_preview_timing import preview_timing


@contextmanager
def compatible_providers(directory,*,allow_bounded=False):
    """Open only owner-supplied packages, without downloading or writing assets."""
    if type(allow_bounded) is not bool:
        raise ValueError("explicit boolean bounded policy required")
    if directory is None:
        yield {}
        return
    from stoneage_pet_private_assets import R123Assets
    from stoneage_pet_late_motion_assets import LateMotionAssets
    root=Path(directory)
    if not root.is_dir():
        raise ValueError("private motion directory missing")
    with ExitStack() as stack:
        providers={}
        tw=root/"StoneAge-PET-R123-WAYI-Events.zip"
        if tw.is_file():
            providers["tw10"]=stack.enter_context(R123Assets(tw))
        # Late provider verifies exact receipt/package when a group is requested.
        providers["hf74"]=stack.enter_context(LateMotionAssets(root,color_preview=True,allow_bounded=allow_bounded))
        yield providers


@dataclass(frozen=True)
class CompatiblePlan:
    frames:tuple
    slot:int
    source:str
    source_id:str
    scope:str


class CompatiblePlayback(FramebufferPlayback):
    def __init__(self,assets,*,slot,option,policy,allow_bounded=False,tw10_tick_ms=None):
        if type(allow_bounded) is not bool:
            raise ValueError("explicit boolean bounded policy required")
        self.assets=assets
        self.binding=assets.sequence_for_slot(slot=slot,**option)
        b=self.binding
        admitted=("FULL_TW10_SOURCE_SEQUENCE","TW85_STRICT_CANDIDATE_COLOR_SEQUENCE")
        if allow_bounded:
            admitted+=("TW85_BOUNDED_CANDIDATE_COLOR_SEQUENCE",)
        if b["scope"] not in admitted:
            raise ValueError("drawable compatible sequence requires explicit qualification")
        if b["original_timing_verified"] or b["original_palette_verified"] or not b["paths"]:
            raise ValueError("unexpected compatible sample qualification")
        if (b["source"]=="tw10") != (b["scope"]=="FULL_TW10_SOURCE_SEQUENCE"):
            raise ValueError("TW10 source and qualification mismatch")
        # Keep modern fixed policy separate from the effective source-derived
        # interval. In particular, valid user tick previews may be below 40 ms.
        self._timing=preview_timing(b,fixed_ms=policy.interval_ms,tw10_tick_ms=tw10_tick_ms)
        plan=CompatiblePlan(tuple(b["paths"]),slot,b["source"],b["source_id"],b["scope"])
        super().__init__(assets,plan,policy)

    @property
    def interval_ms(self):
        return self._timing["interval_ms"]

    @property
    def timing(self):
        return dict(self._timing)

    def current(self):
        from PIL import Image
        raw=self.assets.read_frame(self.binding,self.index)
        if not isinstance(raw,bytes) or len(raw)>16*1024*1024:
            raise ValueError("invalid compatible PNG size")
        with Image.open(BytesIO(raw)) as source:
            if source.format!="PNG" or not 0<source.width*source.height<=8_000_000:
                raise ValueError("invalid compatible PNG geometry")
            image=source.convert("RGBA")
        # Preserve the private provider's explicit preview colors/orientation.
        canvas=Image.new("RGBA",(self.policy.width,self.policy.height))
        x=(canvas.width-image.width)//2
        y=(canvas.height-image.height)//2
        canvas.alpha_composite(image,(x,y))
        rgba=canvas.tobytes()
        grade=("compatible_bounded_preview" if self.plan.scope=="TW85_BOUNDED_CANDIDATE_COLOR_SEQUENCE"
               else "compatible_strict_preview")
        event={"grade":grade,"source":self.plan.source,
               "source_id":self.plan.source_id,"scope":self.plan.scope}
        return {"index":self.index,"event":event,"rgba":rgba,
                "png":rgba_png(rgba,self.policy),"native_render_verified":False,
                "native_timing_verified":False,"timing":self.timing}
