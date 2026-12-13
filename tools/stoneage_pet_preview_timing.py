"""Source-qualified TW1.0 countdown for modern previews, not native wall time."""
R101_RECEIPT_BLOB = "4623037e3ef703ae7bf81acc9a5ba35eaa587517"
R101_RECEIPT = "research/recovered/STONEAGE-TW10-ANIMATION-SELECTOR-R101.json"


def tw10_countdown(duration, frames):
    # R101 compiled contract, including its zero-frame header boundary.
    if (type(duration) is not int or type(frames) is not int
            or not 0 <= duration <= 0xffffffff or not 0 <= frames <= 0x0fffffff):
        raise ValueError("outside R101 countdown arithmetic contract")
    return duration if frames == 0 else max(1, duration // (16 * frames))


def preview_timing(plan, *, fixed_ms, tw10_tick_ms=None):
    if type(fixed_ms) is not int or not 40 <= fixed_ms <= 2000:
        raise ValueError("invalid fixed preview interval")
    if tw10_tick_ms is not None and (type(tw10_tick_ms) is not int or not 1 <= tw10_tick_ms <= 250):
        raise ValueError("invalid user-selected TW10 preview tick")
    count = len(plan["paths"])
    if not count:
        raise ValueError("empty animation cannot be played")
    result = {"mode": "MODERN_FIXED_PREVIEW", "interval_ms": fixed_ms,
              "source_frame_ticks": None, "source_cycle_ticks": None,
              "user_tick_ms": None, "native_wall_clock_verified": False}
    # Do not infer the TW10 rule for a later carrier or from numeric graphic ID.
    if plan["source"] != "tw10" or plan["scope"] != "FULL_TW10_SOURCE_SEQUENCE":
        return result
    ticks = tw10_countdown(plan["duration_raw"], count)
    result.update(source_frame_ticks=ticks, source_cycle_ticks=count*ticks)
    if tw10_tick_ms is not None:
        interval = ticks*tw10_tick_ms
        if interval > 60000:
            raise ValueError("source-derived interval exceeds preview budget")
        result.update(mode="TW10_R101_COUNTDOWN_USER_TICK_PREVIEW",
                      interval_ms=interval, user_tick_ms=tw10_tick_ms)
    return result


class Tw10FrameEvents:
    """One-shot source-position schedule, independent of gameplay and drawing.

    Call indices reproduce source countdown, not wall-clock time. The consumer
    must qualify the source first. No damage, save or audio API exists here.
    """
    def __init__(self, frames, duration):
        self.frames = tuple(tuple(f) for f in frames)
        if not self.frames:
            raise ValueError("empty frame event sequence")
        for f in self.frames:
            if (len(f) != 4 or any(type(v) is not int for v in f)
                    or not (100 <= f[0] < 130000 or f[0] == 0xffffffff)
                    or not all(-32768 <= v <= 32767 for v in f[1:3])
                    or not 0 <= f[3] <= 65535):
                raise ValueError("invalid TW10 source frame")
        self.ticks = tw10_countdown(duration, len(self.frames))
        self._position = 0
        self._finished = False

    def advance(self):
        if self._finished:
            return None
        i = self._position
        call = 1+i*self.ticks
        if i == len(self.frames):
            self._finished = True
            return {"kind": "complete", "call": call}
        b, x, y, word = self.frames[i]
        self._position += 1
        return {"kind": "frame", "call": call, "index": i, "bitmap": b,
                "sprite_offset": [x, y], "draw": b != 0xffffffff,
                "sound_id": word if 0 < word < 10000 else None,
                "marker": word if word >= 10000 else None}
