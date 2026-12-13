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
