import unittest
from io import BytesIO
from PIL import Image
from tools.pet_compatible_playback import CompatiblePlayback,compatible_providers
from tools.pet_indexed_framebuffer_preview import PreviewPolicy,grayscale_table


class FixtureProvider:
    def __init__(self):
        self.stale=False
        self.duration=64
        self.scope="FULL_TW10_SOURCE_SEQUENCE"
    def sequence_for_slot(self,*,slot,source,source_id,spr_sha256,sequence_index):
        return {"scope":self.scope,"source":source,"source_id":source_id,
                "duration_raw":self.duration,"paths":["a","b"],"original_palette_verified":False,"original_timing_verified":False}
    def read_frame(self,binding,index):
        if self.stale:
            raise ValueError("stale")
        buf=BytesIO()
        Image.new("RGBA",(2,2),(10+index,50,90,255)).save(buf,format="PNG")
        return buf.getvalue()


class CompatibleTests(unittest.TestCase):
    def test_explicit_playback_and_stale(self):
        assets=FixtureProvider()
        option=dict(source="tw10",source_id="fixture",spr_sha256="fixture",sequence_index=0)
        policy=PreviewPolicy(2,2,grayscale_table(),0,False,100)
        playback=CompatiblePlayback(assets,slot=0,option=option,policy=policy)
        first=playback.play()
        self.assertEqual(first["rgba"],bytes([10,50,90,255])*4)
        second,=playback.advance(100)
        self.assertEqual(second["rgba"],bytes([11,50,90,255])*4)
        self.assertFalse(second["native_render_verified"])
        assets.stale=True
        with self.assertRaisesRegex(ValueError,"stale"):
            playback.advance(100)
        self.assertFalse(playback.playing)

    def make(self,assets,source="tw10",**kwargs):
        option=dict(source=source,source_id="fixture",spr_sha256="fixture",sequence_index=0)
        policy=PreviewPolicy(2,2,grayscale_table(),0,False,100)
        return CompatiblePlayback(assets,slot=0,option=option,policy=policy,**kwargs)

    def test_source_countdown_opt_in_and_wrap(self):
        assets=FixtureProvider()
        fixed=self.make(assets)
        self.assertEqual(fixed.interval_ms,100)
        self.assertEqual(fixed.timing["source_frame_ticks"],2)
        self.assertEqual(fixed.timing["source_cycle_ticks"],4)
        self.assertIsNone(fixed.timing["user_tick_ms"])
        self.assertEqual(fixed.timing["mode"],"MODERN_FIXED_PREVIEW")
        play=self.make(assets,tw10_tick_ms=10)
        self.assertEqual(play.policy.interval_ms,100)
        self.assertEqual(play.interval_ms,20)
        self.assertEqual(play.play()["index"],0)
        self.assertEqual(play.advance(19),())
        second,=play.advance(1)
        self.assertEqual(second["index"],1)
        self.assertEqual(second["timing"]["mode"],"TW10_R101_COUNTDOWN_USER_TICK_PREVIEW")
        self.assertEqual(second["timing"]["interval_ms"],20)
        self.assertFalse(second["native_timing_verified"])
        self.assertFalse(second["timing"]["native_wall_clock_verified"])
        second["timing"]["interval_ms"]=999
        self.assertEqual(play.interval_ms,20)
        self.assertEqual([v["index"] for v in play.advance(41)],[0,1])
        self.assertEqual(play.elapsed,1)
        play.pause()
        self.assertEqual(play.advance(100),())
        play.play()
        assets.stale=True
        with self.assertRaisesRegex(ValueError,"stale"):
            play.advance(19)
        self.assertFalse(play.playing)
        self.assertEqual(play.index,1)

    def test_tick_range_and_source_isolation(self):
        assets=FixtureProvider()
        for tick in (0,251,True,1.5):
            with self.subTest(tick=tick), self.assertRaises(ValueError):
                self.make(assets,tw10_tick_ms=tick)
        assets.duration=0
        self.assertEqual(self.make(assets,tw10_tick_ms=1).interval_ms,1)
        assets.duration=7680
        self.assertEqual(self.make(assets,tw10_tick_ms=250).interval_ms,60000)
        assets.duration=7712
        with self.assertRaisesRegex(ValueError,"budget"):
            self.make(assets,tw10_tick_ms=250)
        assets.duration=True
        with self.assertRaises(ValueError):
            self.make(assets)
        with self.assertRaisesRegex(ValueError,"qualification mismatch"):
            self.make(assets,source="hf74",tw10_tick_ms=10)
        for scope in ("TW85_STRICT_CANDIDATE_COLOR_SEQUENCE","TW85_BOUNDED_CANDIDATE_COLOR_SEQUENCE"):
            assets.scope=scope
            play=self.make(assets,source="hf74",allow_bounded=True,tw10_tick_ms=10)
            self.assertEqual(play.interval_ms,100)
            self.assertIsNone(play.timing["source_frame_ticks"])
            self.assertIsNone(play.timing["user_tick_ms"])
            self.assertEqual(play.timing["mode"],"MODERN_FIXED_PREVIEW")
            with self.assertRaisesRegex(ValueError,"qualification mismatch"):
                self.make(assets,allow_bounded=True)

    def test_no_owner_package(self):
        with compatible_providers(None) as providers:
            self.assertEqual(providers,{})


if __name__=="__main__":
    unittest.main()
